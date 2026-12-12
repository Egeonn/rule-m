import ipaddress
import logging
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

SOURCES_FILE = Path('sources.txt')
OUTPUT_DIR = Path('output')
MIHOMO_BIN = 'mihomo'

# 空分类占位规则（永不命中真实流量，保证固定产出三件套不 404）
DUMMY_DOMAIN = 'empty.invalid'
DUMMY_IPCIDR = '100::/64'

LABEL_RE = re.compile(r'^[a-zA-Z0-9_]([a-zA-Z0-9_-]*[a-zA-Z0-9_])?$')

RULE_ALIAS = {
    'HOST': 'DOMAIN',
    'HOST-SUFFIX': 'DOMAIN-SUFFIX',
    'HOST-KEYWORD': 'DOMAIN-KEYWORD',
    'DEST-PORT': 'DST-PORT',
}

MIHOMO_CLASSICAL_TYPES = {
    'AND',
    'OR',
    'NOT',
    'DOMAIN-KEYWORD',
    'DOMAIN-WILDCARD',
    'DOMAIN-REGEX',
    'IP-ASN',
    'SRC-IP-CIDR',
    'DST-PORT',
    'SRC-PORT',
    'PROCESS-NAME',
    'PROCESS-PATH',
    'GEOIP',
    'GEOSITE',
}


def fail(msg: str) -> None:
    logging.error(msg)
    sys.exit(1)


def create_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=2,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=('GET',),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session


def parse_sources(path: Path) -> dict[str, list[str]]:
    if not path.exists():
        fail(f"找不到配置文件: {path}")

    groups: dict[str, list[str]] = {}
    current = None
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1].strip()
            groups.setdefault(current, [])
        elif current and line.startswith(('http://', 'https://')):
            groups[current].append(line)

    if not groups:
        fail(f"{path} 中未解析到任何有效分组")
    return groups


def clean_line(raw: str) -> str:
    line = raw.strip()
    if not line or line.startswith(('#', '//', ';')):
        return ''
    return re.split(r'\s+(?:#|//)', line, maxsplit=1)[0].strip()


def is_valid_domain(val: str) -> bool:
    return bool(val) and all(LABEL_RE.match(p) for p in val.split('.'))


def classify_line(line: str, domains: set[str], ipcidrs: set[str], classicals: set[str]) -> None:
    if ',' not in line:
        return

    rtype, rest = (s.strip() for s in line.split(',', 1))
    rtype = RULE_ALIAS.get(rtype.upper(), rtype.upper())

    if rtype == 'DOMAIN':
        d = rest.split(',', 1)[0].strip().lower()
        if is_valid_domain(d):
            domains.add(d)
    elif rtype == 'DOMAIN-SUFFIX':
        d = rest.split(',', 1)[0].strip().lower().lstrip('.')
        if is_valid_domain(d):
            domains.add(f'+.{d}')
    elif rtype in ('IP-CIDR', 'IP-CIDR6'):
        cidr = rest.split(',', 1)[0].strip()
        try:
            ipcidrs.add(str(ipaddress.ip_network(cidr, strict=False)))
        except ValueError:
            pass
    elif rtype in MIHOMO_CLASSICAL_TYPES:
        classicals.add(f'{rtype},{rest}')


def compile_mrs(behavior: str, rules: list[str], out_path: Path, is_dummy: bool = False) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_txt = Path(tmp) / 'in.txt'
        tmp_txt.write_text('\n'.join(rules) + '\n', encoding='utf-8')
        res = subprocess.run(
            [MIHOMO_BIN, 'convert-ruleset', behavior, 'text', str(tmp_txt), str(out_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            fail(f"编译 {out_path.name} 失败: {res.stderr.strip()}")
        tag = '0 条，已写入空占位' if is_dummy else f'{len(rules)} 条'
        logging.info(f"生成 {out_path.name} ({tag})")


def build_all() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    session = create_session()

    for name, urls in parse_sources(SOURCES_FILE).items():
        if not urls:
            fail(f"[{name}] 未配置任何 URL")

        domains, ipcidrs, classicals = set(), set(), set()

        for url in urls:
            try:
                resp = session.get(url, timeout=30)
                resp.raise_for_status()
            except Exception as e:
                fail(f"[{name}] 拉取失败，中断构建: {url} -> {e}")

            if not resp.text.strip():
                fail(f"[{name}] 上游返回空内容，中断构建: {url}")

            for raw in resp.text.splitlines():
                line = clean_line(raw)
                if line:
                    classify_line(line, domains, ipcidrs, classicals)

        # 整组一条有效规则都没有，说明上游异常，依然触发熔断
        if not (domains or ipcidrs or classicals):
            fail(f"[{name}] 未解析出任何有效规则，中断构建")

        # 1. 固定生成 _domain.mrs
        dom_path = OUTPUT_DIR / f'{name}_domain.mrs'
        if domains:
            compile_mrs('domain', sorted(domains), dom_path)
        else:
            compile_mrs('domain', [DUMMY_DOMAIN], dom_path, is_dummy=True)

        # 2. 固定生成 _ipcidr.mrs
        ip_path = OUTPUT_DIR / f'{name}_ipcidr.mrs'
        if ipcidrs:
            compile_mrs('ipcidr', sorted(ipcidrs), ip_path)
        else:
            compile_mrs('ipcidr', [DUMMY_IPCIDR], ip_path, is_dummy=True)

        # 3. 固定生成 _classical.txt
        cls_path = OUTPUT_DIR / f'{name}_classical.txt'
        if classicals:
            cls_items = sorted(classicals)
            cls_path.write_text('\n'.join(cls_items) + '\n', encoding='utf-8')
            logging.info(f"生成 {cls_path.name} ({len(cls_items)} 条)")
        else:
            cls_path.write_text('# empty\n', encoding='utf-8')
            logging.info(f"生成 {cls_path.name} (0 条，已写入空占位)")


if __name__ == '__main__':
    build_all()
