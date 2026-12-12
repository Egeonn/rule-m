import ipaddress
import logging
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

SOURCES_FILE = Path('sources.txt')
OUTPUT_DIR = Path('output')
MIHOMO_BIN = 'mihomo'

VALID_MODES = {'domain', 'ipcidr', 'classical'}
DUMMY_DOMAIN = 'empty.invalid'
DUMMY_IPCIDR = '100::/64'

NAME_RE = re.compile(r'^[\w.-]+$')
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


def parse_sources(path: Path) -> list[tuple[str, str, set[str]]]:
    if not path.exists():
        fail(f"找不到配置文件: {path}")

    tasks: list[tuple[str, str, set[str]]] = []
    seen_names: dict[str, str] = {}

    for lineno, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        line = re.split(r'\s+#', line, maxsplit=1)[0].strip()
        if not line:
            continue

        parts = line.split()
        url = parts[0]
        if not url.startswith(('http://', 'https://')):
            fail(f"{path} 第 {lineno} 行不是有效 URL: {line}")

        if len(parts) == 1:
            modes = set(VALID_MODES)
        elif len(parts) == 2:
            modes = {m.strip().lower() for m in parts[1].split(',') if m.strip()}
            if not modes or not modes.issubset(VALID_MODES):
                fail(f"{path} 第 {lineno} 行输出类型无效（仅支持 domain/ipcidr/classical）: {parts[1]}")
        else:
            fail(f"{path} 第 {lineno} 行格式错误: {line}")

        name = Path(urlparse(url).path).stem
        if not name or not NAME_RE.match(name):
            fail(f"{path} 第 {lineno} 行无法从 URL 提取合法文件名: {url}")

        if name in seen_names:
            if seen_names[name] == url:
                logging.warning(f"跳过重复链接: {url}")
                continue
            fail(f"输出文件名冲突 '{name}':\n  1) {seen_names[name]}\n  2) {url}")

        seen_names[name] = url
        tasks.append((name, url, modes))

    if not tasks:
        fail(f"{path} 中未解析到任何有效链接")
    return tasks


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

    for name, url, modes in parse_sources(SOURCES_FILE):
        try:
            resp = session.get(url, timeout=30)
            resp.raise_for_status()
        except Exception as e:
            fail(f"[{name}] 拉取失败，中断构建: {url} -> {e}")

        if not resp.text.strip():
            fail(f"[{name}] 上游返回空内容，中断构建: {url}")

        domains, ipcidrs, classicals = set(), set(), set()
        for raw in resp.text.splitlines():
            line = clean_line(raw)
            if line:
                classify_line(line, domains, ipcidrs, classicals)

        if modes == VALID_MODES:
            if not (domains or ipcidrs or classicals):
                fail(f"[{name}] 未解析出任何有效规则，中断构建")
        else:
            if 'domain' in modes and not domains:
                fail(f"[{name}] 指定输出 domain，但未解析出任何域名规则，中断构建")
            if 'ipcidr' in modes and not ipcidrs:
                fail(f"[{name}] 指定输出 ipcidr，但未解析出任何 IP 规则，中断构建")
            if 'classical' in modes and not classicals:
                fail(f"[{name}] 指定输出 classical，但未解析出任何剩余规则，中断构建")

        # 1. _domain.mrs
        dom_path = OUTPUT_DIR / f'{name}_domain.mrs'
        if 'domain' in modes:
            if domains:
                compile_mrs('domain', sorted(domains), dom_path)
            else:
                compile_mrs('domain', [DUMMY_DOMAIN], dom_path, is_dummy=True)
        else:
            dom_path.unlink(missing_ok=True)

        # 2. _ipcidr.mrs
        ip_path = OUTPUT_DIR / f'{name}_ipcidr.mrs'
        if 'ipcidr' in modes:
            if ipcidrs:
                compile_mrs('ipcidr', sorted(ipcidrs), ip_path)
            else:
                compile_mrs('ipcidr', [DUMMY_IPCIDR], ip_path, is_dummy=True)
        else:
            ip_path.unlink(missing_ok=True)

        # 3. _classical.txt
        cls_path = OUTPUT_DIR / f'{name}_classical.txt'
        if 'classical' in modes:
            if classicals:
                cls_items = sorted(classicals)
                cls_path.write_text('\n'.join(cls_items) + '\n', encoding='utf-8')
                logging.info(f"生成 {cls_path.name} ({len(cls_items)} 条)")
            else:
                cls_path.write_text('# empty\n', encoding='utf-8')
                logging.info(f"生成 {cls_path.name} (0 条，已写入空占位)")
        else:
            cls_path.unlink(missing_ok=True)


if __name__ == '__main__':
    build_all()
