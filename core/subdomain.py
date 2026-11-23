# -*- coding: utf-8 -*-
"""子域名收集模块

三条路:
  1. crt.sh 证书透明度日志 (被动, 准确率高)
  2. FOFA domain= 语法 (高级会员, 直接捞 FOFA 库里的子域名)
  3. DNS 字典爆破 (主动, 需要字典文件)
最后统一做 DNS 解析, 活的才留下.
"""
from __future__ import annotations
import asyncio
import logging
import secrets
import socket

from . import asyncutil, fofa, webclient

log = logging.getLogger("asset_monitor")

CRTSH_API = "https://crt.sh/?q=%25.{domain}&output=json"

# 测试/预发环境专用前缀。
# 企业最常犯的暴露就是把测试环境放公网且不做访问控制: 测试站点往往用
# 弱口令、调试模式、未脱敏数据, 价值不低于生产。而这类域名不一定出现在
# 证书透明日志或搜索引擎里, 只能靠字典爆。
# 三档全部注入(见下方 _dedup), 不因选了「快速」就漏掉 test 变种。
TEST_ENV_WORDS = [
    # test 家族
    "test", "testing", "tests", "test1", "test2", "test3",
    "test01", "test02", "testenv", "test-env", "testapp", "testweb",
    # dev 家族
    "dev", "dev1", "dev2", "development", "devtest", "devops",
    # 预发/验收环境(国内常见缩写)
    "uat", "uat2", "sit", "fat", "stage", "staging", "pre",
    "preprod", "preview", "qa", "qc",
    # 灰度/试验
    "beta", "alpha", "demo", "trial", "sandbox", "canary", "gray",
]


def _dedup(words: list[str]) -> list[str]:
    """保序去重——三档字典是累加关系, 注入公共前缀后必然有重叠."""
    seen: set[str] = set()
    out: list[str] = []
    for w in words:
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


# 内置前缀字典, 按爆破等级分层. 不想配外部字典时也能爆多轮.
# 三级是包含关系: fast ⊂ standard ⊂ deep, 逐级追加而非重来.
# 测试环境前缀在三档里都注入, 保证任何等级都会爆 test/staging/uat 这类域名。
WORDS_FAST = _dedup([
    "www", "mail", "oa", "vpn", "api", "dev", "test", "app", "m",
    "admin", "git", "sso", "login", "web", "ftp", "mx", "ns1", "ns2",
    "portal", "crm", "erp", "shop", "cdn", "img", "file", "docs",
] + TEST_ENV_WORDS)

WORDS_STANDARD = _dedup(WORDS_FAST + [
    "uat", "stage", "staging", "pre", "prod", "production", "beta", "alpha",
    "gitlab", "jenkins", "jira", "confluence", "id", "auth", "hr", "fin",
    "static", "download", "wiki", "help", "support", "bbs", "forum",
    "blog", "news", "mail2", "gw", "gateway", "proxy", "nexus", "registry",
    "docker", "k8s", "zabbix", "grafana", "prometheus", "nagios", "sonar",
    "svn", "backup", "db", "database", "redis", "mysql", "es", "elastic",
    "mq", "kafka", "minio", "oss", "s3", "cdn2", "img2", "static2",
    "h5", "wap", "mobile", "tv", "live", "meeting", "mail3", "smtp",
    "pop", "imap", "dns", "dns2", "smtp2", "vpn2", "remote", "cloud",
    "console", "panel", "dashboard", "monitor", "status", "report",
    "pay", "cashier", "order", "user", "account", "passport", "ucenter",
    "sms", "push", "msg", "log", "logs", "data", "cache", "search",
    "map", "api2", "api3", "open", "openapi", "gateway2", "old", "new",
])

WORDS_DEEP = _dedup(WORDS_STANDARD + [
    # 常见系统/产品名
    "seafile", "nextcloud", "owncloud", "wordpress", "discuz", "dedecms",
    "phpmyadmin", "adminer", "kibana", "rabbitmq", "consul", "etcd",
    "jenkins2", "gitlab2", "gitea", "gogs", "sonarqube", "artifactory",
    "harbor", "jenkins-ci", "build", "ci", "cd", "deploy", "release",
    "sonar2", "test2", "test3", "dev2", "demo", "sandbox", "sandbox2",
    "internal", "intranet", "corp", "office", "local", "lan", "dmz",
    # 部门/业务线
    "oa2", "oa3", "hr2", "hr3", "finance", "accounting", "tax", "legal",
    "sale", "sales", "market", "marketing", "cs", "service", "support2",
    "hrsystem", "ehr", "wps", "wechat", "wx", "weixin", "dingtalk",
    # 地域/环境
    "bj", "sh", "gz", "sz", "cd", "nj", "hb", "hn", "bj2", "sh2",
    "cn", "cn2", "hk", "sg", "us", "eu", "idc", "idc2",
    "devops", "ops", "devtest", "sit", "uat2", "fat", "pre2", "gray",
    # 数字后缀常见
    "www2", "www3", "web2", "web3", "mail4", "app2", "app3", "m2", "m3",
    "api4", "api5", "cdn3", "img3", "file2", "down", "upload", "static3",
])

BUILTIN_WORDS = WORDS_STANDARD  # 默认标准级, 保持向后兼容

# 爆破等级 -> (字典, 是否做二级组合, 建议并发)
LEVELS = {
    "fast":     (WORDS_FAST,     False, 150),
    "standard": (WORDS_STANDARD, False, 150),
    "deep":     (WORDS_DEEP,     True,  250),
}

# 二级组合时, 只把这些"环境/系统"后缀接到主前缀后面, 避免笛卡尔积爆炸.
# 例: api-dev, mail-oa, web-test —— 这类组合在企业内网最常见.
COMBO_SUFFIXES = [
    "dev", "test", "uat", "sit", "fat", "qa", "pre", "prod", "stage",
    "bak", "old", "new", "admin", "api", "web", "2", "3", "01", "int",
]


def _idna(domain: str) -> str:
    """中文域名(.政务/.中国 等)转 punycode, 供 URL / DNS 使用.

    纯 ASCII 域名原样返回; 用标准库 idna 编解码器, 编不出来就返回空串
    (调用方据此跳过, 避免 ASCII 编码异常把整个阶段打断)。
    """
    d = (domain or "").strip()
    if not d:
        return ""
    try:
        d.encode("ascii")
        return d                       # 本来就是 ASCII
    except UnicodeEncodeError:
        pass
    try:
        return d.encode("idna").decode("ascii")
    except Exception:
        return ""


def collect_from_crtsh(domain: str) -> set[str]:
    """证书透明度日志查询. crt.sh 经常慢/超时, 失败不影响整体流程."""
    q = _idna(domain)
    if not q:
        log.info("crt.sh 跳过非 ASCII 域名: %s", domain)
        return set()
    try:
        items = webclient.http_get_json(CRTSH_API.format(domain=q), timeout=25)
        subs = set()
        for item in items:
            name = item.get("name_value", "")
            # name_value 可能一行多个域名(换行分隔)
            for n in name.split("\n"):
                n = n.strip().lower()
                if n.endswith(q) and "*" not in n:
                    subs.add(n)
        log.info("crt.sh [%s]: %d 个子域名", domain, len(subs))
        return subs
    except Exception as e:
        log.warning("crt.sh 查询 %s 失败: %s", domain, e)
        return set()


def collect_from_fofa(domains, email: str, key: str) -> set[str]:
    """FOFA 捞子域名 —— 多个主域名合并成**一次**请求, 避免触发限流."""
    subs: set[str] = set()
    if isinstance(domains, str):
        domains = [domains]
    ds = [d for d in domains if d]
    if not ds:
        return subs
    try:
        rows = fofa.query_multi_domains(ds, email, key, fields="domain")
        for r in rows:
            d = (r.get("domain") or "").lower()
            for dom in ds:
                if d.endswith(dom):
                    subs.add(d)
                    break
        log.info("FOFA 子域名(%d 个主域合并查询): %d 个子域名", len(ds), len(subs))
    except Exception as e:
        log.warning("FOFA 子域名查询失败: %s", e)
    return subs


def load_wordlist(path: str | None, level: str = "standard") -> list[str]:
    """加载字典. 配了外部文件优先用文件; 否则按等级选内置字典."""
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                words = [line.strip() for line in f if line.strip()]
            log.info("加载外部字典 %d 个前缀", len(words))
            return words or BUILTIN_WORDS
        except OSError as e:
            log.warning("字典文件读取失败(%s), 使用内置字典", e)
    words, _, _ = LEVELS.get(level, LEVELS["standard"])
    return list(words)


def expand_combos(words: list[str], max_combos: int = 4000) -> list[str]:
    """生成二级组合前缀 (api-dev / web-test ...), 用于深度爆破.

    只对前 N 个主前缀做组合, 并限制总数, 避免单域名候选数爆炸
    (300 前缀 × 16 后缀 = 4800, 单域名可接受; 多了会拖慢整体).
    """
    combo: list[str] = []
    for w in words[:200]:
        for suf in COMBO_SUFFIXES:
            combo.append(f"{w}-{suf}")
            if len(combo) >= max_combos:
                return combo
    return combo


async def _wildcard_ips(domain: str, timeout: int = 5) -> set[str]:
    """泛解析探测: 用两个随机前缀去解析.

    域名配了 `*.example.com -> 1.2.3.4` 时, 字典里 60 个前缀会**全部**
    "解析成功", 台账瞬间多出 60 个假子域名 —— 这是子域名爆破最经典的坑。
    这里先探出泛解析命中的 IP, 后面的爆破结果凡是解析到这些 IP 的全部丢弃。
    """
    ips: set[str] = set()
    loop = asyncio.get_running_loop()
    for _ in range(2):
        host = "amwc%s.%s" % (secrets.token_hex(5), domain)
        try:
            ip = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, host),
                timeout=timeout)
            if ip:
                ips.add(ip)
        except Exception:
            continue
    return ips


def brute_dns(domain: str, words: list[str], concurrency: int = 100) -> set[str]:
    """DNS 字典爆破. 先探测泛解析, 命中泛解析 IP 的结果一律丢弃.

    中文域名(如 xxx.政务)先转 punycode 再解析, 结果保留原文形式返回,
    否则 socket.gethostbyname 会因 ASCII 编码限制直接失败。
    """
    base = _idna(domain)
    if not base:
        log.info("DNS 爆破跳过非 ASCII 域名: %s", domain)
        return set()
    candidates = [f"{w}.{base}" for w in words]

    async def resolve(sem: asyncio.Semaphore, sub: str) -> tuple[str, str] | None:
        async with sem:
            loop = asyncio.get_running_loop()
            try:
                ip = await asyncio.wait_for(
                    loop.run_in_executor(None, socket.gethostbyname, sub),
                    timeout=5)
                return (sub, ip)
            except Exception:
                return None

    async def run() -> set[str]:
        wildcard = await _wildcard_ips(base)
        if wildcard:
            log.warning("DNS 爆破 [%s]: 检测到泛解析(随机前缀 -> %s), "
                        "命中这些 IP 的结果会被过滤",
                        domain, ", ".join(sorted(wildcard)))
        sem = asyncio.Semaphore(concurrency)
        out: set[str] = set()
        dropped = 0
        for r in await asyncio.gather(*[resolve(sem, c) for c in candidates]):
            if not r:
                continue
            sub, ip = r
            if ip in wildcard:
                dropped += 1
                continue
            out.add(sub)
        if dropped:
            log.info("DNS 爆破 [%s]: 过滤泛解析假结果 %d 个, 保留 %d 个",
                     domain, dropped, len(out))
        return out

    alive = asyncutil.run(run())
    log.info("DNS 爆破 [%s]: %d 个存活", domain, len(alive))
    return alive


def resolve_alive(subdomains: set[str], concurrency: int = 100) -> dict[str, str]:
    """批量解析子域名 -> IP, 返回 {子域名: IP}."""
    async def resolve_one(sem: asyncio.Semaphore, sub: str) -> tuple[str, str] | None:
        async with sem:
            loop = asyncio.get_running_loop()
            try:
                ip = await asyncio.wait_for(
                    loop.run_in_executor(None, socket.gethostbyname, sub), timeout=5)
                return (sub, ip)
            except Exception:
                return (sub, "")  # 解析失败也记录, 说明域名存在但可能没解析

    async def run() -> dict[str, str]:
        sem = asyncio.Semaphore(concurrency)
        tasks = [resolve_one(sem, s) for s in subdomains]
        out = {}
        for r in await asyncio.gather(*tasks):
            if r:
                out[r[0]] = r[1]
        return out

    return asyncutil.run(run())


def collect_subdomains(domains: list[str], email: str, key: str,
                       wordlist_path: str | None = None,
                       level: str = "standard") -> dict[str, str]:
    """主入口: 汇总三条渠道的子域名并解析, 返回 {子域名: IP}.

    level: fast / standard / deep, 控制字典规模和是否做二级组合爆破.
    """
    all_subs: set[str] = set(domains)   # 主域名本身也要
    for d in domains:
        all_subs |= collect_from_crtsh(d)

    # FOFA 走合并查询: N 个主域名 = 1 次 API 请求(逐个查会触发限流)
    all_subs |= collect_from_fofa(domains, email, key)

    words, do_combo, conc = LEVELS.get(level, LEVELS["standard"])
    words = load_wordlist(wordlist_path, level)
    if do_combo and not wordlist_path:   # 外挂字典时不自动组合, 免得超出用户预期
        extra = expand_combos(words)
        log.info("[爆破] %s 级 + 二级组合 %d 个, 共 %d 前缀",
                 level, len(extra), len(words) + len(extra))
        words = list(words) + extra
    else:
        log.info("[爆破] %s 级, %d 前缀", level, len(words))

    for d in domains:
        all_subs |= brute_dns(d, words, concurrency=conc)

    log.info("合计 %d 个候选子域名, 开始解析...", len(all_subs))
    return resolve_alive(all_subs)
