# -*- coding: utf-8 -*-
"""目标输入自动识别: 混合文本 -> IP / C段 / URL / 域名 / 公司名

设计目的: 用户不必先建项目、填一堆字段。往「快速收集」框里丢什么就扫什么:
  1.2.3.4               -> 直接全端口扫描, 不碰 FOFA
  example.com           -> 子域名 + FOFA + 端口
  某某科技有限公司       -> ICP 反查 -> 备案资产 -> 全链路
  10.0.0.0/24           -> C 段(受 cidr 阶段开关控制)
  https://a.com/x       -> 抽取 host 当域名
  a.com:8080            -> 域名 + 额外端口
同时负责收集阶段(stages)的默认值与解析。
"""
from __future__ import annotations
import json
import re
from urllib.parse import urlparse

IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
CIDR = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/(\d{1,2})$")
DOMAIN = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$", re.I)
CJK = re.compile(r"[\u4e00-\u9fa5]")
COMPANY_WORD = re.compile(
    r"(有限公司|股份|集团|科技|网络|信息|研究院|事务所|银行|大学|医院|中心)")

# 阶段开关: 空值(=旧项目兼容)或显式 dict 都支持
DEFAULT_STAGES = {
    "beian": True,       # ICP 备案反查
    "fofa": True,        # FOFA 域名/备案资产查询
    "subdomain": True,   # 子域名收集
    "dnsrec": True,      # 域名解析记录(A/AAAA/CNAME/MX/NS/TXT)
    "cidr": True,        # C 段(填了才生效, 可单独关)
    "portscan": True,    # 本地端口扫描
    "web": True,         # Web 服务识别(标题/指纹/favicon)
    "shodan": True,      # Shodan 补盲(填了 key 才生效)
    "auto_cidr": False,  # 从已发现 IP 自动推导 /24 并纳扫
}
STAGE_LABELS = {
    "beian": "备案反查", "fofa": "FOFA 查询", "subdomain": "子域名收集",
    "dnsrec": "解析记录", "cidr": "C 段", "portscan": "端口扫描",
    "web": "Web 服务识别", "shodan": "Shodan 补盲",
    "auto_cidr": "自动推导 C 段",
}


def is_ip(s: str) -> bool:
    if not IPV4.match(s):
        return False
    return all(0 <= int(x) <= 255 for x in s.split("."))


# 常见二级公共后缀(简化版 PSL). 没有它 www.a.com.cn 会被错误切成 com.cn
SECOND_LEVEL_SUFFIX = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "com.hk", "org.hk", "net.hk", "com.tw", "org.tw", "net.tw",
    "co.uk", "org.uk", "ac.uk", "co.jp", "or.jp", "ne.jp",
    "com.au", "net.au", "org.au", "co.kr", "or.kr", "com.sg",
    "com.my", "com.br", "co.in", "co.nz", "com.mo",
}

# 公共管理域后缀: 这些域下的二级域是"行政/机构父域", 三级域才是真正独立的
# 单位(whly.example.gov.cn=文旅厅, scjg.example.gov.cn=市场监管局, 互不隶属)。
# 绝不能像 com.cn 那样归并到二级, 否则 whly.example.gov.cn -> example.gov.cn,
# FOFA 一查 domain="example.gov.cn" 会把全省政府资产都捞进来。
PUBLIC_ADMIN_SUFFIX = {
    "gov.cn", "edu.cn", "ac.cn", "mil.cn", "gov.hk", "edu.hk",
    "gov.tw", "edu.tw", "gov.uk", "ac.uk",
}
WEB_PREFIXES = ("www", "web", "m", "wap")   # 剥离这些主机前缀后作为单位主域


def root_domain(host: str) -> str:
    """从任意主机名提取"可作为子域爆破/FOFA查询锚点"的主域.

    www.example.com            -> example.com
    a.b.example.com.cn         -> example.com.cn        (商业二级后缀: 归并到 eTLD+1)
    whly.example.gov.cn          -> whly.example.gov.cn     (政府域: 单位级, 不归并)
    www.whly.example.gov.cn      -> whly.example.gov.cn     (政府域: 只剥 www)
    example.gov.cn           -> example.gov.cn
    example.com                -> example.com
    1.2.3.4 / 空               -> ""
    """
    h = (host or "").strip().lower().strip(".")
    if not h or is_ip(h):
        return ""
    parts = h.split(".")
    if len(parts) <= 2:
        return h

    tail2 = ".".join(parts[-2:])
    # 政府/教育/军队等公共管理域: 二级是共享父域, 保留完整单位层级,
    # 只剥掉 www/web/m 这类主机前缀, 不再向上归并。
    if tail2 in PUBLIC_ADMIN_SUFFIX:
        if len(parts) >= 4 and parts[0] in WEB_PREFIXES:
            return ".".join(parts[1:])
        return h

    # 普通商业二级后缀: 归并到 eTLD+1 (例: a.b.example.com.cn -> example.com.cn)
    if tail2 in SECOND_LEVEL_SUFFIX and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def classify(raw: str) -> str:
    """返回 ip / cidr / domain / company / unknown / empty."""
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return "empty"
    if s.startswith(("http://", "https://")):
        try:
            host = urlparse(s).hostname or ""
        except Exception:
            return "unknown"
        return classify(host) if host else "unknown"
    # host:port, 如 1.2.3.4:8080 / example.com:8443
    if ":" in s and "/" not in s:
        host, sep, port = s.rpartition(":")
        if sep and port.isdigit() and host and classify(host) in ("ip", "domain"):
            return classify(host)
    m = CIDR.match(s)
    if m:
        ip = s.split("/")[0]
        if is_ip(ip) and 0 <= int(m.group(1)) <= 32:
            return "cidr"
    if is_ip(s):
        return "ip"
    if CJK.search(s) or COMPANY_WORD.search(s):
        return "company"
    if DOMAIN.match(s):
        return "domain"
    # 无点主机名(localhost / intranet 等)也当域名处理
    if re.match(r"^[a-z0-9][a-z0-9-]*$", s, re.I) and not s.isdigit():
        return "domain"
    return "unknown"


def parse_targets(text: str) -> dict:
    """按换行/逗号/分号切分, 逐条分类去重."""
    out = {"ips": [], "cidrs": [], "domains": [], "companies": [],
           "extra_ports": [], "unknown": [], "items": []}
    seen = set()
    for line in re.split(r"[,，;；\r\n]+", text or ""):
        raw = line.strip()
        if not raw:
            continue
        t = classify(raw)
        if t == "empty":
            continue
        value, port = raw, 0
        if "://" in raw:
            # URL 只取 host(+端口), 路径查询串丢弃
            try:
                u = urlparse(raw)
                value = (u.hostname or "").lower()
                port = u.port or 0
            except Exception:
                value = ""
            if not value:
                out["unknown"].append(raw)
                continue
            t = classify(value)
        elif t in ("ip", "domain") and ":" in raw and "/" not in raw:
            value, _, p = raw.rpartition(":")
            if p.isdigit():
                port = int(p)
        if port:
            out["extra_ports"].append(port)
        if t in ("ip", "domain", "cidr"):
            value = value.lower()
        key = (t, value)
        if key not in seen:
            seen.add(key)
            bucket = {"ip": "ips", "cidr": "cidrs", "domain": "domains",
                      "company": "companies", "unknown": "unknown"}[t]
            out[bucket].append(value)
        out["items"].append({"raw": raw, "type": t, "value": value,
                             "port": port})
    return out


def to_project_fields(parsed: dict) -> dict:
    """转成 pipeline 认识的项目字段."""
    return {
        "domains": ",".join(parsed["domains"]),
        "cidrs": ",".join(parsed["cidrs"]),
        "company": parsed["companies"][0] if parsed["companies"] else "",
        "companies": parsed["companies"],
        "ips": parsed["ips"],
        "extra_ports": parsed["extra_ports"],
    }


def summarize(parsed: dict) -> str:
    labels = [("ips", "IP"), ("domains", "域名"), ("companies", "公司名"),
              ("cidrs", "C 段"), ("unknown", "未识别")]
    parts = ["%d 个%s" % (len(parsed[k]), lb) for k, lb in labels
             if parsed[k]]
    return " · ".join(parts) if parts else "无有效目标"


def parse_stages(raw=None) -> dict:
    """阶段开关解析.

    None/空串  -> 全部默认开启(兼容没有 stages 字段的老项目)
    dict       -> 逐项覆盖
    逗号串      -> 只开启列出的项
    'none'     -> 全部关闭
    """
    if raw is None or raw == "":
        return dict(DEFAULT_STAGES)
    if isinstance(raw, dict):
        out = dict(DEFAULT_STAGES)
        for k in out:
            if k in raw:
                out[k] = bool(raw[k])
        return out
    if isinstance(raw, (list, tuple, set)):
        enabled = {str(x).strip() for x in raw}
        return {k: k in enabled for k in DEFAULT_STAGES}
    s = str(raw).strip()
    if s.startswith("{"):
        try:
            return parse_stages(json.loads(s))
        except Exception:
            return dict(DEFAULT_STAGES)
    if s.lower() == "none":
        return {k: False for k in DEFAULT_STAGES}
    enabled = {x.strip() for x in s.split(",") if x.strip()}
    if not enabled:
        return dict(DEFAULT_STAGES)
    return {k: k in enabled for k in DEFAULT_STAGES}


def stages_to_str(stages: dict) -> str:
    """序列化进数据库. 全关用 'none' 哨兵, 避免和'空=全开'混淆."""
    on = [k for k in DEFAULT_STAGES if stages.get(k)]
    return ",".join(on) if on else "none"
