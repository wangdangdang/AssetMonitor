# -*- coding: utf-8 -*-
"""CDN 识别: 判断域名解析出来的 IP 是不是 CDN 边缘节点

为什么要做:
  域名走 CDN 时, DNS 返回的是边缘节点 IP, 不是客户真实服务器。
  如果拿这个 IP 当客户资产扫端口、入库, 台账里就会出现
  「阿里云的 IP 算成客户资产」这种硬伤 —— 客户一眼看出数据不可信。

判定两路(任一命中即视为 CDN, 覆盖绝大多数场景):
  1. CNAME 指向 CDN 厂商的域名后缀(kunlun.com / cdntip.com / cloudflare.net ...)
  2. HTTP 响应头里有 CDN 特征(CF-RAY / X-Cache / Via / Server: cloudflare)

CNAME 用 DoH(DNS over HTTPS)查, 不需要装 dnspython, 也不依赖系统 nslookup。
"""
from __future__ import annotations
import threading
import time

from . import webclient
from .targets import root_domain

# 阿里云 DoH, 返回 JSON, 比系统 DNS 稳定且可编程
DOH_URL = "https://dns.alidns.com/resolve"

# ---------- 通用 CDN 厂商 -> CNAME 后缀 ----------
CDN_SUFFIXES = [
    ("阿里云 CDN", ["kunlun.com", "kunlungr.com", "alikunlun.com",
                    "alicdn.com", "kunluncan.com"]),
    ("腾讯云 CDN", ["cdntip.com", "dnsv1.com", "tencdns.com",
                    "qcloudcdn.com", "cdnqcloud.com"]),
    ("网宿 CDN", ["wscdns.com", "wsdvs.com", "chinacache.com",
                  "wscdns.net", "lxdns.com"]),
    ("百度云 CDN", ["bdydns.com", "bcecdn.com", "bdcdn.com"]),
    ("华为云 CDN", ["hwcdn.net", "cdnmyhw.com"]),
    ("金山云 CDN", ["ksyuncdn.com", "ksyuncs.com"]),
    ("UCloud CDN", ["ucloudcdn.com", "ucdn.cn"]),
    ("七牛 CDN", ["qiniudns.com", "qncdn.com", "qbox.me", "clouddn.com"]),
    ("又拍云 CDN", ["upaiyun.com", "upcdn.net"]),
    ("白山云 CDN", ["baishancloud.com", "bsclink.cn"]),
    ("帝联 CDN", ["dnion.com"]),
    ("Cloudflare", ["cloudflare.net", "cloudflare.com", "cdn.cloudflare.net"]),
    ("Akamai", ["akamaiedge.net", "akamai.net", "akamaitechnologies.com",
                "edgesuite.net", "edgekey.net", "akamaiedge.com"]),
    ("Fastly", ["fastly.net", "fastlylb.net", "fastly-edge.com"]),
    ("AWS CloudFront", ["cloudfront.net"]),
    ("Azure CDN", ["azureedge.net", "azurefd.net", "msecnd.net"]),
    ("Google CDN", ["googlehosted.com", "gvt1.com"]),
    ("腾讯云 EdgeOne", ["edgeone.com", "eo.dnse.com"]),
]

# ---------- 大厂自建 CDN 域名 ----------
# 这些不是第三方服务商, 而是各公司自己的加速域名。
# 对"我们扫描的客户"而言, 解析到这些域名同样意味着 IP 不是客户自有服务器。
SELF_BUILT_CDN = [
    ("阿里自建 CDN", ["tbcache.com", "taobaocdn.com", "tanx.com"]),
    ("京东自建 CDN", ["qianxun.com", "jdcdn.com", "360buyimg.com"]),
    ("网易自建 CDN", ["163jiasu.com", "127.net", "nosdn.127.net"]),
    ("腾讯自建 CDN", ["gtimg.com", "qpic.cn", "qlogo.cn"]),
    ("百度自建 CDN", ["bdstatic.com", "bdimg.com", "bcebos.com"]),
    ("360 自建 CDN", ["qhcdn.com", "qhimg.com", "qhmsg.com"]),
    ("字节自建 CDN", ["bytecdn.cn", "pstatp.com", "bytedance.com"]),
    ("新浪自建 CDN", ["sinaimg.cn", "sinaedge.com"]),
    ("B 站自建 CDN", ["hdslb.com", "bilivideo.com", "biliapi.net"]),
    ("美团自建 CDN", ["meituan.net", "sankuai.com"]),
]

# ---------- 响应头特征 ----------
# (厂商, 头名, 值里需包含的关键字; 空字符串表示该头存在即命中)
HEADER_RULES = [
    ("Cloudflare", "cf-ray", ""),
    ("Cloudflare", "server", "cloudflare"),
    ("AWS CloudFront", "via", "cloudfront"),
    ("AWS CloudFront", "x-cache", "cloudfront"),
    ("AWS CloudFront", "x-amz-cf-id", ""),
    ("Akamai", "via", "akamai"),
    ("Akamai", "x-akamai-transformed", ""),
    ("Fastly", "x-served-by", "cache-"),
    ("Fastly", "via", "varnish"),
    ("Azure CDN", "x-azure-ref", ""),
    ("阿里云 CDN", "ali-swift-global-savetime", ""),
    ("阿里云 CDN", "x-cache", "aliyun"),
    ("腾讯云 CDN", "x-nws-log-uuid", ""),
    ("网宿 CDN", "x-cache-lookup", "cache"),
]

_lock = threading.Lock()
_last_dns_ts = 0.0
DNS_MIN_INTERVAL = 0.15      # DoH 查询间隔, 别把公共 DNS 打急


def _dns_throttle():
    global _last_dns_ts
    with _lock:
        now = time.time()
        wait = DNS_MIN_INTERVAL - (now - _last_dns_ts)
        if wait > 0:
            time.sleep(wait)
            now = time.time()
        _last_dns_ts = now


def cname_of(host: str, timeout: int = 6) -> str:
    """用 DoH 查 CNAME 记录, 查不到返回空串."""
    if not host:
        return ""
    _dns_throttle()
    try:
        data = webclient.http_get_json(
            DOH_URL, params={"name": host, "type": "CNAME"}, timeout=timeout)
        for ans in data.get("Answer") or []:
            if int(ans.get("type") or 0) == 5:      # 5 = CNAME
                return (ans.get("data") or "").rstrip(".").lower()
    except Exception:
        return ""
    return ""


def vendor_from_cname(cname: str) -> str:
    """CNAME 后缀匹配 CDN 厂商(含大厂自建 CDN)."""
    if not cname:
        return ""
    c = cname.lower().rstrip(".")
    for vendor, suffixes in CDN_SUFFIXES + SELF_BUILT_CDN:
        for suf in suffixes:
            if c == suf or c.endswith("." + suf):
                return vendor
    return ""


def _same_root(a: str, b: str) -> bool:
    ra, rb = root_domain(a), root_domain(b)
    return bool(ra) and ra == rb


def vendor_from_headers(headers: dict) -> str:
    """响应头里的 CDN 特征."""
    if not headers:
        return ""
    h = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    for vendor, name, needle in HEADER_RULES:
        val = h.get(name)
        if val is None:
            continue
        if not needle or needle in val:
            return vendor
    return ""


def detect(host: str, headers: dict | None = None) -> tuple[bool, str, str]:
    """判定 host 是否落在第三方/CDN 上.

    返回 (是否 CDN, 厂商或托管方, 判定依据)。

    判定顺序:
      1. CNAME 命中已知 CDN/自建 CDN 后缀
      2. **CNAME 跨根域** —— 指向完全不同的域名, 说明不是客户自己托管
         (这条能兜住所有规则表覆盖不到的 CDN/SaaS, 是最通用的信号)
      3. 响应头特征
    """
    cname = cname_of(host)
    if cname:
        v = vendor_from_cname(cname)
        if v:
            return True, v, "CNAME -> %s" % cname
        if not _same_root(host, cname):
            other = root_domain(cname) or cname
            return True, "第三方托管(%s)" % other, "CNAME 跨域 -> %s" % cname

    v = vendor_from_headers(headers or {})
    if v:
        return True, v, "响应头特征"

    return False, "", ""
