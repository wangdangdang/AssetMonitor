# -*- coding: utf-8 -*-
"""域名解析记录采集 (A / AAAA / CNAME / MX / NS / TXT)

为什么不用 DoH: 这台服务器上 https://dns.alidns.com 是直接被 reset 的
(国内对 DoH 端点的常见干扰), urllib 和 requests 都在 TLS 握手阶段被掐断,
所以 DoH 只能当备选。主用 **UDP 53 直连公共 DNS**, 自己拼 DNS 报文、自己解,
不依赖 dnspython —— 服务器上装没装 bind-utils 都能跑。

查询顺序: 223.5.5.5(阿里) -> 119.29.29.29(腾讯) -> 8.8.8.8,
UDP 被截断(TC 标志)时自动重试 TCP; 全部失败再退回系统解析(只拿得到 A/AAAA)。

一条记录 = (域名, 类型, 值)。CNAME 链会展开成多条记录(A 查询的 Answer 里
常带 CNAME + A, 这里按各自真实类型分别入库), 便于日更对比。
"""
from __future__ import annotations

import json
import logging
import random
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger("asset_monitor")

SERVERS = ("223.5.5.5", "119.29.29.29", "8.8.8.8")
DOH_URL = "https://dns.alidns.com/resolve"      # 备选, 多数国内行/云主机上不可用

# 主域名查全套(含邮件/权威/文本), 子域名只查解析类 —— 省一半以上请求
FULL_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")
CORE_TYPES = ("A", "AAAA", "CNAME")

TYPE_CODE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
CODE_TYPE = {v: k for k, v in TYPE_CODE.items()}

TIMEOUT = 5
CONCURRENCY = 8


# ---------------- 报文编解码 ----------------
def _encode_name(name: str) -> bytes:
    out = b""
    for part in name.strip(".").split("."):
        if not part:
            continue
        b = part.encode("idna")
        if len(b) > 63:
            raise ValueError("label too long: %s" % part)
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _read_name(data: bytes, off: int) -> tuple[str, int]:
    """解域名, 处理压缩指针(0xC0)."""
    labels = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data):
            return ".".join(labels), end
        ln = data[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:                      # 压缩指针 -> 12 位偏移
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            jumped = True
            hops += 1
            if hops > 32:
                break
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("latin-1"))
        off += 1 + ln
    return ".".join(labels), end


def _build_query(qname: str, qtype: int, tid: int) -> bytes:
    hdr = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    return hdr + _encode_name(qname) + struct.pack(">HH", qtype, 1)


def _parse(data: bytes) -> tuple[int, list[dict]]:
    """返回 (flags, 记录列表). 记录: {rtype, value, ttl}."""
    if len(data) < 12:
        return 0, []
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    off = 12
    for _ in range(qd):                            # 跳过 Question
        _, off = _read_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = _read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rd = data[off:off + rdlen]
        off += rdlen
        name = CODE_TYPE.get(rtype)
        if not name:
            continue
        try:
            if rtype == 1 and rdlen == 4:
                v = socket.inet_ntoa(rd)
            elif rtype == 28 and rdlen == 16:
                v = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype in (2, 5):
                v, _ = _read_name(data, off - rdlen)
                v = v.rstrip(".").lower()
            elif rtype == 15:                      # MX: 2 字节优先级 + 域名
                pref = struct.unpack(">H", rd[:2])[0]
                host, _ = _read_name(data, off - rdlen + 2)
                v = ("%d %s" % (pref, host.rstrip(".").lower())).strip()
            elif rtype == 16:                      # TXT: 多个长度前缀串
                p = 0
                chunks = []
                while p < len(rd):
                    ln = rd[p]
                    chunks.append(rd[p + 1:p + 1 + ln].decode("utf-8", "replace"))
                    p += 1 + ln
                v = "".join(chunks).strip()
            else:
                continue
        except Exception:
            continue
        if v:
            out.append({"rtype": name, "value": v, "ttl": int(ttl)})
    return flags, out


# ---------------- 三种传输 ----------------
def _udp(qname: str, qtype: int, server: str, timeout: float) -> bytes | None:
    tid = random.randint(0, 65535)
    pkt = _build_query(qname, qtype, tid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
        return data
    except Exception:
        return None
    finally:
        s.close()


def _tcp(qname: str, qtype: int, server: str, timeout: float) -> bytes | None:
    tid = random.randint(0, 65535)
    pkt = _build_query(qname, qtype, tid)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((server, 53))
        s.sendall(struct.pack(">H", len(pkt)) + pkt)
        head = s.recv(2)
        if len(head) < 2:
            return None
        ln = struct.unpack(">H", head)[0]
        buf = b""
        while len(buf) < ln:
            part = s.recv(ln - len(buf))
            if not part:
                break
            buf += part
        return buf
    except Exception:
        return None
    finally:
        s.close()


def _doh(qname: str, qtype: str, timeout: float) -> list[dict]:
    qs = urllib.parse.urlencode({"name": qname, "type": qtype})
    req = urllib.request.Request(DOH_URL + "?" + qs,
                                 headers={"User-Agent": "AssetMonitor/dns"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return []
    if int(data.get("Status") or 0) != 0:
        return []
    out = []
    for a in data.get("Answer") or []:
        t = CODE_TYPE.get(int(a.get("type") or 0))
        v = str(a.get("data") or "").strip()
        if not t or not v:
            continue
        if t in ("CNAME", "NS"):
            v = v.rstrip(".").lower()
        elif t == "MX":
            v = v.rstrip(".").strip().lower()
        elif t == "TXT" and len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        out.append({"rtype": t, "value": v, "ttl": int(a.get("TTL") or 0)})
    return out


# ---------------- 对外 ----------------
def _to_ascii(name: str) -> str:
    """中文域名(.政务/.中国)转 punycode; 已 ASCII 的原样返回."""
    name = (name or "").strip().strip(".").lower()
    if not name:
        return ""
    try:
        name.encode("ascii")
        return name
    except UnicodeEncodeError:
        try:
            return name.encode("idna").decode("ascii")
        except Exception:
            return ""


def query(name: str, rtype: str, timeout: float = TIMEOUT) -> list[dict]:
    """查单个域名的一种记录, 返回 [{rtype, value, ttl}]."""
    qname = _to_ascii(name)
    if not qname or rtype not in TYPE_CODE:
        return []
    qtype = TYPE_CODE[rtype]

    for server in SERVERS:
        data = _udp(qname, qtype, server, timeout)
        if not data:
            continue
        flags, recs = _parse(data)
        if flags & 0x0200:                      # TC: 被截断, 改走 TCP 拿全
            data = _tcp(qname, qtype, server, timeout)
            if data:
                _flags, recs = _parse(data)
        if recs:
            return recs
        if (flags >> 11) & 0xF == 0:            # NOERROR 且确实没记录 -> 不再换服务器问
            return []

    # UDP 全挂(极端网络): 退系统解析, 只有地址类
    if rtype in ("A", "AAAA"):
        fam = socket.AF_INET if rtype == "A" else socket.AF_INET6
        try:
            info = socket.getaddrinfo(qname, None, fam, socket.SOCK_STREAM)
            vals = sorted({x[4][0] for x in info})
            if vals:
                return [{"rtype": rtype, "value": v, "ttl": 0} for v in vals]
        except Exception:
            pass
    # 最后再试一次 DoH(有些机器反着来: 53 被封、443 通)
    return _doh(qname, rtype, timeout)


def _one(job: tuple[str, str]) -> list[dict]:
    name, rtype = job
    return [{"domain": name, **rec} for rec in query(name, rtype)]


def collect(names, full_types_for=None, concurrency: int = CONCURRENCY) -> list[dict]:
    """批量采集解析记录.

    names           : 待查域名列表(主域名 + 子域名)
    full_types_for  : 其中要查全套类型的(通常传主域名集合), 其余只查 A/AAAA/CNAME;
                      不传则全部查全套

    返回 [{domain, rtype, value, ttl}], 已去重、按域名排序。
    """
    seen_name: dict[str, str] = {}
    for n in names or []:
        k = _to_ascii(str(n))
        if k and k not in seen_name:
            seen_name[k] = str(n).strip()

    if full_types_for is None:
        full = set(seen_name)
    else:
        full = {_to_ascii(str(x)) for x in full_types_for}

    jobs: list[tuple[str, str]] = []
    for qname, orig in seen_name.items():
        types = FULL_TYPES if qname in full else CORE_TYPES
        for t in types:
            jobs.append((orig, t))

    if not jobs:
        return []

    workers = max(1, min(int(concurrency or CONCURRENCY), 16))
    rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for part in pool.map(_one, jobs):
            rows.extend(part)

    # 去重: 同一 (域名, 类型, 值) 只留一条(A 查询和 CNAME 查询可能带回同一 CNAME)
    uniq: dict[tuple, dict] = {}
    for r in rows:
        uniq[(r["domain"].lower(), r["rtype"], r["value"])] = r
    out = sorted(uniq.values(), key=lambda r: (r["domain"], r["rtype"], r["value"]))
    log.info("[解析] %d 个域名 / %d 次查询 -> %d 条记录",
             len(seen_name), len(jobs), len(out))
    return out


def cname_of(name: str) -> str:
    """取首个 CNAME 目标(给 CDN 判定用), 查不到返回空串."""
    for r in query(name, "CNAME"):
        if r["rtype"] == "CNAME":
            return r["value"]
    return ""
