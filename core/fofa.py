# -*- coding: utf-8 -*-
"""FOFA API 封装 (零依赖, urllib 实现)

高级会员权限说明:
  - size 最大 10000
  - 支持 icp="xxx" 备案号查询(本工具反查资产的核心手段)
  - 支持 icp_name="公司名" 按备案单位名称查询
"""
from __future__ import annotations
import base64
import logging
import os
import threading
import time
import urllib.error

from . import webclient

log = logging.getLogger("asset_monitor")

FOFA_API = "https://fofa.info/api/v1/search/all"
# 账号信息接口: 只校验 key + 读配额, 不消耗查询次数
FOFA_INFO_API = "https://fofa.info/api/v1/info/my"

# ---------- 全局限速 ----------
# FOFA 的 API 有 QPS 限制, 连打会被限流, 反复触发会被判滥用**封 IP**。
# 任意两次 API 调用强制间隔 MIN_INTERVAL 秒(全局锁, 多项目并发扫也会排队)。
# 可用环境变量 FOFA_INTERVAL 调整(会员高可调小, 但别低于 1 秒)。
MIN_INTERVAL = float(os.environ.get("FOFA_INTERVAL") or 1.5)

# 出现在 errmsg 里就当作"被限流", 走退避重试而不是直接失败
_RATE_HINTS = ("频率", "过快", "频繁", "too many", "too frequent", "rate limit",
               "limit exceeded", "429", "禁止访问", "被封", "封禁")

_call_lock = threading.Lock()
_last_call_ts = 0.0


def _throttle():
    """阻塞到距离上次调用满 MIN_INTERVAL 秒."""
    global _last_call_ts
    with _call_lock:
        now = time.time()
        wait = MIN_INTERVAL - (now - _last_call_ts)
        if wait > 0:
            time.sleep(wait)
            now = time.time()
        _last_call_ts = now


def _looks_rate_limited(msg: str) -> bool:
    m = (msg or "").lower()
    return any(k in m for k in _RATE_HINTS)


def _call_api(params: dict, timeout: int, query: str,
              retries: int = 3) -> dict:
    """带限速 + 限流退避的单次 API 调用."""
    last_msg = ""
    for attempt in range(retries):
        _throttle()
        try:
            data = webclient.http_get_json(FOFA_API, params=params,
                                           timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code in (429, 403, 503):
                wait = 5 * (attempt + 1)
                log.warning("FOFA HTTP %s(请求过快/受限), %d 秒后重试 (%d/%d)",
                            e.code, wait, attempt + 1, retries)
                time.sleep(wait)
                last_msg = "HTTP %s" % e.code
                continue
            raise RuntimeError("FOFA 请求失败: HTTP %s %s"
                               % (e.code, getattr(e, "reason", "")))

        if not data.get("error"):
            return data

        msg = str(data.get("errmsg") or "")
        if _looks_rate_limited(msg) and attempt < retries - 1:
            wait = 5 * (attempt + 1)
            log.warning("FOFA 限流(%s), %d 秒后重试 (%d/%d)",
                        msg, wait, attempt + 1, retries)
            time.sleep(wait)
            last_msg = msg
            continue
        if _looks_rate_limited(msg):
            raise RuntimeError(
                "FOFA 持续限流(%s): 已重试 %d 次仍失败。"
                "说明请求频率超过账号配额, 建议把请求间隔调大"
                "(环境变量 FOFA_INTERVAL, 当前 %.1f 秒), 或过几分钟再试。"
                % (msg, retries, MIN_INTERVAL))
        raise RuntimeError("FOFA 查询失败: %s (查询语句: %s)" % (msg, query))

    raise RuntimeError("FOFA 多次重试仍失败: %s" % last_msg)

# 默认取这些字段: 主机/IP/端口/协议/域名/备案号/标题/服务器指纹/最后更新时间
DEFAULT_FIELDS = "host,ip,port,protocol,domain,icp,title,server,lastupdatetime"

# C 段查询专用: 带上归属信息, 用来判断这段到底是不是客户的
CIDR_FIELDS = ("host,ip,port,protocol,domain,title,server,"
               "org,as_organization,country_name")

# 探测备案语法权限用的空查询(必然查不到数据, 只用来看接口是否放行)
ICP_PROBE_QUERY = 'icp="京ICP备00000000号"'
# 账号信息接口不可用时的兜底验证查询
PING_QUERY = 'domain="example.com"'


def _b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("utf-8")


def fofa_query(query: str, email: str, key: str,
               fields: str = DEFAULT_FIELDS, size: int = 5000,
               page: int = 1, timeout: int = 60) -> list[dict]:
    """执行一次 FOFA 查询, 返回字典列表(字段名->值). 出错抛异常."""
    params = {
        "email": email,
        "key": key,
        "qbase64": _b64(query),
        "fields": fields,
        "size": size,
        "page": page,
    }
    data = _call_api(params, timeout, query)

    field_names = fields.split(",")
    rows = []
    for item in data.get("results", []):
        # results 是二维数组, 和 fields 一一对应
        rows.append(dict(zip(field_names, item)))
    log.info("FOFA 查询 [%s] 返回 %d 条", query[:80], len(rows))
    return rows


def query_by_icp(icp_number: str, email: str, key: str) -> list[dict]:
    """按备案号查资产.

    关键: FOFA 的 icp= 是**精确匹配**, 备案号带 -1/-2/-3 后缀的记录查不到。
    而一个主体把几十个网站挂在同一个备案号下、各带一个后缀, 是常态。
    所以这里把 -1 ~ -9 用 OR 拼成一条查询, 只消耗 1 次配额。
    """
    icp_number = (icp_number or "").strip()
    if not icp_number:
        return []
    if "-" in icp_number:          # 已经带后缀, 直接精确查
        return fofa_query(f'icp="{icp_number}"', email, key, size=10000)
    q = f'icp="{icp_number}"'
    q += "".join(f' || icp="{icp_number}-{i}"' for i in range(1, 10))
    log.info("备案号查询(含 -1~-9 后缀展开): %s", icp_number)
    return fofa_query(q, email, key, size=10000)


def query_by_cert(org_name: str, email: str, key: str) -> list[dict]:
    """按 SSL 证书里的组织名查.

    OV/EV 证书的 subject 里带公司全称, 即使站点页面没显示备案号,
    也能通过 cert= 捞出来, 是 icp= / icp_name= 之外的重要补充。
    """
    org_name = (org_name or "").strip()
    if not org_name:
        return []
    return fofa_query(f'cert="{org_name}"', email, key, size=10000)


def query_by_cert_org(org_name: str, email: str, key: str) -> list[dict]:
    """按 SSL 证书 subject 里的 Organization(O) 字段精确查资产.

    与 cert="xxx"(整张证书内容模糊匹配)不同, cert.subject.org= 只匹配
    subject 的组织名, 精度更高: 能捞到页面没显示备案号、但用了本单位
    OV/EV 证书的站点, 且不会把证书链里带类似字样的无关站点带回来。
    例: cert.subject.org="某省文化和旅游厅"
    """
    org_name = (org_name or "").strip()
    if not org_name:
        return []
    return fofa_query(f'cert.subject.org="{org_name}"', email, key, size=10000)


def query_by_company(icp_name: str, email: str, key: str) -> list[dict]:
    """按备案单位名称查资产. FOFA 支持用 icp_name 直接搜公司名."""
    return fofa_query(f'icp_name="{icp_name}"', email, key, size=10000)


def query_by_domain(domain: str, email: str, key: str,
                    fields: str = DEFAULT_FIELDS) -> list[dict]:
    """按主域名查关联资产(含子域名)."""
    return fofa_query(f'domain="{domain}"', email, key, fields=fields, size=10000)


def query_by_cidr(cidr: str, email: str, key: str) -> list[dict]:
    """按 C 段查资产, 例如 1.2.3.0/24."""
    return fofa_query(f'ip="{cidr}"', email, key, size=10000)


def query_multi_domains(domains, email: str, key: str,
                        fields: str = DEFAULT_FIELDS,
                        size: int = 10000) -> list[dict]:
    """一次查多个主域名 (OR 拼接).

    资产测绘时一个公司常有十几个主域名, 逐个查就是十几次 API 请求,
    很容易触发 FOFA 限流。合并成一次只消耗 1 次配额。
    """
    ds = []
    for d in domains or []:
        d = (d or "").strip()
        if d and d not in ds:
            ds.append(d)
    if not ds:
        return []
    if len(ds) == 1:
        return fofa_query(f'domain="{ds[0]}"', email, key,
                          fields=fields, size=size)
    q = " || ".join('domain="%s"' % d for d in ds)
    log.info("多域名合并查询 %d 个域名(合并为 1 次请求): %s",
             len(ds), ", ".join(ds))
    rows = fofa_query(q, email, key, fields=fields, size=size)
    if len(rows) >= size:
        log.warning("合并查询返回 %d 条已达 size=%d 上限, 部分域名可能被截断",
                    len(rows), size)
    return rows


def query_multi_ips(ips, email: str, key: str,
                    size: int = 10000, batch: int = 20) -> list[dict]:
    """按 IP 查这台机器上挂的域名, 用的是 ip= 语法(不是 domain=).

    方向与 query_multi_domains 正好相反:
      - domain="x"  : 已知域名, 问"它有哪些子域名/资产"
      - ip="x"      : 已知 IP(备案里登记的), 问"这台机器上跑了哪些站点"

    为什么 IP 反查域名更可信: 域名 → IP 会被 CDN 带偏(解析到边缘节点,
    那台机器上一堆别人的站); IP → 域名问的是"此刻落在这个 IP 上、
    FOFA 抓到的站点", 不受 CDN 解析影响。

    batch: 每次请求合并多少个 IP。FOFA 的 qbase64 走 URL, 太长会被拒,
    默认 20 个一批, 6~20 个 IP 时只消耗 1 次配额。
    """
    xs: list[str] = []
    for x in ips or []:
        x = (x or "").strip()
        if x and x not in xs:
            xs.append(x)
    if not xs:
        return []
    out: list[dict] = []
    for i in range(0, len(xs), batch):
        chunk = xs[i:i + batch]
        if len(chunk) == 1:
            q = 'ip="%s"' % chunk[0]
        else:
            q = " || ".join('ip="%s"' % x for x in chunk)
            log.info("IP 反查域名 %d 个 IP(合并为 1 次请求): %s",
                     len(chunk), ", ".join(chunk))
        out.extend(fofa_query(q, email, key, fields=CIDR_FIELDS, size=size))
    return out


def query_multi_cidrs(cidrs, email: str, key: str,
                      size: int = 10000) -> list[dict]:
    """一次查多个 C 段 (OR 拼接), 并带回 IP 归属信息.

    归属(org / as_organization)用来判断"这段是不是客户的" ——
    云主机同 /24 段里大量是别人的机器, 不确认归属就扫会把人家资产算成客户的。
    """
    cs = []
    for c in cidrs or []:
        c = (c or "").strip()
        if c and c not in cs:
            cs.append(c)
    if not cs:
        return []
    if len(cs) == 1:
        return fofa_query(f'ip="{cs[0]}"', email, key,
                          fields=CIDR_FIELDS, size=size)
    q = " || ".join('ip="%s"' % c for c in cs)
    log.info("多 C 段合并查询 %d 个网段(合并为 1 次请求): %s",
             len(cs), ", ".join(cs))
    rows = fofa_query(q, email, key, fields=CIDR_FIELDS, size=size)
    if len(rows) >= size:
        log.warning("C 段合并查询返回 %d 条已达 size=%d 上限, 可能被截断",
                    len(rows), size)
    return rows


# ==================== 测试 FOFA Key ====================

def _fmt_exc(e: Exception) -> str:
    """把 urllib / socket 异常转成人能看懂的提示(零 import, 按类名判断)."""
    name = type(e).__name__
    s = str(e)
    if name == "HTTPError":
        return "HTTP %s %s" % (getattr(e, "code", "?"),
                               getattr(e, "reason", ""))
    if name == "URLError":
        return "网络不通：%s" % getattr(e, "reason", s)
    if name in ("TimeoutError", "timeout"):
        return "请求超时（连不上 FOFA 服务器）"
    return s


def _translate(msg: str) -> str:
    """常见 FOFA 报错中文化 + 补一句原因说明."""
    m = msg.lower()
    table = [
        ("invalid email or key", "邮箱或 API Key 不正确（两端不一致）"),
        ("账号无效", "账号无效：Key 可能已重置，或账号被禁用"),
        ("account invalid", "账号无效：Key 可能已重置，或账号被禁用"),
        ("not enough", "账户余额/配额不足"),
        ("free query", "免费查询额度已用完"),
        ("invalid", "参数无效：%s" % msg),
        ("401", "认证失败（401）：email 或 key 有误"),
        ("403", "权限不足（403）：当前账号无权调用该接口/语法"),
        ("404", "接口不存在（404）：FOFA API 地址可能已变更"),
        ("timed out", "请求超时：连不上 FOFA 服务器"),
        ("网络不通", "无法连接 fofa.info：检查网络、代理或防火墙"),
    ]
    for kw, cn in table:
        if kw in m:
            return cn
    return msg


def _num(v) -> str:
    """配额数值格式化: -1 / 超大数 视为不限."""
    if v is None or v == "":
        return "—"
    try:
        n = int(v)
        if n < 0 or n > 100000000:
            return "不限"
        return f"{n:,}"
    except (TypeError, ValueError):
        return str(v)


def _vip_label(data: dict) -> str:
    """从 /info/my 返回里拼出会员等级描述."""
    cat = str(data.get("category") or "").strip()
    if cat:
        return cat
    lvl = data.get("vip_level")
    if isinstance(lvl, str) and lvl.strip() and lvl.strip() not in ("0", ""):
        return lvl.strip()
    if lvl not in (None, "", 0, "0", False):
        return {1: "普通会员", 2: "高级会员", 3: "SVIP",
                4: "企业会员"}.get(int(lvl) if str(lvl).isdigit() else 0,
                                  f"VIP 会员 (level {lvl})")
    if data.get("isvip") in (True, 1, "1", "true", "True"):
        return "VIP 会员"
    return "免费用户 / 未识别"


def _probe_icp(email: str, key: str, timeout: int) -> dict:
    """真实跑一条 icp= 语法(size=1), 确认账号是否有备案反查权限.

    这一步会消耗 1 次查询次数(查不到数据, 只验证接口是否放行).
    """
    try:
        fofa_query(ICP_PROBE_QUERY, email, key, fields="host",
                   size=1, timeout=timeout)
        return {"icp_ok": True,
                "icp_msg": "支持 icp= 备案语法，备案反查可用"}
    except Exception as e:
        s = str(e).lower()
        if any(k in s for k in ("权限", "vip", "会员", "not allowed",
                                "permission", "403", "unauthorized")):
            return {"icp_ok": False,
                    "icp_msg": "不支持 icp= 备案语法（需要高级会员及以上）"}
        return {"icp_ok": None,
                "icp_msg": "未能判定：" + _translate(str(e))[:120]}


def _fallback(email: str, key: str, out: dict, timeout: int) -> dict:
    """/info/my 不可用时的兜底: 用一次 size=1 的查询直接验证 key 是否有效."""
    try:
        fofa_query(PING_QUERY, email, key, fields="host",
                   size=1, timeout=timeout)
        out["ok"] = True
        out["msg"] = "连接成功，API Key 有效"
        out["detail"] = [{"k": "验证方式", "v": "轻量查询（size=1）"}]
        out["hint"] = ("账号信息接口 /info/my 未响应，已用一次真实查询验证通过；"
                       "会员等级与配额请到 fofa.info 个人中心查看。"
                       "测试使用输入框当前值，不写入数据库，确认后请点「保存账号」。")
        out.update(_probe_icp(email, key, timeout))
    except Exception as e:
        out["error"] = _translate(_fmt_exc(e))
        out["hint"] = ("FOFA 账号信息接口和查询接口都连不上，常见原因："
                       "① email / key 填错或带空格 ② 本机网络无法访问 fofa.info（需代理）"
                       "③ 账号被禁用或 Key 已重置。")
    return out


def test_key(email: str, key: str, probe_icp: bool = True,
             timeout: int = 15) -> dict:
    """测试 FOFA API Key —— 给「设置」页的测试按钮用.

    返回统一结构:
      ok        bool    key 是否有效
      msg       str     成功时的一句话结论
      detail    list    账号信息 [{k:标签, v:值}, ...], 前端逐行渲染
      error     str     失败时的错误原因
      hint      str     排查建议
      icp_ok    bool/None   icp= 备案语法是否可用
      icp_msg   str
      raw       dict    /info/my 原始返回(排查用)
    """
    out = {"ok": False, "msg": "", "detail": [], "error": "", "hint": "",
           "icp_ok": None, "icp_msg": "", "raw": {}}

    email = (email or "").strip()
    key = (key or "").strip()
    if not email or not key:
        out["error"] = "FOFA 邮箱或 API Key 为空"
        out["hint"] = "先在上方填好账号；若数据库里已存过账号，也可先点「保存账号」再测试。"
        return out

    # ---------- 1. 账号信息接口(不消耗查询次数) ----------
    try:
        data = webclient.http_get_json(
            FOFA_INFO_API, params={"email": email, "key": key},
            timeout=timeout)
        if not isinstance(data, dict):
            raise ValueError("返回格式异常")
    except Exception as e:
        log.warning("FOFA /info/my 不可用(%s), 回退到查询验证", _fmt_exc(e))
        return _fallback(email, key, out, timeout)

    out["raw"] = data
    if data.get("error"):
        out["error"] = _translate(str(data.get("errmsg") or "未知错误"))
        out["hint"] = ("到 fofa.info → 个人中心 → API 文档 核对 email 与 Key；"
                       "注意复制时不要带前后空格，Key 重置后旧值会立即失效。")
        return out

    # ---------- 2. 解析账号信息 ----------
    vip = _vip_label(data)
    detail = [
        {"k": "绑定邮箱", "v": data.get("email") or email},
    ]
    uname = data.get("f_name") or data.get("username") or data.get("name")
    if uname:
        detail.append({"k": "用户名", "v": uname})
    detail.append({"k": "会员等级", "v": vip})
    for label, keys in (
        ("剩余查询次数", ("remain_api_query", "remain_query")),
        ("剩余数据条数", ("remain_api_data",)),
        ("剩余免费查询", ("remain_free_query",)),
        ("F 币 / 积分", ("coin", "fofa_point")),
    ):
        for k in keys:
            if data.get(k) not in (None, ""):
                detail.append({"k": label, "v": _num(data.get(k))})
                break

    out["ok"] = True
    out["msg"] = "连接成功，API Key 有效"
    out["detail"] = detail
    out["hint"] = ("测试使用输入框中的当前值，不写入数据库；"
                   "确认无误后点「保存账号」生效。备案语法探测会消耗 1 次查询次数。")

    # ---------- 3. 备案语法权限探测 ----------
    if probe_icp:
        out.update(_probe_icp(email, key, timeout))
    return out

