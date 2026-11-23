# -*- coding: utf-8 -*-
"""工信部 ICP 备案响应包解析.

把备案查询接口(queryByCondition)的响应整段贴进来, 自动提取域名/IP/备案号.
支持三种输入:
  1. 完整 HTTP 响应包(带请求头/响应头)
  2. 纯 JSON body
  3. curl 结果 / 带乱码前缀的文本 — 只要里面能找到 JSON 的主体即可

解析失败(不是备案响应)时返回空列表, 由调用方回退到普通文本导入.
"""
from __future__ import annotations
import ipaddress
import json
import logging

log = logging.getLogger("asset_monitor")


def _looks_like_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _extract_json_objects(text: str) -> list[str]:
    """扫描文本里所有大括号平衡的 {...} 块(跳过字符串内的括号).

    这样整段 HTTP 包里的请求体和响应体能被当成两个独立候选,
    而不是被当成一个从第一个 { 到最后一个 } 的坏串.
    """
    out: list[str] = []
    depth = 0
    start = -1
    in_str = False
    escaped = False
    for i, ch in enumerate(text):
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    out.append(text[start:i + 1])
                    start = -1
    return out


def parse_icp_response(text: str) -> tuple[list[dict], dict]:
    """解析备案响应, 返回 (资产条目列表, 元信息).

    元信息含 total/pages/unitName/mainLicence, 用于前端提示"还有几页没贴".
    """
    if not text or not text.strip():
        return [], {}
    raw = text.strip()

    # 扫描文本里所有"大括号平衡"的 JSON 候选块, 逐个尝试解析.
    # 用户常把整段 HTTP 包贴进来: 请求体是一个 JSON, 响应体又是一个 JSON,
    # 中间夹着 HTTP 头 —— 简单取"第一个{到最后一个}"会把两段粘起来导致失败.
    candidates = _extract_json_objects(raw)
    data = None
    for block in reversed(candidates):   # 响应体通常在后面, 优先试
        try:
            obj = json.loads(block)
        except (ValueError, TypeError):
            continue
        if (isinstance(obj, dict) and obj.get("success")
                and isinstance(obj.get("params"), dict)
                and isinstance((obj["params"]).get("list"), list)):
            data = obj
            break
    if data is None:
        return [], {}
    params = data.get("params") or {}
    rows = params.get("list") or []
    if not isinstance(rows, list) or not rows:
        return [], {}

    entries: list[dict] = []
    seen: set[str] = set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        domain = str(r.get("domain") or "").strip()
        if not domain or domain in seen:
            continue
        seen.add(domain)

        main_lic = str(r.get("mainLicence") or "").strip()
        svc_lic = str(r.get("serviceLicence") or "").strip()
        unit = str(r.get("unitName") or "").strip()
        nature = str(r.get("natureName") or "").strip()

        # 备案里的 domain 既可能是域名也可能是裸 IP, 分开处理
        is_ip = _looks_like_ip(domain)
        # title 里保留备案信息, 台账上一眼能看出是备案来的、属于谁
        title_parts = [x for x in (svc_lic or main_lic, unit, nature) if x]
        title = " | ".join(title_parts)

        entries.append({
            "atype": "域名" if not is_ip else "其他",
            "asset": domain,
            "domain": "" if is_ip else domain,
            "source": "工信部备案",
            "title": title,
            "ip": domain if is_ip else "",
            "port": 0,
            "service": "",
            "banner": "",
        })

    meta = {
        "total": params.get("total") or len(entries),
        "pages": params.get("pages") or 1,
        "page": params.get("pageNum") or 1,
        "unit": unit if rows and isinstance(rows[0], dict)
                else str(rows[0].get("unitName") or ""),
        "main_licence": main_lic if rows and isinstance(rows[0], dict) else "",
        "extracted": len(entries),
    }
    log.info("备案响应解析: 提取 %d 条资产 (响应共 %s 条, %s 页)",
             len(entries), meta["total"], meta["pages"])
    return entries, meta
