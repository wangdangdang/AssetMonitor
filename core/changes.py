# -*- coding: utf-8 -*-
"""资产变化推送文案。

口径: 每轮扫描的结果和「人工确认过的台账」对比, 有不一致就提醒人去确认,
确认了才写进台账。没确认的同一个资产只提醒一次, 不会每天刷屏。
"""
from __future__ import annotations
import time

LABEL = {"new": "新发现", "back": "恢复上线", "gone": "疑似下线"}


def _short(s: str, n: int = 40) -> str:
    s = (s or "").replace("\n", " ").replace("\r", " ").strip()
    return s if len(s) <= n else s[:n] + "…"


def _line(e: dict) -> str:
    asset = str(e.get("asset") or "").strip()
    bits = [asset]
    if e.get("atype"):
        bits.append(str(e["atype"]))
    svc = " ".join(x for x in (str(e.get("service") or ""),
                               str(e.get("banner") or "")) if x)
    if svc:
        bits.append(_short(svc, 30))
    if e.get("title"):
        bits.append(_short(str(e["title"]), 36))
    if e.get("domain") and e.get("domain") != asset:
        bits.append("归属 " + str(e["domain"]))
    line = " · ".join(bits)
    if not int(e.get("verified") or 0):
        line += "（第三方数据，未实测）"
    return "- " + line


def build_ok_text(project_name: str, run_id: str, asset_n: int,
                  ledger_total: int = 0) -> str:
    """本轮没有变化时的短消息: 让人知道跑完了, 又不啰嗦。"""
    return "\n".join([
        "### ✅ 采集完成 · 无资产变化",
        "**项目**：" + (project_name or "-"),
        "**检测时间**：" + time.strftime("%Y-%m-%d %H:%M"),
        "**本轮**：采集 %d 条 · 已确认台账 %d 条" % (int(asset_n), int(ledger_total)),
        "",
        "和已确认台账一致，没有需要人工确认的变化。",
    ])


def build_change_text(project_name: str, run_id: str, chg: dict,
                      ledger_total: int = 0, url: str = "",
                      max_items: int = 25) -> str:
    """拼「资产发生变化，需人工确认」的群消息(markdown)。"""
    news = list(chg.get("fresh_new") or []) + list(chg.get("fresh_back") or [])
    gones = list(chg.get("fresh_gone") or [])
    no_change = not news and not gones
    lines = [
        "### ⚠️ 资产发生变化，需人工确认",
        "**项目**：" + (project_name or "-"),
        "**检测时间**：" + time.strftime("%Y-%m-%d %H:%M"),
        "**对比基线**：已确认台账（在册 %d 条），不是上一轮扫描" % int(ledger_total or 0),
        "",
    ]
    if no_change:
        lines.append("本轮没有发现与已确认台账不一致的资产。")
        return "\n".join(lines)

    back_n = len(chg.get("fresh_back") or [])
    lines.append("**本轮变化：新增 %d ｜ 恢复上线 %d ｜ 疑似下线 %d**"
                 % (len(chg.get("fresh_new") or []), back_n, len(gones)))
    if news:
        lines += ["", "**➕ 新发现/恢复上线 %d 条**" % len(news)]
        lines += [_line(e) for e in news[:max_items]]
        if len(news) > max_items:
            lines.append("- …另有 %d 条，请到平台查看" % (len(news) - max_items))
    if gones:
        lines += ["", "**➖ 疑似下线 %d 条**（本轮没扫到，先不自动标下线）" % len(gones)]
        lines += [_line(e) for e in gones[:max_items]]
        if len(gones) > max_items:
            lines.append("- …另有 %d 条，请到平台查看" % (len(gones) - max_items))

    total = int(chg.get("pending") or 0)
    lines += [
        "",
        "---",
        "**这 %d 条变化需要人工确认**：确认后才落到台账（新资产入册 / 疑似下线出册）。"
        % (len(news) + len(gones)),
    ]
    if total > len(news) + len(gones):
        lines.append("（另有 %d 条历史待确认本次未重复提醒）"
                     % (total - len(news) - len(gones)))
    if len(news) + len(gones) > 50:
        lines.append("变化集中（超过 50 条），多半是首次接入或大范围调整，"
                     "可在「待确认」页点**全部确认纳入**一次性建立基线。")
    lines += [
        "确认后才纳入台账；不确认的不会每天重复报。",
    ]
    if url:
        lines.append("处理入口：" + url + " → 项目 → **待确认**")
    else:
        lines.append("处理入口：平台 → 项目 → **待确认**")
    return "\n".join(lines)
