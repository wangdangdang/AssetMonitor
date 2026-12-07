# -*- coding: utf-8 -*-
"""资产变化推送文案。

口径: 每轮扫描结束后, 把「本轮结果」和「人工确认过的台账」对比, 不一致的进待确认。
**不确认的每轮都会重报**, 直到人工确认或忽略 —— 变化不会被后面的轮次淹没。
文案尽量短: 一条消息能扫完, 别让人在群里读说明书。
"""
from __future__ import annotations


def _short(s: str, n: int = 34) -> str:
    s = (s or "").replace("\n", " ").replace("\r", " ").strip()
    return s if len(s) <= n else s[:n] + "…"


def _line(e: dict) -> str:
    asset = str(e.get("asset") or "").strip()
    bits = [asset]
    svc = " ".join(x for x in (str(e.get("service") or ""),
                               str(e.get("banner") or "")) if x)
    if svc:
        bits.append(_short(svc, 26))
    if e.get("title"):
        bits.append(_short(str(e["title"]), 24))
    # 资产本身就是这个域名的子域时, 「归属」是废话, 只给纯 IP 补归属
    dom = str(e.get("domain") or "")
    if dom and dom not in asset:
        bits.append("归属 " + dom)
    if not int(e.get("verified") or 0):
        bits.append("未实测")
    return "- " + " · ".join(b for b in bits if b)


def build_ok_text(project_name: str, run_id: str, asset_n: int,
                  ledger_total: int = 0) -> str:
    """没有待确认事项时的简报: 证明跑完了, 两行结束。"""
    return "\n".join([
        "### ✅ 采集完成 · 无待确认变化 · " + (project_name or "-"),
        "本轮采集 %d 条，与已确认台账（%d 条）一致。"
        % (int(asset_n), int(ledger_total)),
    ])


def build_change_text(project_name: str, run_id: str, chg: dict,
                      ledger_total: int = 0, url: str = "",
                      max_items: int = 12) -> str:
    """拼「资产变化待确认」消息(markdown)。

    chg["items"] 是当前**全部** pending 变更(每轮全量), fresh_* 只用来算
    "本轮"的数字。没有 items 时退回只用 fresh_*(兼容旧调用)。
    """
    items = chg.get("items")
    if items is None:
        fresh_gone = list(chg.get("fresh_gone") or [])
        goners = {id(x) for x in fresh_gone}
        items = (list(chg.get("fresh_new") or [])
                 + list(chg.get("fresh_back") or [])
                 + fresh_gone)
        for e in items:
            e.setdefault("change_type", "gone" if id(e) in goners else "new")

    news = [i for i in items if i.get("change_type") != "gone"]
    gones = [i for i in items if i.get("change_type") == "gone"]
    total = len(news) + len(gones)

    n_new = len(chg.get("fresh_new") or [])
    n_back = len(chg.get("fresh_back") or [])
    n_gone = len(chg.get("fresh_gone") or [])
    if n_new or n_back or n_gone:
        delta = "本轮 +%d · 疑似下线 %d" % (n_new + n_back, n_gone)
    else:
        delta = "本轮无新变化"

    lines = ["### ⚠️ 资产变化待确认 · " + (project_name or "-"),
             "%s ｜ **待确认共 %d 条**" % (delta, total)]

    if news:
        lines += ["", "**➕ 新增/恢复 %d**" % len(news)]
        lines += [_line(e) for e in news[:max_items]]
        if len(news) > max_items:
            lines.append("- …另有 %d 条" % (len(news) - max_items))
    if gones:
        lines += ["", "**➖ 疑似下线 %d**" % len(gones)]
        lines += [_line(e) for e in gones[:max_items]]
        if len(gones) > max_items:
            lines.append("- …另有 %d 条" % (len(gones) - max_items))

    lines.append("")
    tail = "确认后才入台账；**未确认的每轮重报**。"
    if total > max_items * 2:
        tail += "量大可在「待确认」页一次全部确认。"
    lines.append(tail)
    lines.append("处置：" + (url + " → 待确认" if url
                          else "平台 → 项目 → 待确认"))
    return "\n".join(lines)
