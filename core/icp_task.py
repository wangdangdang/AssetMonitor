# -*- coding: utf-8 -*-
"""ICP 备案查询的异步任务封装。

查询要过滑块+分页, 单次要几秒到几十秒, 所以放后台线程跑, 前端轮询进度。
任务状态存进程内存(重启即清空), 结果可导出 CSV / 导入到某项目的种子池。
"""
from __future__ import annotations
import logging
import random
import threading
import time

from . import icp_query

log = logging.getLogger("asset_monitor")

LOCK = threading.Lock()
# 任务字典: id -> {running, phase, done, total, rows, error, meta, started_at}
TASKS: dict = {}
# 最多保留多少个历史任务, 超了从最旧的删(防内存膨胀)
MAX_TASKS = 30


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _new_id() -> str:
    return time.strftime("%H%M%S") + "-" + str(int(time.time() * 1000) % 100000)


def start(keyword: str, qtype: str = "web", kind: str = "company",
          max_pages: int = 20) -> tuple[bool, str, str]:
    """启动查询。返回 (是否启动, task_id, 错误信息)。同时只允许一个任务在跑。"""
    keyword = (keyword or "").strip()
    if not keyword:
        return False, "", "查询词不能为空"
    with LOCK:
        for tid, t in TASKS.items():
            if t.get("running"):
                return False, "", "已有查询任务在进行中, 请等它结束"
        tid = _new_id()
        TASKS[tid] = {
            "running": True, "phase": "准备", "done": 0, "total": 0,
            "rows": [], "error": "", "started_at": _now(),
            "meta": {"keyword": keyword, "qtype": qtype, "kind": kind,
                     "qtype_label": icp_query.QTYPE_LABEL.get(qtype, qtype),
                     "kind_label": icp_query.KIND_LABEL.get(kind, kind)},
        }
        # 清理旧任务
        finished = [k for k, v in TASKS.items() if not v.get("running")]
        for k in finished[:-MAX_TASKS]:
            TASKS.pop(k, None)

    def progress(done, total, msg):
        with LOCK:
            t = TASKS.get(tid)
            if t:
                t["done"], t["total"], t["phase"] = done, total, msg

    def worker():
        try:
            log.info("[ICP查询] 开始: %s / %s / %s", kind, qtype, keyword)
            res = icp_query.query(keyword, qtype, kind, max_pages=max_pages,
                                  progress=progress)
            with LOCK:
                t = TASKS.get(tid)
                if not t:
                    return
                t["rows"] = res.get("rows") or []
                t["total"] = res.get("total") or 0
                t["running"] = False
                if res.get("ok"):
                    t["phase"] = "完成"
                    t["error"] = ""
                else:
                    t["phase"] = "失败"
                    t["error"] = res.get("error") or "查询失败"
            log.info("[ICP查询] 完成: %s -> %d 条", keyword, len(res.get("rows") or []))
        except Exception as e:
            log.exception("[ICP查询] 任务 %s 异常: %s", tid, e)
            with LOCK:
                t = TASKS.get(tid)
                if t:
                    t["running"], t["phase"], t["error"] = False, "失败", str(e)

    threading.Thread(target=worker, daemon=True).start()
    return True, tid, ""


def start_plan(plan: dict) -> tuple[bool, str, str]:
    """启动一个"计划任务": 可含多个公司名 × 多个资产类型, 跑完可选 webhook 推送。

    plan: {
      keywords: [str], qtypes: [str], kind: str, max_pages: int,
      query_interval: int,  # 每组查询之间等待秒数(默认30), 防官方接口限流
      notify: {"type": "dingtalk|wecom", "webhook": str}, label: str,
    }
    多个组合串行查询(全进程仍只允许一个 ICP 查询在跑), 结果直接合并, 不去重
    (接口返回多少条就留多少条, 包括接口分页自身造成的重复)。
    每组之间按 query_interval 等待, 等待时 phase 显示倒计时供前端观察。
    """
    keywords = [str(x).strip() for x in (plan.get("keywords") or []) if str(x).strip()]
    qtypes = [str(x).strip() for x in (plan.get("qtypes") or []) if str(x).strip()]
    kind = str(plan.get("kind") or "company")
    max_pages = int(plan.get("max_pages") or 20)
    # 查询间隔: 默认30秒; 允许0(不等待), 上限600秒; 非法值回落30
    try:
        query_interval = int(plan.get("query_interval", 30))
    except (TypeError, ValueError):
        query_interval = 30
    query_interval = max(0, min(query_interval, 600))
    notify_cfg = plan.get("notify") or {}
    label = str(plan.get("label") or "ICP定时监测")
    if not keywords:
        return False, "", "至少填写一个公司名/查询词"
    if not qtypes:
        return False, "", "至少勾选一个资产类型"
    pairs = [(kw, qt) for kw in keywords for qt in qtypes]

    with LOCK:
        for tid0, t in TASKS.items():
            if t.get("running"):
                return False, "", "已有查询任务在进行中, 请等它结束"
        tid = _new_id()
        TASKS[tid] = {
            "running": True, "phase": "准备", "done": 0, "total": len(pairs),
            "rows": [], "error": "", "started_at": _now(),
            "meta": {
                "keyword": "、".join(keywords), "keywords": keywords,
                "qtypes": qtypes, "qtype": "/".join(qtypes), "kind": kind,
                "label": label, "query_interval": query_interval,
                "qtype_label": "/".join(icp_query.QTYPE_LABEL.get(q, q) for q in qtypes),
                "kind_label": icp_query.KIND_LABEL.get(kind, kind),
            },
        }
        finished = [k for k, v in TASKS.items() if not v.get("running")]
        for k in finished[:-MAX_TASKS]:
            TASKS.pop(k, None)

    def progress(pair_i, pair_n, done, total, msg):
        with LOCK:
            t = TASKS.get(tid)
            if t:
                t["done"] = pair_i
                t["total"] = pair_n
                t["phase"] = "第%d/%d组 · %s" % (pair_i + 1, pair_n, msg)

    def worker():
        rows, errs = [], []
        pairs_done = 0
        try:
            for pair_i, (kw, qt) in enumerate(pairs):
                qlabel = icp_query.QTYPE_LABEL.get(qt, qt)
                # 第一组直接查; 之后每组先等待, 避免查太快被限流/验证码异常。
                # 等待时长在 query_interval ~ query_interval*1.6 之间随机:
                # 固定节拍是典型的机器行为, 容易被备案接口的风控识别。
                if pair_i > 0 and query_interval > 0:
                    wait_s = query_interval + random.randint(
                        0, max(1, int(query_interval * 0.6)))
                    for left in range(wait_s, 0, -1):
                        progress(pairs_done, len(pairs), 0, 0,
                                 "等待 %ds 后查 %s / %s" % (left, kw, qlabel))
                        time.sleep(1)
                progress(pairs_done, len(pairs), 0, 0, "%s / %s" % (kw, qlabel))
                log.info("[ICP计划] 查询: %s / %s (第%d/%d组)",
                         kw, qt, pair_i + 1, len(pairs))
                sub = lambda d, t, m, _n=pairs_done: progress(_n, len(pairs), d, t, m)
                res = icp_query.query(kw, qt, kind, max_pages=max_pages, progress=sub)
                rows.extend(res.get("rows") or [])
                if not res.get("ok") and res.get("error"):
                    errs.append("%s/%s: %s" % (kw, qt, res["error"]))
                pairs_done += 1
                progress(pairs_done, len(pairs), 0, 0, "%s / %s 完成" % (kw, qlabel))
            # 不去重: 接口返回多少条就留多少条(含接口分页自身塞进来的重复),
            # 用户要看的就是原始条数, 去重会人为把数字压小。
            err_text = "；".join(errs)
            with LOCK:
                t = TASKS.get(tid)
                if not t:
                    return
                t["rows"] = rows
                t["done"] = len(pairs)
                t["total"] = len(pairs)
                t["running"] = False
                t["error"] = err_text
                t["phase"] = "完成" if not errs else "完成(部分失败)"
            log.info("[ICP计划] 完成: %d 组 -> %d 条(原始, 未去重)", len(pairs), len(rows))
            # webhook 推送交给调度层(app.py)统一处理: 那里持有每个任务的基线快照,
            # 才能做"首次全量 / 之后只推差异"。此处只负责查询。
        except Exception as e:
            log.exception("[ICP计划] 任务 %s 异常: %s", tid, e)
            with LOCK:
                t = TASKS.get(tid)
                if t:
                    t["rows"] = rows
                    t["running"], t["phase"], t["error"] = False, "失败", str(e)

    threading.Thread(target=worker, daemon=True).start()
    return True, tid, ""


# ---------- 基线快照 / 差异化推送 ----------
def snapshot(rows: list) -> list:
    """把一批备案结果压成可持久化的精简快照(只留做对比与展示的字段)。"""
    out = []
    for r in rows or []:
        out.append({
            "类型": str(r.get("类型") or ""),
            "名称": str(r.get("名称") or ""),
            "备案号": str(r.get("备案号") or ""),
            "主办单位": str(r.get("主办单位") or ""),
        })
    return out


def _row_key(r: dict) -> tuple:
    return (str(r.get("类型") or ""), str(r.get("名称") or ""),
            str(r.get("备案号") or ""))


def diff_snapshot(cur_rows: list, base_rows: list | None) -> dict:
    """与上次基线对比。base_rows=None 表示首次, 此时全部算新增(full=True)。

    返回 {full, added, removed, same, cur, base}:
      added/removed 为精简 dict 列表(带 类型/名称/备案号/主办单位)。
    """
    cur = snapshot(cur_rows)
    if base_rows is None:
        return {"full": True, "added": cur, "removed": [], "same": cur,
                "cur": cur, "base": []}
    base = snapshot(base_rows)
    ck = {_row_key(r) for r in cur}
    bk = {_row_key(r) for r in base}
    added = [r for r in cur if _row_key(r) not in bk]
    removed = [r for r in base if _row_key(r) not in ck]
    return {"full": False, "added": added, "removed": removed,
            "same": [r for r in cur if _row_key(r) in bk],
            "cur": cur, "base": base}


def _fmt_row(r: dict) -> str:
    """推送明细一行: 公司(主办单位) | 类型 | 名称 | 备案号。"""
    return "%s | %s | %s | %s" % (
        r.get("主办单位", "") or "-", r.get("类型", ""),
        r.get("名称", ""), r.get("备案号", ""))


def build_push_text(meta: dict, d: dict, err: str, max_full: int = 200,
                    mode: str = "diff") -> str:
    """按差异结果拼 markdown 文案。
    mode='diff'(默认): 首次/无基线推全量, 之后只列新增+减少;
    mode='full': 每次都推全部结果明细(不受基线影响)。
    """
    label = str(meta.get("label") or meta.get("keyword") or "ICP定时监测")
    kws = meta.get("keywords") or ([meta["keyword"]] if meta.get("keyword") else [])
    qts = meta.get("qtypes") or []
    qlabel = "/".join(icp_query.QTYPE_LABEL.get(q, q) for q in qts)
    added, removed = d["added"], d["removed"]
    lines = [
        "### ICP备案定时监测 · " + label,
        "**公司名**：" + "、".join(kws),
        "**资产类型**：" + qlabel,
        "**检测时间**：" + _now(),
    ]
    if mode == "full" or d["full"]:
        headline = ("**全量结果：共 %d 条**（每次推送全部）" if mode == "full"
                    else "**首次检测 · 全量结果：共 %d 条**") % len(d["cur"])
        lines.append(headline)
        lines.append("")
        show = d["cur"][:max_full]
        lines.append("**全部备案明细**：")
        for r in show:
            lines.append("- " + _fmt_row(r))
        if len(d["cur"]) > len(show):
            lines.append("- …另有 %d 条, 请到平台查看完整结果" %
                         (len(d["cur"]) - len(show)))
    else:
        lines.append("**本次共 %d 条 ｜ 新增 %d ｜ 减少 %d ｜ 未变 %d**" % (
            len(d["cur"]), len(added), len(removed), len(d["same"])))
        if added:
            lines.append("")
            lines.append("**➕ 新增 %d 条**：" % len(added))
            for r in added[:max_full]:
                lines.append("- " + _fmt_row(r))
        if removed:
            lines.append("")
            lines.append("**➖ 减少 %d 条**：" % len(removed))
            for r in removed[:max_full]:
                lines.append("- " + _fmt_row(r))
        if not added and not removed:
            lines.append("")
            lines.append("本次备案与上次相比**无变化**。")
    if err:
        lines.append("")
        lines.append("**部分查询失败**：" + err[:400])
    text = "\n".join(lines)
    if len(text) > 6000:
        text = text[:6000] + "\n\n…内容过长已截断, 请到平台查看完整结果"
    return text


def get_status(tid: str = "") -> dict:
    """查单个任务(不传 tid 则取最近一个)的状态, 不含 rows(太大)。"""
    with LOCK:
        if not tid:
            tid = next((k for k in reversed(list(TASKS.keys()))), "")
        t = TASKS.get(tid)
        if not t:
            return {"exists": False, "running": False, "phase": "", "id": tid}
        return {
            "exists": True, "id": tid,
            "running": bool(t.get("running")), "phase": t.get("phase", ""),
            "done": t.get("done", 0), "total": t.get("total", 0),
            "count": len(t.get("rows") or []), "error": t.get("error", ""),
            "meta": t.get("meta", {}), "started_at": t.get("started_at", ""),
        }


def get_result(tid: str = "") -> dict:
    """取任务完整结果(含 rows)。"""
    with LOCK:
        if not tid:
            tid = next((k for k in reversed(list(TASKS.keys()))), "")
        t = TASKS.get(tid)
        if not t:
            return {"rows": [], "error": "任务不存在", "meta": {}}
        return {"rows": list(t.get("rows") or []), "error": t.get("error", ""),
                "meta": t.get("meta", {}), "total": t.get("total", 0),
                "running": bool(t.get("running"))}


def to_seeds(rows: list) -> list:
    """把查询结果转成种子池条目(供导入项目)。网站取域名, APP/小程序取名称。"""
    out = []
    seen = set()
    for r in rows:
        name = str(r.get("名称") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        is_web = (r.get("类型") == "网站")
        title_parts = [x for x in (r.get("备案号"), r.get("主办单位"),
                                    r.get("单位性质")) if x]
        out.append({
            "asset": name,
            "atype": "域名" if is_web else "其他",
            "domain": name if is_web else "",
            "source": "工信部备案查询",
            "title": " | ".join(title_parts),
        })
    return out
