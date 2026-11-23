# -*- coding: utf-8 -*-
"""资产存活复检（只验证"还活着吗"，不新增资产）

和整轮扫描的区别:
  - 不跑 FOFA / 备案 / 子域名爆破 / 全端口扫描 —— 不产生新资产, 不发外部查询
  - 只对台账已有资产做一次轻量探测: 端口做 TCP 握手, 域名做 DNS 解析
  - 产出只是状态变更(存活 / 下线)与时间戳, 分类、标题等人工维护的字段一律不碰

判定口径(避免误杀):
  open      TCP 三次握手成功   -> 存活
  closed    收到 RST, 端口确实关了 -> 下线
  filtered  超时无响应(防火墙 DROP / 链路丢包) -> **保持原状态**
            这类目标从公网看不通、但服务可能只对内网开放, 直接判死会误伤
  域名解析成功 -> 存活; 解析失败 -> 原存活则下线, 原本待验证则保持待验证
"""
from __future__ import annotations
import asyncio
import logging
import socket
import threading
import time

from . import asyncutil, portscan, store

log = logging.getLogger("asset_monitor")

LOCK = threading.Lock()
PROGRESS: dict[int, dict] = {}

DEFAULT_TIMEOUT = 3
DEFAULT_CONCURRENCY = 200


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _update(pid: int, **kw):
    with LOCK:
        p = PROGRESS.get(pid)
        if p is not None:
            p.update(kw)


def _bump(pid: int):
    with LOCK:
        p = PROGRESS.get(pid)
        if p is not None:
            p["done"] = p.get("done", 0) + 1


def get_status(pid: int) -> dict:
    with LOCK:
        p = PROGRESS.get(pid)
        return dict(p) if p else {}


def is_running(pid: int) -> bool:
    with LOCK:
        p = PROGRESS.get(pid)
        return bool(p and p.get("running"))


def _ascii_host(host: str) -> str:
    """中文域名要转 punycode, 否则 gethostbyname 直接抛 UnicodeError."""
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        return host


async def _probe_ports(pid: int, rows: list[dict], timeout: int,
                       concurrency: int) -> list[tuple]:
    sem = asyncio.Semaphore(concurrency)      # 必须在协程内创建(Py3.8)

    async def one(r):
        try:
            res = await portscan.probe_port(r["ip"], int(r["port"]), sem, timeout)
            state = res.get("state") or "filtered"
        except Exception:
            state = "filtered"
        _bump(pid)
        return (r["id"], state)

    return await asyncio.gather(*[one(r) for r in rows])


async def _probe_domains(pid: int, rows: list[dict], timeout: int,
                         concurrency: int) -> list[tuple]:
    sem = asyncio.Semaphore(concurrency)
    loop = asyncio.get_event_loop()

    async def one(r):
        host = _ascii_host(r["asset"])
        try:
            async with sem:
                await asyncio.wait_for(
                    loop.run_in_executor(None, socket.gethostbyname, host), timeout)
            ok = True
        except Exception:
            ok = False
        _bump(pid)
        return (r["id"], ok)

    return await asyncio.gather(*[one(r) for r in rows])


def run(pid: int, scope: str = "all", timeout: int = DEFAULT_TIMEOUT,
        concurrency: int = DEFAULT_CONCURRENCY) -> dict:
    """阻塞执行一次复检, 返回统计。前端通过 get_status 看进度。"""
    rows = store.recheck_targets(pid, scope)
    ports = [r for r in rows if r["atype"] == "端口" and r["ip"] and r["port"]]
    doms = [r for r in rows if r["atype"] == "域名" and r["asset"]]
    total = len(ports) + len(doms)
    _update(pid, phase="探测中", done=0, total=total, running=True,
            started_at=_now(), result=None, error="")
    log.info("[复检] 项目 %d: 端口 %d 条 / 域名 %d 条", pid, len(ports), len(doms))

    port_state: dict[int, str] = {}
    dom_ok: dict[int, bool] = {}

    if ports:
        t0 = time.time()
        for rid, st in asyncutil.run(_probe_ports(pid, ports, timeout, concurrency)):
            port_state[rid] = st
        log.info("[复检] 端口探测完成 %d 条, 用时 %.1fs", len(ports), time.time() - t0)

    if doms:
        _update(pid, phase="解析域名")
        for rid, ok in asyncutil.run(_probe_domains(pid, doms, timeout,
                                                    min(concurrency, 100))):
            dom_ok[rid] = ok

    _update(pid, phase="写回结果")
    now = _now()
    by_id = {r["id"]: r for r in rows}
    changes: list[dict] = []
    stat = {"open": 0, "closed": 0, "filtered": 0, "dns_ok": 0, "dns_fail": 0}

    def push(rid, status, verified, offline_at, last_seen):
        old = by_id[rid]
        if (old["status"] == status
                and int(old["verified"] or 0) == int(verified)
                and (old["offline_at"] or "") == (offline_at or "")):
            return
        changes.append({"id": rid, "status": status, "verified": verified,
                        "offline_at": offline_at or "", "last_seen": last_seen})

    for rid, st in port_state.items():
        old = by_id[rid]
        if st == "open":
            stat["open"] += 1
            push(rid, "alive", 1, "", now)
        elif st == "closed":
            stat["closed"] += 1
            push(rid, "offline", int(old["verified"] or 0),
                 old["offline_at"] or now, None)
        else:
            stat["filtered"] += 1          # 无响应: 保持原状态, 不误杀

    for rid, ok in dom_ok.items():
        old = by_id[rid]
        if ok:
            stat["dns_ok"] += 1
            push(rid, "alive", 1, "", now)
        else:
            stat["dns_fail"] += 1
            if old["status"] == "alive":
                push(rid, "offline", int(old["verified"] or 0),
                     old["offline_at"] or now, None)

    changed = store.recheck_apply(pid, changes)
    result = {
        "total": total, "ports": len(ports), "domains": len(doms),
        "open": stat["open"], "closed": stat["closed"],
        "filtered": stat["filtered"],
        "dns_ok": stat["dns_ok"], "dns_fail": stat["dns_fail"],
        "changed": changed,
        "alive_after": sum(1 for x in changes if x["status"] == "alive"),
        "offline_after": sum(1 for x in changes if x["status"] == "offline"),
        "finished_at": now,
    }
    _update(pid, phase="完成", running=False, result=result)
    log.info("[复检] 完成: 可达 %d / 明确关闭 %d / 无响应 %d / 变更 %d 条",
             stat["open"] + stat["dns_ok"], stat["closed"] + stat["dns_fail"],
             stat["filtered"], changed)
    return result


def run_async(pid: int, scope: str = "all") -> bool:
    """后台线程启动复检。该项目已在跑(扫描或复检)则返回 False。"""
    with LOCK:
        p = PROGRESS.get(pid)
        if p and p.get("running"):
            return False
        PROGRESS[pid] = {"running": True, "phase": "准备", "done": 0, "total": 0,
                         "started_at": _now(), "result": None, "error": ""}
    from . import pipeline
    if pipeline.is_running(pid):
        with LOCK:
            PROGRESS[pid]["running"] = False
            PROGRESS[pid]["error"] = "项目正在完整扫描，请等扫描结束"
        return False

    def worker():
        try:
            run(pid, scope)
        except Exception as e:
            log.exception("[复检] 项目 %s 异常: %s", pid, e)
            _update(pid, running=False, phase="失败", error=str(e))

    threading.Thread(target=worker, daemon=True).start()
    return True
