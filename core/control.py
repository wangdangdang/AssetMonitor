# -*- coding: utf-8 -*-
"""扫描任务的运行控制: 暂停 / 继续 / 停止

设计要点:
  - **暂停不是重做**: 扫描线程原地阻塞在 checkpoint, 恢复后从当前位置继续,
    不会重新扫已经扫过的端口
  - 停止是协作式的: 检查点抛 ScanStopped, pipeline 捕获后先把已收集的资产
    入库再结束, 不丢数据
  - 控制对象按 run_id 注册在内存里, 进程重启后自然失效(任务已是终态)
"""
from __future__ import annotations
import asyncio
import threading
import time


class ScanStopped(Exception):
    """用户停止任务时在检查点抛出."""


class RunControl:

    def __init__(self, run_id: str):
        self.run_id = run_id
        self._resume = threading.Event()
        self._resume.set()          # set = 放行, clear = 暂停
        self._stop = threading.Event()
        self.state = "running"      # running / paused / stopping
        self.created_at = time.time()

    # ---- 状态 ----
    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    @property
    def paused(self) -> bool:
        return not self._resume.is_set()

    def pause(self) -> bool:
        if self._stop.is_set():
            return False
        self.state = "paused"
        self._resume.clear()
        return True

    def resume(self) -> bool:
        if self._stop.is_set():
            return False
        self.state = "running"
        self._resume.set()
        return True

    def stop(self) -> bool:
        self.state = "stopping"
        self._stop.set()
        self._resume.set()          # 放行阻塞中的线程, 让它走到检查点抛异常
        return True

    # ---- 检查点 ----
    def checkpoint(self, poll: float = 0.2):
        """同步检查点: 暂停则原地等, 停止则抛 ScanStopped."""
        while not self._resume.is_set():
            if self._stop.is_set():
                raise ScanStopped()
            time.sleep(poll)
        if self._stop.is_set():
            raise ScanStopped()

    async def acheckpoint(self, poll: float = 0.2):
        """异步检查点: 给 asyncio 扫描器用."""
        while not self._resume.is_set():
            if self._stop.is_set():
                raise ScanStopped()
            await asyncio.sleep(poll)
        if self._stop.is_set():
            raise ScanStopped()


# ============ 全局注册表 ============
_LOCK = threading.Lock()
_CONTROLS: dict[str, RunControl] = {}


def register(run_id: str) -> RunControl:
    ctl = RunControl(run_id)
    with _LOCK:
        _CONTROLS[run_id] = ctl
    return ctl


def get(run_id: str) -> RunControl | None:
    with _LOCK:
        return _CONTROLS.get(run_id)


def unregister(run_id: str):
    with _LOCK:
        _CONTROLS.pop(run_id, None)


def active_run_ids() -> list[str]:
    with _LOCK:
        return list(_CONTROLS.keys())
