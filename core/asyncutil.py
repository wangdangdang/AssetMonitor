# -*- coding: utf-8 -*-
"""跨平台协程运行工具

Windows + Python 3.8 的两个坑, 都只在「工作线程里跑 asyncio」时出现
(Web 版的扫描线程就是工作线程, 所以必踩):

  1. ProactorEventLoop 在非主线程 close() 时会调 signal.set_wakeup_fd(-1),
     直接抛: ValueError: set_wakeup_fd only works in main thread
  2. 如果为绕开 1 而改用 SelectorEventLoop, 它底层是 select(), 而 Windows 的
     select() 只支持 512 个句柄, 并发上千的端口扫描会抛:
     ValueError: too many file descriptors in select()

所以正确姿势是:
  - **继续用 Proactor(IOCP)** —— 不受 512 句柄限制, 这是 Windows 上唯一能跑
    大并发连接的事件循环
  - 把工作线程里的 signal.set_wakeup_fd 变成 no-op, 绕过坑 1
  - asyncio 原语(Semaphore 等)必须在协程内部创建(见坑 2, 调用方注意)

非 Windows(epoll/kqueue)没有这两个问题, 不做任何改动。
"""
from __future__ import annotations
import asyncio
import signal
import sys
import threading

_orig_set_wakeup_fd = signal.set_wakeup_fd
_PATCHED = False


def _patch_signal_for_threads():
    """Py3.8 的 ProactorEventLoop.close() 在非主线程会调 set_wakeup_fd(-1).

    这个调用只跟信号处理/子进程回调有关, 对纯 TCP 扫描没有意义, 工作线程里
    直接返回 -1 即可。
    """
    global _PATCHED
    if _PATCHED:
        return
    _PATCHED = True

    def safe_set_wakeup_fd(fd, *args, **kwargs):
        if threading.current_thread() is not threading.main_thread():
            return -1
        return _orig_set_wakeup_fd(fd, *args, **kwargs)

    signal.set_wakeup_fd = safe_set_wakeup_fd


def install():
    """幂等的环境修补, 模块导入时自动执行一次."""
    if sys.platform == "win32":
        _patch_signal_for_threads()


def loop_name() -> str:
    """当前策略会创建哪种循环(排查用)."""
    try:
        loop = asyncio.get_event_loop_policy().new_event_loop()
        name = type(loop).__name__
        loop.close()
        return name
    except Exception:
        return "unknown"


def run(coro):
    """在任意线程里跑一个协程, 返回结果. 用法同 asyncio.run()."""
    install()
    return asyncio.run(coro)


# 导入即生效
install()
