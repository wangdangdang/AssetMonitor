# -*- coding: utf-8 -*-
"""启动预检: 服务启动前一次性检查运行环境和依赖.

目的: 别等用户开始跑任务了才报"缺模块/没权限"的错.
"""
from __future__ import annotations
import importlib
import os
import socket
import sqlite3
import sys

from . import store


# 所有模块用到的标准库(按模块分组, 便于定位)
REQUIRED_STDLIB = [
    "asyncio", "base64", "csv", "hashlib", "hmac", "http.server",
    "io", "ipaddress", "json", "logging", "os", "re", "secrets",
    "socket", "sqlite3", "ssl", "threading", "time", "urllib.parse",
    "concurrent.futures",
]

CORE_MODULES = [
    "core.store", "core.auth", "core.targets", "core.fofa", "core.portscan",
    "core.subdomain", "core.pipeline", "core.differ", "core.notify",
    "core.webclient", "core.control", "core.beian_import", "core.servicecat",
]


def check() -> tuple[bool, list[tuple[str, bool, str]]]:
    """执行全部检查, 返回 (是否全部通过, [(检查项, 通过, 说明), ...])."""
    results = []

    # 1) Python 版本: 最低 3.8。
    # 代码里的 X|Y / list[int] 注解都配了 from __future__ import annotations,
    # 在 3.8 上会被当成字符串, 不会真的执行类型 OR 运算, 所以 3.8 能跑。
    MIN_PY = (3, 8)
    ok = sys.version_info >= MIN_PY
    need = ".".join(str(x) for x in MIN_PY)
    results.append(("Python 版本", ok,
                    f"{sys.version.split()[0]} (最低 {need}，推荐 3.10+)"))

    # 2) 标准库依赖
    missing = []
    for mod in REQUIRED_STDLIB:
        try:
            importlib.import_module(mod)
        except Exception as e:
            missing.append(f"{mod}: {e}")
    results.append(("标准库依赖", not missing,
                    "全部可用" if not missing else ", ".join(missing)))

    # 3) 核心模块 import (能捕获代码里的语法/引用错误)
    mod_errs = []
    for mod in CORE_MODULES:
        try:
            importlib.import_module(mod)
        except Exception as e:
            mod_errs.append(f"{mod}: {e}")
    results.append(("核心模块加载", not mod_errs,
                    f"{len(CORE_MODULES)} 个模块正常" if not mod_errs
                    else "; ".join(mod_errs)))

    # 4) 数据库目录可写
    db_dir = os.path.dirname(os.path.abspath(store.DB_PATH))
    writable = os.access(db_dir, os.W_OK)
    results.append(("数据库目录可写", writable, db_dir))

    # 5) 数据库可打开/建表
    try:
        store.init_db()
        db_ok, db_msg = True, "连接正常"
    except Exception as e:
        db_ok, db_msg = False, str(e)
    results.append(("数据库初始化", db_ok, db_msg))

    # 6) 端口探测所需: Windows 上 asyncio 需 ProactorEventLoop
    if sys.platform == "win32":
        try:
            import asyncio
            loop = asyncio.ProactorEventLoop()
            loop.close()
            proactor_ok, proactor_msg = True, "ProactorEventLoop 可用(端口探测需要)"
        except Exception as e:
            proactor_ok, proactor_msg = False, str(e)
        results.append(("Windows 异步 IO", proactor_ok, proactor_msg))

    return all(r[1] for r in results), results
