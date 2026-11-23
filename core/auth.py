# -*- coding: utf-8 -*-
"""认证与授权 (纯标准库).

- 密码用 PBKDF2-HMAC-SHA256 加盐存储, 不明文
- session 用随机 token + 内存表, 重启失效(需重新登录)
- 用户级别: admin(可管理用户) / user(普通)
- 项目归属: 每个项目有 owner(用户名), 非 admin 只能访问自己的项目
"""
from __future__ import annotations
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time

from . import store

log = logging.getLogger("asset_monitor")

# 管理员账号: 默认 admin, 可用环境变量 ADMIN_USER 覆盖
ADMIN_USER = os.environ.get("ADMIN_USER", "admin").strip() or "admin"
SESSION_COOKIE = "am_session"
SESSION_TTL = 7 * 24 * 3600          # 7 天

# 安全入口(宝塔式): 必须访问 /<entry_path> 才能拿到通行 cookie 看到登录页
ENTRY_SETTING = "security_entry"     # settings 表里的 key
GATE_COOKIE = "am_gate"
GATE_TTL = 30 * 24 * 3600            # 入口 cookie 30 天(比 session 长)
GATE_MAX_FAILS = 5                   # 同一 IP 连续输错 5 次
GATE_LOCK_SECONDS = 60               # 锁定 60 秒

_sessions: dict[str, dict] = {}
_lock = threading.Lock()
_gate_fails: dict[str, tuple[int, float]] = {}   # ip -> (失败次数, 首次失败时间)


# ---------- 安全入口 ----------
def get_entry_path() -> str:
    """取当前安全入口 token, 没有就生成并持久化(重启不变)."""
    v = str(store.get_setting(ENTRY_SETTING, "") or "").strip()
    if not v:
        v = rotate_entry_path()
    return v


def rotate_entry_path() -> str:
    """重置安全入口 token, 旧的通行 cookie 立即失效."""
    v = "am-" + secrets.token_urlsafe(9)   # 形如 am-xxxxxxxxxxx, 约 12 字符
    store.set_setting(ENTRY_SETTING, v)
    with _lock:
        _gate_fails.clear()
    return v


def check_gate(token: str) -> bool:
    """校验入口 cookie 值是否与当前 token 一致."""
    expected = get_entry_path()
    return bool(token) and hmac.compare_digest(token, expected)


def gate_failed(ip: str) -> bool:
    """记录一次入口输错, 返回是否已被限流锁定."""
    now = time.time()
    with _lock:
        count, first = _gate_fails.get(ip, (0, now))
        if now - first > GATE_LOCK_SECONDS:
            count, first = 0, now
        count += 1
        _gate_fails[ip] = (count, first)
        return count >= GATE_MAX_FAILS


def gate_locked(ip: str) -> bool:
    with _lock:
        count, first = _gate_fails.get(ip, (0, 0))
        return count >= GATE_MAX_FAILS and time.time() - first <= GATE_LOCK_SECONDS


# ---------- 密码 ----------
def hash_password(password: str) -> str:
    """返回 'salt$hash', 加盐 PBKDF2."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                             bytes.fromhex(salt), 200000)
    return salt + "$" + dk.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 bytes.fromhex(salt), 200000)
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False


# ---------- 用户管理 ----------
def ensure_bootstrap():
    """首次启动: 建管理员账号(默认 admin, 可用 ADMIN_USER 环境变量改), 随机初始密码.

    返回 (username, initial_password 或 None). 仅首次创建时返回明文密码,
    之后登录用用户自己改过的密码, 这里返回 None.
    """
    users = store.list_users()
    if any(u["username"] == ADMIN_USER for u in users):
        return ADMIN_USER, None
    initial = secrets.token_urlsafe(9)   # 12 位左右随机密码
    store.add_user(ADMIN_USER, hash_password(initial), is_admin=True)
    log.info("已创建管理员账号 %s", ADMIN_USER)
    return ADMIN_USER, initial


def auth_enabled() -> bool:
    return store.get_setting("auth_enabled", "1") != "0"


def set_auth_enabled(on: bool):
    store.set_setting("auth_enabled", "1" if on else "0")


def authenticate(username: str, password: str) -> dict | None:
    u = store.get_user(username.strip())
    if not u or u.get("disabled"):
        return None
    if not verify_password(password, u["pw_hash"]):
        return None
    return {"username": u["username"], "is_admin": bool(u["is_admin"])}


# ---------- session ----------
def create_session(user: dict) -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        _sessions[token] = {"user": user, "ts": time.time()}
    return token


def get_session(token: str) -> dict | None:
    if not token:
        return None
    with _lock:
        s = _sessions.get(token)
        if not s:
            return None
        if time.time() - s["ts"] > SESSION_TTL:
            _sessions.pop(token, None)
            return None
        return s["user"]


def destroy_session(token: str):
    with _lock:
        _sessions.pop(token, None)


def can_access_project(user: dict, project: dict) -> bool:
    """管理员可访问所有项目; 普通用户只能访问自己 owner 的项目.

    未登录(user=None)一律拒绝. owner 为空的老项目: 仅管理员可见,
    避免普通用户捡漏(老项目会在启动时被归给管理员).
    """
    if not user:
        return False
    if user.get("is_admin"):
        return True
    return bool(project.get("owner")) and project["owner"] == user["username"]
