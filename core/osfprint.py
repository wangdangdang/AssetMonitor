# -*- coding: utf-8 -*-
"""操作系统推断: 从 banner / Server 头 / 默认页特征判断 OS

边界说明(重要):
  纯 Python 拿不到 TCP/IP 栈指纹 —— TTL 初值、窗口大小、TCP 选项组合都需要
  raw socket(要管理员权限), 标准库做不到, 也不该为此引入 scapy。
  所以这里只做**有证据的推断**:
    - 有明确线索(如 SSH banner 里的 Ubuntu-4ubuntu0.13) -> 输出 + 高置信
    - 只有间接线索(如 Server 头里的 windows)          -> 输出 + 中/低置信
    - 完全没有线索                                      -> 返回空, 报告里写"未知"
  宁可写"未知", 也不猜。这是报告可信度的底线。
"""
from __future__ import annotations

# (操作系统, 关键词, 置信度) —— 顺序即优先级, 靠前的先命中
OS_RULES = [
    ("Ubuntu Linux", ["ubuntu"], "高"),
    ("Debian Linux", ["debian"], "高"),
    ("CentOS / RHEL", ["centos", "red hat", "el7", "el8", "el9"], "高"),
    ("Alpine Linux", ["alpine"], "高"),
    ("FreeBSD", ["freebsd"], "高"),
    ("OpenBSD", ["openbsd"], "高"),
    ("Windows Server", ["microsoft-iis", "microsoft-httpapi", "win64", "win32"], "高"),
    ("Windows Server", ["windows"], "中"),
    ("macOS", ["darwin", "mac os x"], "中"),
    ("Linux", ["linux"], "低"),
]

# 默认页特征(强特征, 单列)
DEFAULT_PAGE_RULES = [
    ("Ubuntu Linux", ["apache2 ubuntu default page", "ubuntu-logo"]),
    ("Windows Server", ["iis windows server", "internet information services"]),
    ("CentOS / RHEL", ["centos linux", "centos release", "red hat enterprise"]),
    ("Debian Linux", ["debian apache default page"]),
]


def guess(service: str = "", banner: str = "", server: str = "",
          body: str = "") -> tuple[str, str]:
    """返回 (操作系统, 置信度). 无证据时返回 ("", "")."""
    blob = " ".join(x for x in (banner, server) if x).strip().lower()
    if blob:
        for os_name, kws, conf in OS_RULES:
            for kw in kws:
                if kw in blob:
                    return os_name, conf

    head = (body or "")[:6000].lower()
    if head:
        for os_name, kws in DEFAULT_PAGE_RULES:
            for kw in kws:
                if kw in head:
                    return os_name, "高"
    return "", ""


def attach_label(os_name: str, conf: str = "") -> str:
    """给台账用的短标签, 例如 'OS:Ubuntu Linux'."""
    if not os_name:
        return ""
    return "OS:%s" % os_name
