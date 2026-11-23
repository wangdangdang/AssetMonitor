# -*- coding: utf-8 -*-
"""Shodan API 封装 (可选模块, 没有 key 自动跳过) — 零依赖 urllib 实现

用途: 对已发现的 IP 查 Shodan 的开放端口 + 服务 banner, 补充本地扫描的盲区
"""
from __future__ import annotations
import logging

from . import webclient

log = logging.getLogger("asset_monitor")

SHODAN_HOST_API = "https://api.shodan.io/shodan/host/{ip}"


def shodan_lookup(ip: str, key: str) -> dict | None:
    """查询单个 IP 的 Shodan 记录, 返回 {ports: [...], banners: {...}} 或 None."""
    if not key:
        return None
    try:
        data = webclient.http_get_json(SHODAN_HOST_API.format(ip=ip),
                                       params={"key": key}, timeout=30)
        result = {"ports": data.get("ports", []), "banners": {}}
        for item in data.get("data", []):
            port = item.get("port")
            product = item.get("product") or ""
            version = item.get("version") or ""
            banner = item.get("banner") or ""
            desc = f"{product} {version}".strip() or banner.strip()[:120]
            if port and desc:
                result["banners"][port] = desc
        log.info("Shodan 查询 %s: %d 个端口", ip, len(result["ports"]))
        return result
    except Exception as e:
        log.warning("Shodan 查询 %s 失败: %s", ip, e)
        return None
