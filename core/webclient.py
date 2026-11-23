# -*- coding: utf-8 -*-
"""零依赖 HTTP 客户端 (基于标准库 urllib, 替代 requests)"""
from __future__ import annotations
import json
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AssetMonitor/1.0"


def http_get_text(url: str, params: dict | None = None,
                  headers: dict | None = None, timeout: int = 60) -> str:
    """GET 请求, 返回响应文本. 出错抛异常."""
    if params:
        url = url + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={**{"User-Agent": UA}, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def http_get_json(url: str, params: dict | None = None,
                  headers: dict | None = None, timeout: int = 60):
    """GET 请求, 返回解析后的 JSON."""
    return json.loads(http_get_text(url, params, headers, timeout))


def http_post_json(url: str, payload: dict, timeout: int = 30):
    """POST 请求(body 为 JSON), 返回解析后的 JSON. 用于 webhook 推送."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))
