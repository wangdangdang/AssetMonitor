# -*- coding: utf-8 -*-
"""通知模块: 钉钉 / 企业微信 webhook, 没配置就跳过 (零依赖 urllib 实现)"""
from __future__ import annotations
import logging

from . import webclient

log = logging.getLogger("asset_monitor")


def push_dingtalk(webhook: str, text: str):
    if not webhook:
        return
    try:
        resp = webclient.http_post_json(webhook, {
            "msgtype": "text",
            "text": {"content": text[:5000]},   # 钉钉限制, 截断
        }, timeout=15)
        log.info("钉钉推送: %s", resp.get("errcode"))
    except Exception as e:
        log.warning("钉钉推送失败: %s", e)


def push_wecom(webhook: str, text: str):
    if not webhook:
        return
    try:
        resp = webclient.http_post_json(webhook, {
            "msgtype": "text",
            "text": {"content": text[:2000]},   # 企微限制 2048 字节
        }, timeout=15)
        log.info("企微推送: %s", resp.get("errcode"))
    except Exception as e:
        log.warning("企微推送失败: %s", e)


def _markdown_payload(kind: str, title: str, text: str) -> dict | None:
    """按平台组装 markdown 消息体 (两种机器人都支持 markdown)。"""
    if kind == "dingtalk":
        return {"msgtype": "markdown",
                "markdown": {"title": title[:40], "text": text[:4000]}}
    if kind == "wecom":
        return {"msgtype": "markdown",
                "markdown": {"content": text[:4000]}}
    return None


def _adapt(kind: str, text: str) -> str:
    """按平台做小适配。企微 markdown 不认 `---` 水平线, 会原样显示成三个横线。"""
    if kind == "wecom":
        keep = [ln for ln in text.split("\n")
                if ln.strip() not in ("---", "***", "___")]
        return "\n".join(keep)
    return text


def push_markdown(kind: str, webhook: str, title: str, text: str) -> tuple[bool, str]:
    """按平台推送 markdown 消息。返回 (是否成功, 错误说明)。"""
    url = (webhook or "").strip()
    if not url:
        return False, "未填写 Webhook 地址"
    payload = _markdown_payload(kind, title, _adapt(kind, text))
    if payload is None:
        return False, "推送平台不支持: %s" % kind
    try:
        resp = webclient.http_post_json(url, payload, timeout=15)
        errcode = resp.get("errcode", 0)
        if str(errcode) not in ("0", "None"):
            return False, str(resp.get("errmsg") or resp)
        return True, ""
    except Exception as e:
        log.warning("webhook 推送失败(%s): %s", kind, e)
        return False, str(e)


def notify_all(cfg: dict, text: str):
    push_dingtalk(cfg.get("dingtalk_webhook", ""), text)
    push_wecom(cfg.get("wecom_webhook", ""), text)


def clip_bytes(text: str, limit: int = 3500) -> str:
    """按**字节**截断。企微 markdown 上限 4096 字节, 中文一个字 3 字节,
    按字符数截断会直接超限报 40058, 消息发不出去。"""
    b = (text or "").encode("utf-8")
    if len(b) <= limit:
        return text
    return (b[:max(0, limit - 80)].decode("utf-8", "ignore")
            + "\n\n…内容过长已截断，请到平台查看")


def push_change(dingtalk_webhook: str, wecom_webhook: str,
                title: str, text: str) -> tuple[bool, str]:
    """资产变化提醒: 哪个通道配了就发哪个, 都配就都发。

    返回 (是否至少发成功一个, 错误说明)。
    """
    hooks = [("dingtalk", (dingtalk_webhook or "").strip()),
             ("wecom", (wecom_webhook or "").strip())]
    hooks = [(k, h) for k, h in hooks if h]
    if not hooks:
        return False, "未配置通知 Webhook"
    ok_any, errs = False, []
    for kind, hook in hooks:
        ok, err = push_markdown(kind, hook, title, clip_bytes(text, 3500))
        ok_any = ok_any or ok
        if not ok:
            errs.append("%s: %s" % (kind, err))
        log.info("资产变化推送(%s): %s %s", kind, "OK" if ok else "FAIL", err)
    return ok_any, "；".join(errs)
