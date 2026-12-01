# -*- coding: utf-8 -*-
"""资产对比模块: 比较相邻两轮快照, 找出变化

对比维度:
  - 新开端口:   (ip, port) 本轮有 上轮无
  - 关闭端口:   (ip, port) 上轮有 本轮无
  - 服务变化:   同一 (ip, port) 的 service/banner 变了 (版本升级/服务替换)
  - 新增子域名: domain 本轮有 上轮无
  - 下线子域名: domain 上轮有 本轮无
"""
from __future__ import annotations
import logging

log = logging.getLogger("asset_monitor")


def _port_key(a: dict) -> tuple:
    """端口资产的唯一键.

    域名探测出来的端口带 domain(ip 只是它解析到哪台机器), 必须用 domain 做键:
    同一台服务器上并存多个域名时, 用 ip 做键会让它们互相覆盖, 差异对比就会
    天天误报"关闭 + 新增"。IP 资产没有 domain, 仍然按 ip 做键。
    """
    d = (a.get("domain") or "").strip()
    if d:
        return (d, a["port"])
    return (a.get("ip") or "", a["port"])


def _service_sig(a: dict) -> str:
    return f"{a['service']}|{a['banner']}".strip()


def diff_dns(prev: list[dict], cur: list[dict]) -> dict:
    """对比两轮解析记录快照.

    返回:
      added   : 本轮新增的记录      "a.com A 1.2.3.4"
      removed : 上轮有本轮没有的    "a.com A 1.2.3.4"
      changed : 同域名同类型换值了  "a.com A 1.2.3.4 -> 5.6.7.8"
    """
    pk = {(r["domain"], r["rtype"], r["value"]) for r in prev}
    ck = {(r["domain"], r["rtype"], r["value"]) for r in cur}

    added = sorted(f"{d} {t} {v}" for d, t, v in (ck - pk))
    removed = sorted(f"{d} {t} {v}" for d, t, v in (pk - ck))

    pv: dict[tuple, set] = {}
    for r in prev:
        pv.setdefault((r["domain"], r["rtype"]), set()).add(r["value"])
    cv: dict[tuple, set] = {}
    for r in cur:
        cv.setdefault((r["domain"], r["rtype"]), set()).add(r["value"])

    # 纯替换(旧值全没了, 新值全新)才算"值变化", 增删并存的不重复报
    changed = []
    for pair in sorted(pv.keys() & cv.keys()):
        old, new = pv[pair], cv[pair]
        if old == new or (old & new):
            continue
        changed.append("%s %s: %s -> %s" % (
            pair[0], pair[1], ",".join(sorted(old)), ",".join(sorted(new))))

    return {"added": added, "removed": removed, "changed": changed}


def diff_runs(prev: list[dict], cur: list[dict]) -> dict:
    """对比两轮资产快照, 返回变化字典."""
    prev_assets = [a for a in prev if a["port"] and (a["ip"] or a["domain"])]
    cur_assets = [a for a in cur if a["port"] and (a["ip"] or a["domain"])]
    prev_ports = {_port_key(a): a for a in prev_assets}
    cur_ports = {_port_key(a): a for a in cur_assets}

    prev_domains = {a["domain"] for a in prev if a.get("domain")}
    cur_domains = {a["domain"] for a in cur if a.get("domain")}

    # 新开端口
    new_ports = []
    for k in cur_ports.keys() - prev_ports.keys():
        a = cur_ports[k]
        new_ports.append(
            f"{k[0]}:{k[1]} [{a['service']}] {a['banner']}".strip())

    # 关闭端口
    closed_ports = []
    for k in prev_ports.keys() - cur_ports.keys():
        a = prev_ports[k]
        closed_ports.append(f"{k[0]}:{k[1]} [{a['service']}]")

    # 服务变化 (同端口还在, 但 banner/服务名变了)
    changed = []
    for k in cur_ports.keys() & prev_ports.keys():
        if _service_sig(cur_ports[k]) != _service_sig(prev_ports[k]):
            changed.append(
                f"{k[0]}:{k[1]}  {prev_ports[k]['service']}|{prev_ports[k]['banner']}"
                f"  ->  {cur_ports[k]['service']}|{cur_ports[k]['banner']}")

    # 子域名变化
    new_domains = sorted(cur_domains - prev_domains)
    lost_domains = sorted(prev_domains - cur_domains)

    return {
        "new_ports": new_ports,
        "closed_ports": closed_ports,
        "service_changed": changed,
        "new_domains": new_domains,
        "lost_domains": lost_domains,
    }


def format_report(d: dict, prev_id: str, cur_id: str) -> str:
    """把变化字典排成可读的报告文本 (也是推送 webhook 的内容)."""
    lines = [f"=== 资产变更报告: {prev_id} -> {cur_id} ==="]

    if d["new_ports"]:
        lines.append(f"\n[!] 新开端口 ({len(d['new_ports'])}):")
        lines += [f"  + {x}" for x in d["new_ports"]]

    if d["closed_ports"]:
        lines.append(f"\n[-] 关闭端口 ({len(d['closed_ports'])}):")
        lines += [f"  - {x}" for x in d["closed_ports"]]

    if d["service_changed"]:
        lines.append(f"\n[*] 服务/版本变化 ({len(d['service_changed'])}):")
        lines += [f"  * {x}" for x in d["service_changed"]]

    if d["new_domains"]:
        lines.append(f"\n[+] 新增子域名 ({len(d['new_domains'])}):")
        lines += [f"  + {x}" for x in d["new_domains"][:50]]

    if d["lost_domains"]:
        lines.append(f"\n[-] 下线子域名 ({len(d['lost_domains'])}):")
        lines += [f"  - {x}" for x in d["lost_domains"][:50]]

    dns = d.get("dns") or {}
    if dns.get("added"):
        lines.append(f"\n[+] 新增解析记录 ({len(dns['added'])}):")
        lines += [f"  + {x}" for x in dns["added"][:50]]
    if dns.get("removed"):
        lines.append(f"\n[-] 消失解析记录 ({len(dns['removed'])}):")
        lines += [f"  - {x}" for x in dns["removed"][:50]]
    if dns.get("changed"):
        lines.append(f"\n[*] 解析值变化 ({len(dns['changed'])}):")
        lines += [f"  * {x}" for x in dns["changed"][:50]]

    if len(lines) == 1:
        lines.append("无变化.")
    return "\n".join(lines)
