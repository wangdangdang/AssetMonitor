# -*- coding: utf-8 -*-
"""资产测绘与监测平台 - Web 服务 (纯标准库, 零第三方依赖)

启动:  python app.py [端口]     默认 8765
访问:  http://127.0.0.1:8765

结构:
  - 资产台账(ledger): 累计视图, 每轮扫描 upsert, 消失的资产标 offline
  - 收集任务(scan_runs): 每轮扫描的状态/资产数/变更报告
  - 结果快照(results): 单轮原始数据, 供 diff
  - 项目(projects): 一个公司/目标一个项目
"""
from __future__ import annotations
import csv
import io
import json
import logging
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core import (auth, control, differ, fofa, icp_query, icp_task, notify,
                  pipeline, portscan, recheck, servicecat, store, targets)

CAT_LABELS = servicecat.CATS
OWN_LABELS = {"confirmed": "已确认", "pending": "待确认",
              "excluded": "已排除"}

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger("asset_monitor_web")

# 项目可编辑的字段白名单 (防止前端乱传字段污染 SQL)
PROJECT_FIELDS = ["name", "company", "cert_org", "icp_number", "domains", "targets", "cidrs",
                  "ports", "concurrency", "timeout", "sub_wordlist", "sub_level", "stages",
                  "dingtalk_webhook", "wecom_webhook", "interval_hours"]
INT_FIELDS = {"concurrency", "timeout", "interval_hours"}


def _merge_csv(*parts) -> str:
    """把多段逗号/换行分隔的字符串合并去重."""
    seen, out = set(), []
    for part in parts:
        for x in str(part or "").replace("\n", ",").split(","):
            x = x.strip()
            if x and x not in seen:
                seen.add(x)
                out.append(x)
    return ",".join(out)


STAGE_DESC = {
    "beian": "公司名 → 备案号 → 备案资产（需要填公司名 + FOFA 账号）",
    "fofa": "按域名 / 备案号查 FOFA 已收录资产",
    "subdomain": "crt.sh + FOFA + DNS 爆破，扩出子域名",
    "dnsrec": "采集 A / AAAA / CNAME / MX / NS / TXT 解析记录",
    "cidr": "把填写的 C 段纳入 FOFA 查询",
    "portscan": "IP 探自身端口；域名用域名直连探端口（不先转 IP）",
    "web": "对开放端口抓标题 / 指纹 / favicon",
    "shodan": "Shodan 补盲（需要 Shodan Key）",
    "auto_cidr": "从已发现 IP 推导 /24 网段再查一遍",
}


def _build_plan(proj: dict) -> dict:
    """收集预检: 本轮到底会拿哪些目标、跑哪些阶段、探多少次。

    「一键收集」以前是个黑盒 —— 用户点完不知道扫的是什么。这里把
    pipeline._pipeline 的合并规则复刻一份(项目配置 + 目标清单 + 种子池),
    给前端做执行前的确认页, 规则变化时两边要一起改。
    """
    pid = proj.get("id")
    st = targets.parse_stages(proj.get("stages"))

    # ---- 1. 结构化字段 ----
    src_domains = [d.strip().lower()
                   for d in (proj.get("domains") or "").split(",") if d.strip()]
    cidrs = [c.strip() for c in (proj.get("cidrs") or "").split(",") if c.strip()]
    ips: list[str] = []
    companies = [proj["company"]] if proj.get("company") else []
    cfg_extra_ports: list[int] = []

    # ---- 2. 目标清单(快速收集保存的混合文本) ----
    tp = targets.parse_targets(proj.get("targets") or "")
    for ip in tp["ips"]:
        if ip not in ips:
            ips.append(ip)
    for d in tp["domains"]:
        if d not in src_domains:
            src_domains.append(d)
    for c in tp["cidrs"]:
        if c not in cidrs:
            cidrs.append(c)
    for comp in tp["companies"]:
        if comp not in companies:
            companies.append(comp)
    cfg_extra_ports += tp["extra_ports"]

    n_cfg_domains, n_cfg_ips = len(src_domains), len(ips)

    # ---- 3. 种子池 ----
    try:
        seeds = store.list_seeds(pid) if pid else []
    except Exception:
        seeds = []
    n_seed_dom = n_seed_ip = n_seed_skip = 0
    for sd in seeds:
        a = str(sd.get("asset") or "").strip()
        if not a:
            continue
        if targets.is_ip(a):
            if a not in ips:
                ips.append(a)
                n_seed_ip += 1
        elif ":" in a:
            n_seed_skip += 1        # IPv6, 保留不分析
        elif targets.classify(a) != "domain":
            n_seed_skip += 1        # APP / 小程序中文名
        else:
            rd = targets.root_domain(a) or a
            if rd not in src_domains:
                src_domains.append(rd)
                n_seed_dom += 1

    # ---- 4. 域名归一 + 拆出混在域名里的 IP / C 段 ----
    domains: list[str] = []
    for d in src_domains:
        kind = targets.classify(d)
        if kind == "ip":
            if d not in ips:
                ips.append(d)
            continue
        if kind == "cidr":
            if d not in cidrs:
                cidrs.append(d)
            continue
        rd = targets.root_domain(d) or d
        if rd not in domains:
            domains.append(rd)

    # ---- 5. 规模 ----
    ports_spec = str(proj.get("ports") or "top1000")
    try:
        n_ports = len(portscan.parse_ports(ports_spec))
    except Exception:
        n_ports = 0
    if cfg_extra_ports:
        n_ports += len(set(cfg_extra_ports))
    n_scan_dom = len(domains) if st["portscan"] else 0
    n_cidr_est = sum(1 for _ in cidrs) * 100     # C 段只扫 FOFA 查回且确认归属的, 按每段 100 估
    probes = (len(ips) + n_scan_dom + n_cidr_est) * n_ports if st["portscan"] else 0

    # ---- 6. 阶段可用性 ----
    fofa_ready = bool(store.get_setting("fofa_email") and store.get_setting("fofa_key"))
    shodan_ready = bool(store.get_setting("shodan_key"))
    rows, warnings = [], []
    for key in ("beian", "fofa", "subdomain", "dnsrec", "cidr",
                "portscan", "web", "shodan", "auto_cidr"):
        on = bool(st.get(key))
        why = ""
        if on:
            if key == "beian" and not companies:
                why = "未填公司名，跳过"
            elif key == "beian" and not fofa_ready:
                why = "未配置 FOFA，跳过"
            elif key in ("fofa", "subdomain") and not domains and not companies:
                why = "没有域名 / 公司名，跳过"
            elif key == "fofa" and not fofa_ready:
                why = "未配置 FOFA，跳过"
            elif key == "subdomain" and not fofa_ready:
                why = "无 FOFA 配额，仅 crt.sh + DNS 爆破"
            elif key == "dnsrec" and not domains:
                why = "没有域名，跳过"
            elif key == "cidr" and not cidrs:
                why = "未填 C 段，跳过"
            elif key == "portscan" and not ips and not domains:
                why = "没有探测目标，跳过"
            elif key == "shodan" and not shodan_ready:
                why = "未配置 Shodan Key，跳过"
            elif key == "web" and not st["portscan"]:
                why = "通常跟端口扫描一起用"
        rows.append({"key": key, "label": targets.STAGE_LABELS.get(key, key),
                     "on": on, "desc": STAGE_DESC.get(key, ""), "note": why})

    if not fofa_ready:
        warnings.append("未配置 FOFA 账号：备案反查 / FOFA 查询会跳过（设置 → 全局账号）")
    if st["portscan"] and not ips and not domains:
        warnings.append("没有任何可探测目标：先在「基础资产」加目标，或填项目配置")
    if probes >= 500000:
        warnings.append("规模较大（%s 次探测），全端口扫大网段会很慢" % f"{probes:,}")
    if not proj.get("interval_hours"):
        warnings.append("未开启自动监测：只在手动点「开始收集」时跑")

    last = store.latest_run(pid) if pid else None
    return {
        "project": {"id": pid, "name": proj.get("name") or "",
                    "ports": ports_spec, "concurrency": proj.get("concurrency"),
                    "timeout": proj.get("timeout"),
                    "interval_hours": proj.get("interval_hours") or 0},
        "targets": {
            "domains": domains, "ips": ips, "cidrs": cidrs, "companies": companies,
            "from_config": {"domains": n_cfg_domains, "ips": n_cfg_ips},
            "from_seeds": {"total": len(seeds), "domains": n_seed_dom,
                           "ips": n_seed_ip, "skipped": n_seed_skip},
        },
        "stages": rows,
        "ports": {"spec": ports_spec, "count": n_ports},
        "estimate": {"probes": probes,
                     "minutes": max(1, int(probes / 500 / 60)) if probes else 0},
        "last_run": ({"run_id": last.get("run_id"), "started_at": last.get("started_at"),
                      "status": last.get("status"), "total": last.get("total_assets")}
                     if last else None),
        "warnings": warnings,
        "ready": bool(probes or (st["beian"] and companies) or st["dnsrec"]
                      or st["subdomain"] or st["fofa"]),
    }


# ============ ICP 定时查询配置(存 settings 表, 与项目扫描调度共用同一线程) ============
ICP_SCHED_KEY = "icp_schedules"
ICP_SCHED_LOCK = threading.Lock()   # 保护 读-改-写, 避免调度线程与 HTTP 线程互相覆盖


def _icp_sched_load() -> list:
    try:
        data = json.loads(store.get_setting(ICP_SCHED_KEY, "[]"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _icp_sched_save(items: list):
    store.set_setting(ICP_SCHED_KEY, json.dumps(items, ensure_ascii=False))


def _sched_keywords(s: dict) -> list:
    """兼容新旧格式: 新=keywords数组, 旧=单个keyword。"""
    kws = s.get("keywords")
    if isinstance(kws, list) and kws:
        return [str(x).strip() for x in kws if str(x).strip()]
    return [str(s.get("keyword") or "").strip()] if str(s.get("keyword") or "").strip() else []


def _sched_qtypes(s: dict) -> list:
    """兼容新旧格式: 新=qtypes数组, 旧=单个qtype。"""
    qts = s.get("qtypes")
    if isinstance(qts, list) and qts:
        return [str(x).strip() for x in qts if str(x).strip()]
    return [str(s.get("qtype") or "web").strip()] or ["web"]


def _sched_meta(s: dict) -> dict:
    """推送文案用的任务摘要。"""
    kws = _sched_keywords(s)
    return {"label": str(s.get("label") or (kws[0] if kws else "") or "ICP定时监测"),
            "keywords": kws, "qtypes": _sched_qtypes(s)}


def _sched_plan(s: dict) -> dict:
    """把一条定时配置转成 icp_task.start_plan 的入参。"""
    return {
        "keywords": _sched_keywords(s),
        "qtypes": _sched_qtypes(s),
        "kind": str(s.get("kind") or "company"),
        "max_pages": int(s.get("max_pages") or 20),
        "query_interval": int(s.get("query_interval") or 30),
        "notify": {"type": str(s.get("notify_type") or ""),
                   "webhook": str(s.get("notify_webhook") or "")},
        "label": str(s.get("label") or _sched_keywords(s)[0] or "ICP定时监测"),
    }


def _icp_sched_tick():
    """由调度器每分钟调用: 触发到期的定时查询; 上轮跑完后按配置自动导入结果。"""
    with ICP_SCHED_LOCK:
        items = _icp_sched_load()
        if not items:
            return
        changed = False
        now = time.time()
        for s in items:
            # 1) 上一轮任务跑完后: 自动导入 + 与基线对比 + webhook 推送(只处理一次)
            tid = s.get("last_tid")
            if tid and not s.get("notified"):
                st = icp_task.get_status(tid)
                if st.get("exists") and not st.get("running"):
                    res = icp_task.get_result(tid)
                    rows = res.get("rows") or []
                    s["last_count"] = len(rows)
                    s["last_error"] = res.get("error") or ""
                    # 1a) 自动导入项目种子池
                    pid = int(s.get("import_pid") or 0)
                    if pid and rows and not s.get("imported"):
                        seeds = icp_task.to_seeds(rows)
                        n = store.add_seeds(pid, seeds)
                        log.info("ICP定时: [%s] 结果自动导入项目%d 共%d条",
                                 s.get("keyword"), pid, n)
                        s["imported"] = True
                    # 1b) 与基线对比 + webhook 推送(首次全量, 之后只推差异)
                    nt = str(s.get("notify_type") or "")
                    hook = str(s.get("notify_webhook") or "").strip()
                    if hook and nt in ("dingtalk", "wecom"):
                        d = icp_task.diff_snapshot(rows, s.get("baseline"))
                        pmode = str(s.get("push_mode") or "diff")
                        text = icp_task.build_push_text(_sched_meta(s), d,
                                                        s.get("last_error") or "",
                                                        mode=pmode)
                        ok, err2 = notify.push_markdown(
                            nt, hook, "ICP备案定时监测 · " + _sched_meta(s)["label"], text)
                        s["last_push"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        s["last_push_ok"] = bool(ok)
                        s["last_push_err"] = err2
                        s["last_add"] = len(d["added"])
                        s["last_rm"] = len(d["removed"])
                        s["last_diff_full"] = bool(d["full"]) or pmode == "full"
                        log.info("ICP定时: [%s] 推送(%s) %s 新增%d/减少%d %s",
                                 s.get("keyword"), nt, "OK" if ok else "FAIL",
                                 len(d["added"]), len(d["removed"]), err2)
                    # 1c) 本轮结果作为下次基线, 标记已通知, 避免重复推送
                    s["baseline"] = icp_task.snapshot(rows)
                    s["baseline_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    s["notified"] = True
                    changed = True
            # 2) 检查是否到期
            if not s.get("enabled"):
                continue
            interval = int(s.get("interval_hours") or 0)
            if interval <= 0:
                continue
            last = s.get("last_run")
            if not last:
                due = True
            else:
                try:
                    last_ts = time.mktime(time.strptime(last, "%Y-%m-%d %H:%M:%S"))
                    due = (now - last_ts >= interval * 3600)
                except Exception:
                    due = True
            if not due:
                continue
            plan = _sched_plan(s)
            ok, new_tid, err = icp_task.start_plan(plan)
            if ok:
                s["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
                s["last_tid"] = new_tid
                s["imported"] = False
                s["notified"] = False
                s["last_error"] = ""
                log.info("ICP定时: 触发查询[%s / %s] 间隔%dh",
                         "、".join(plan["keywords"]), "/".join(plan["qtypes"]), interval)
            else:
                s["last_error"] = err   # 有其它查询在跑, 本分钟跳过, 下分钟重试
            changed = True
        if changed:
            _icp_sched_save(items)


# ============ 定时调度线程: 每分钟检查一次到期的项目 / ICP查询 ============
def scheduler_loop():
    while True:
        try:
            for p in store.list_projects():
                hours = int(p.get("interval_hours") or 0)
                if hours <= 0 or pipeline.is_running(p["id"]):
                    continue
                last = store.latest_run(p["id"])
                if last is None or last["status"] == "running":
                    continue  # 没扫过的等手动触发建基线
                last_ts = time.mktime(time.strptime(
                    last["started_at"], "%Y-%m-%d %H:%M:%S"))
                if time.time() - last_ts >= hours * 3600:
                    log.info("调度器: 项目 [%s] 到期(间隔%d小时), 自动扫描",
                             p["name"], hours)
                    pipeline.run_scan_async(p["id"])
            _icp_sched_tick()
        except Exception:
            log.exception("调度器异常")
        time.sleep(60)


# ============ HTTP 处理器 ============
class Handler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        pass

    # ---- 工具方法 ----
    def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8",
              extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200, extra_cookie: str = ""):
        extra = None
        if extra_cookie:
            extra = {"Set-Cookie":
                     f"{auth.SESSION_COOKIE}={extra_cookie}; Path=/; HttpOnly; SameSite=Lax"}
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   extra=extra)

    def _body(self) -> dict:
        """解析请求体(JSON). 结果缓存: 同一请求内多次调用只读一次流.

        请求流只能读一次, 之前有调用点重复 _body() 导致第二次读到空串
        报 JSONDecodeError(项目保存失败就是这个原因)。
        """
        if getattr(self, "_body_cache", None) is not None:
            return self._body_cache
        length = int(self.headers.get("Content-Length") or 0)
        self._body_cache = (json.loads(self.rfile.read(length).decode("utf-8"))
                            if length else {})
        return self._body_cache

    def _cookie(self, name: str) -> str:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    # ---- 安全入口(宝塔式闸门) ----
    def _gate_ok(self) -> bool:
        """是否通过入口闸门: 认证关闭 / 已登录 / 带正确入口 cookie."""
        if not auth.auth_enabled():
            return True
        if self._current_user():
            return True
        return auth.check_gate(self._cookie(auth.GATE_COOKIE))

    def _gate_cookie_header(self) -> str:
        return (f"{auth.GATE_COOKIE}={auth.get_entry_path()}; "
                f"Max-Age={auth.GATE_TTL}; Path=/; HttpOnly; SameSite=Lax")

    def _require_gate(self) -> bool:
        """未过闸门: 页面请求回安全入口页(404), API 回 404 JSON, 不暴露登录口."""
        if self._gate_ok():
            return True
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/"):
            self._json({"error": "not found"}, 404)
        else:
            self._send(404, ENTRY_PAGE.encode("utf-8"),
                       "text/html; charset=utf-8")
        return False

    # ---- 认证 / 授权 ----
    def _token(self) -> str:
        return self._cookie(auth.SESSION_COOKIE)

    def _current_user(self) -> dict | None:
        if not auth.auth_enabled():
            # 认证关闭: 用一个虚拟管理员, 保持所有权限逻辑不变
            return {"username": auth.ADMIN_USER, "is_admin": True}
        return auth.get_session(self._token())

    def _require_auth(self) -> bool:
        """检查登录. 未登录返回 False 并已发出 401 响应."""
        if not auth.auth_enabled():
            return True
        if self._current_user():
            return True
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/"):
            self._json({"error": "未登录", "need_login": True}, 401)
        else:
            self._send(302, b"", extra={"Location": "/login"})
        return False

    def _visible_projects(self) -> list[dict]:
        """当前用户可见的项目: 管理员全部, 普通用户只看自己的."""
        u = self._current_user()
        if u and u.get("is_admin"):
            return store.list_projects()
        return store.list_projects(owner=u["username"] if u else "__none__")

    def _check_project(self, pid: int) -> dict | None:
        """检查当前用户能否访问项目. 越权返回 None 并发 403."""
        p = store.get_project(pid)
        user = self._current_user()
        if not p or not auth.can_access_project(user, p):
            self._json({"error": "无权访问该项目"}, 403)
            return None
        return p

    def _pid(self, suffix: str = ""):
        """匹配 /api/projects/<id>[suffix] 或 /api/ledger/<id>[suffix], 返回 id"""
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/(?:projects|ledger)/(\d+)" + suffix, path)
        return int(m.group(1)) if m else None

    def _row_id(self):
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/ledger/(\d+)/(\d+)", path)
        return (int(m.group(1)), int(m.group(2))) if m else (None, None)

    def _ownership_path(self):
        """匹配 /api/ledger/<pid>/<row_id>/ownership"""
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/ledger/(\d+)/(\d+)/ownership", path)
        return (int(m.group(1)), int(m.group(2))) if m else (None, None)

    def _update_path(self):
        """匹配 /api/ledger/<pid>/<row_id>/update"""
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/ledger/(\d+)/(\d+)/update", path)
        return (int(m.group(1)), int(m.group(2))) if m else (None, None)

    def _run_action(self):
        """匹配 /api/runs/<run_id>/(pause|resume|stop)"""
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/runs/([\w-]+)/(pause|resume|stop)", path)
        return (m.group(1), m.group(2)) if m else (None, None)

    def _run_id(self):
        """匹配 /api/runs/<run_id>"""
        path = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r"/api/runs/([\w-]+)", path)
        return m.group(1) if m else None

    # ================= GET =================
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        path = parsed.path

        # 安全入口: 访问 /am-xxxx 即放行闸门, 打上 cookie 后跳登录页
        entry_path = "/" + auth.get_entry_path()
        if path.rstrip("/") == entry_path:
            self._send(302, b"", extra={"Location": "/login",
                                        "Set-Cookie": self._gate_cookie_header()})
            return

        # 闸门: 未过入口只允许入口页静态资源, 其余一律 404(含 /login)
        if not self._require_gate():
            return

        # 登录页(过闸门后不鉴权)
        if path == "/login":
            self._send(200, LOGIN_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path in ("/", "/index.html"):
            if not self._require_auth():
                return
            self._send(200, HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return

        # 当前用户信息(前端启动用, 不鉴权也能拿到"未登录"状态)
        if path == "/api/me":
            u = self._current_user()
            self._json({"logged_in": bool(u),
                        "username": u["username"] if u else "",
                        "is_admin": bool(u["is_admin"]) if u else False,
                        "auth_enabled": auth.auth_enabled()})
            return

        if not self._require_auth():
            return

        try:
            # 概览: 所有项目 + 统计 + 最近任务
            if path == "/api/overview":
                out = []
                for p in self._visible_projects():
                    p["stats"] = store.ledger_stats(p["id"])
                    p["last_run"] = store.latest_run(p["id"])
                    p["running"] = pipeline.is_running(p["id"])
                    p["queued"] = pipeline.is_queued(p["id"])
                    p["runs_count"] = len(store.list_runs(p["id"], 999))
                    p["seeds"] = store.count_seeds(p["id"])
                    out.append(p)
                self._json(out)

            elif path == "/api/projects":
                out = []
                for p in self._visible_projects():
                    p["last_run"] = store.latest_run(p["id"])
                    p["running"] = pipeline.is_running(p["id"])
                    p["queued"] = pipeline.is_queued(p["id"])
                    out.append(p)
                self._json(out)

            # 收集预检: 本轮会扫什么 / 跑哪些阶段 / 规模多大
            elif self._pid("/plan") is not None:
                pid = self._pid("/plan")
                if not self._check_project(pid):
                    return
                self._json(_build_plan(store.get_project(pid) or {}))

            # 存活复检进度
            elif self._pid("/recheck") is not None:
                pid = self._pid("/recheck")
                if not self._check_project(pid):
                    return
                self._json(recheck.get_status(pid))

            # 待人工确认的资产变化: 新发现 / 疑似下线 / 恢复上线
            elif path.startswith("/api/pending/"):
                m = re.fullmatch(r"/api/pending/(\d+)", path)
                if not m:
                    self._json({"error": "bad path"}, 400)
                    return
                pid = int(m.group(1))
                if not self._check_project(pid):
                    return
                self._json(store.list_pending(
                    pid,
                    status=qs.get("status", ["pending"])[0],
                    change_type=qs.get("type", [""])[0]))

            # 资产台账: 带筛选
            elif self._pid() is not None and path.startswith("/api/ledger/"):
                pid = self._pid()
                if not self._check_project(pid):
                    return
                data = store.list_ledger(
                    pid,
                    q=qs.get("q", [""])[0],
                    source=qs.get("source", [""])[0],
                    status=qs.get("status", [""])[0],
                    atype=qs.get("atype", [""])[0],
                    category=qs.get("category", [""])[0],
                    origin=qs.get("origin", [""])[0],
                    ownership=qs.get("ownership", [""])[0],
                    limit=int(qs.get("limit", ["2000"])[0] or 2000))
                data["stats"] = store.ledger_stats(pid)
                data["sources"] = store.ledger_sources(pid)
                # 分类字典: 前端从后端取, 避免两处硬编码不一致
                data["dicts"] = {
                    "services": store.SERVICE_LABELS,
                    "atypes": list(store.ATYPES),
                    "statuses": list(store.STATUSES),
                }
                self._json(data)

            # 基础资产种子池
            elif path.startswith("/api/seeds/"):
                m = re.fullmatch(r"/api/seeds/(\d+)", path)
                if not m:
                    self._json({"error": "bad path"}, 400)
                    return
                if not self._check_project(int(m.group(1))):
                    return
                pid = int(m.group(1))
                seed_rows = store.list_seeds(pid)
                # 按来源统计, 前端「基础资产」页展示
                by_source: dict = {}
                for r in seed_rows:
                    by_source[r.get("source") or "（未标来源）"] = \
                        by_source.get(r.get("source") or "（未标来源）", 0) + 1
                self._json({
                    "rows": seed_rows,
                    "stats": {
                        "all": len(seed_rows),
                        "domain": sum(1 for r in seed_rows if r.get("atype") == "域名"),
                        "ip": sum(1 for r in seed_rows if r.get("atype") == "ip"),
                        "by_source": by_source,
                    },
                })

            # 域名解析记录: 最近一轮快照 + 与上一轮对比(新增/变化/消失)
            elif path.startswith("/api/dns/"):
                m = re.fullmatch(r"/api/dns/(\d+)", path)
                if not m:
                    self._json({"error": "bad path"}, 400)
                    return
                if not self._check_project(int(m.group(1))):
                    return
                self._json(store.list_dns_view(
                    int(m.group(1)), q=qs.get("q", [""])[0]))

            # 每日台账: 按天看「那天在册」的资产快照
            elif path.startswith("/api/daily/"):
                m = re.fullmatch(r"/api/daily/(\d+)", path)
                if not m:
                    self._json({"error": "bad path"}, 400)
                    return
                pid = int(m.group(1))
                if not self._check_project(pid):
                    return
                idx = store.ledger_daily_index(pid)
                date = qs.get("date", [""])[0].strip()
                only_new = qs.get("only_new", ["0"])[0] in ("1", "true")
                if not date:
                    # 默认落在「最近一次真正跑过采集」的那天: 今天还没跑时
                    # 直接给空快照没意义, 看昨天那轮更有用
                    ran = [x["date"] for x in idx if x.get("runs")]
                    date = ran[0] if ran else (idx[0]["date"] if idx else "")
                snap = (store.ledger_snapshot(pid, date, only_new)
                        if date else {"rows": [], "total": 0, "date": ""})
                snap["dates"] = idx
                snap["only_new"] = only_new
                # 分类字典与台账口径保持一致
                snap["dicts"] = {"services": store.SERVICE_LABELS,
                                 "statuses": list(store.STATUSES)}
                self._json(snap)

            # 台账导出 CSV
            elif self._pid("/export") is not None:
                pid = self._pid("/export")
                if not self._check_project(pid):
                    return
                data = store.list_ledger(
                    pid, q=qs.get("q", [""])[0], source=qs.get("source", [""])[0],
                    status=qs.get("status", [""])[0], atype=qs.get("atype", [""])[0],
                    category=qs.get("category", [""])[0],
                    origin=qs.get("origin", [""])[0],
                    ownership=qs.get("ownership", [""])[0],
                    limit=100000)
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(["类型", "服务类别", "资产", "访问地址", "归属", "来源",
                            "标题", "指纹", "IP", "端口", "服务", "版本/Banner",
                            "favicon", "归属确认", "状态", "首次发现", "最近扫描",
                            "下线时间"])
                STATUS_LABELS = {"alive": "存活", "unverified": "待验证",
                                 "offline": "下线"}
                for r in data["rows"]:
                    w.writerow([r["atype"], CAT_LABELS.get(r["category"], "-"),
                                r["asset"], r["url"], r["domain"], r["source"],
                                r["title"], r["tech"], r["ip"], r["port"] or "",
                                r["service"], r["banner"],
                                r["favicon"], OWN_LABELS.get(r["ownership"], ""),
                                STATUS_LABELS.get(r["status"], r["status"]),
                                r["first_seen"], r["last_seen"],
                                r.get("offline_at") or ""])
                body = ("\ufeff" + buf.getvalue()).encode("utf-8")
                proj = store.get_project(pid) or {}
                fname = urllib.parse.quote(f"{proj.get('name', 'assets')}.csv")
                self._send(200, body, "text/csv; charset=utf-8", {
                    "Content-Disposition": f"attachment; filename*=UTF-8''{fname}"})

            elif self._pid() is not None:
                p = self._check_project(self._pid())
                if not p:
                    return
                self._json(p)

            elif self._pid("/runs") is not None:
                if not self._check_project(self._pid("/runs")):
                    return
                self._json(store.list_runs(self._pid("/runs")))

            elif self._pid("/results") is not None:
                pid = self._pid("/results")
                if not self._check_project(pid):
                    return
                run_id = qs.get("run_id", [None])[0]
                if not run_id:
                    last = store.latest_run(pid)
                    run_id = last["run_id"] if last else ""
                assets = store.get_run_assets(pid, run_id) if run_id else []
                self._json({"run_id": run_id, "assets": assets[:2000],
                            "total": len(assets)})

            elif self._pid("/diff") is not None:
                pid = self._pid("/diff")
                if not self._check_project(pid):
                    return
                prev, cur = store.latest_two_finished_runs(pid)
                if not (prev and cur):
                    self._json({"report": "", "msg": "不足两轮已完成扫描, 无法对比"})
                    return
                d = differ.diff_runs(store.get_run_assets(pid, prev["run_id"]),
                                     store.get_run_assets(pid, cur["run_id"]))
                self._json({"prev": prev, "cur": cur,
                            "report": differ.format_report(d, prev["run_id"],
                                                           cur["run_id"]),
                            "data": d})

            # ICP 备案查询: 任务状态 / 结果 / 导出 CSV
            elif path == "/api/icp/status":
                self._json(icp_task.get_status(qs.get("id", [""])[0]))

            elif path == "/api/icp/result":
                self._json(icp_task.get_result(qs.get("id", [""])[0]))

            # ICP 定时查询任务列表(附每个任务最近一次的运行状态)
            elif path == "/api/icp/schedules":
                items = _icp_sched_load()
                for s in items:
                    if s.get("last_tid"):
                        st = icp_task.get_status(s["last_tid"])
                        s["_live"] = {"running": st.get("running", False),
                                      "phase": st.get("phase", "")}
                    else:
                        s["_live"] = {"running": False, "phase": ""}
                    s["_has_baseline"] = bool(s.get("baseline"))
                    s.pop("baseline", None)   # 快照较大的字段不下发浏览器
                self._json({"rows": items})

            elif path == "/api/icp/export":
                res = icp_task.get_result(qs.get("id", [""])[0])
                rows = res.get("rows") or []
                meta = res.get("meta") or {}
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(["类型", "名称", "备案号", "主体备案号", "主办单位",
                            "单位性质", "审核日期", "主体地址", "前置审批", "版本"])
                for r in rows:
                    w.writerow([r.get(k, "") for k in
                                ("类型", "名称", "备案号", "主体备案号", "主办单位",
                                 "单位性质", "审核日期", "主体地址", "前置审批", "版本")])
                body = ("\ufeff" + buf.getvalue()).encode("utf-8")
                kw = re.sub(r"[^\w\u4e00-\u9fff-]", "_", meta.get("keyword", "icp"))[:40]
                fname = urllib.parse.quote(f"ICP备案-{kw}.csv")
                self._send(200, body, "text/csv; charset=utf-8", {
                    "Content-Disposition": f"attachment; filename*=UTF-8''{fname}"})

            elif path == "/api/settings":
                self._json(store.all_settings())

            elif path == "/api/users":
                if not self._current_user().get("is_admin"):
                    self._json({"error": "仅管理员可查看用户"}, 403)
                    return
                self._json({"rows": store.list_users()})

            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            log.exception("GET %s 异常", path)
            self._json({"error": str(e)}, 500)

    # ================= POST =================
    def do_POST(self):
        self._body_cache = None      # 每请求重置, 防 keep-alive 串味
        try:
            # ---- 安全入口校验(放行闸门用, 不需要已登录) ----
            if self._route(r"/api/gate"):
                body = self._body()
                ip = self.client_address[0]
                if auth.gate_locked(ip):
                    self._json({"error": f"尝试次数过多，请 {auth.GATE_LOCK_SECONDS} 秒后再试"}, 429)
                    return
                if auth.check_gate(str(body.get("entry", "")).strip()):
                    self._send(200,
                               json.dumps({"ok": True}).encode("utf-8"),
                               extra={"Set-Cookie": self._gate_cookie_header()})
                    return
                auth.gate_failed(ip)
                self._json({"error": "安全入口不正确"}, 403)
                return

            # 闸门: 下面所有接口(含登录)都必须先过入口
            if not self._require_gate():
                return

            # ---- 登录 / 登出 (过了闸门, 不鉴权) ----
            if self._route(r"/api/login"):
                body = self._body()
                user = auth.authenticate(body.get("username", ""),
                                         body.get("password", ""))
                if not user:
                    self._json({"error": "账号或密码错误"}, 401)
                    return
                token = auth.create_session(user)
                self._json({"ok": True, "username": user["username"],
                            "is_admin": user["is_admin"]}, extra_cookie=token)
                return

            if self._route(r"/api/logout"):
                auth.destroy_session(self._token())
                self._json({"ok": True},
                           extra={"Set-Cookie":
                                  f"{auth.SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"})
                return

            if not self._require_auth():
                return

            # ---- 用户管理 (仅管理员) ----
            if self._route(r"/api/users"):
                u = self._current_user()
                if not u.get("is_admin"):
                    self._json({"error": "仅管理员可管理用户"}, 403)
                    return
                self._json({"rows": store.list_users()})
                return

            m_user = re.fullmatch(r"/api/users/([^/]+)(?:/(password|status|admin))?",
                                  urllib.parse.urlparse(self.path).path)
            if m_user:
                u = self._current_user()
                if not u.get("is_admin"):
                    self._json({"error": "仅管理员可管理用户"}, 403)
                    return
                target, action = m_user.group(1), m_user.group(2)
                body = self._body()
                if action is None:      # 新建用户
                    if not target or store.get_user(target):
                        self._json({"error": "用户名无效或已存在"}, 400)
                        return
                    if not body.get("password"):
                        self._json({"error": "密码不能为空"}, 400)
                        return
                    store.add_user(target, auth.hash_password(body["password"]),
                                   bool(body.get("is_admin")))
                    self._json({"ok": True})
                elif action == "password":
                    store.update_user_password(target, auth.hash_password(body["password"]))
                    self._json({"ok": True})
                elif action == "status":
                    store.set_user_status(target, bool(body.get("disabled")))
                    self._json({"ok": True})
                elif action == "admin":
                    store.set_user_admin(target, bool(body.get("is_admin")))
                    self._json({"ok": True})
                return

            # 存活复检: 重新探测现有资产(不新增资产)
            pid_rc = self._pid("/recheck")
            if pid_rc is not None:
                if not self._check_project(pid_rc):
                    return
                scope = str(self._body().get("scope") or "all")
                if not recheck.run_async(pid_rc, scope):
                    st = recheck.get_status(pid_rc)
                    self._json({"started": False,
                                "error": st.get("error") or "该项目正在探测中，请稍候"}, 400)
                    return
                self._json({"started": True, "scope": scope})
                return

            # 人工确认/忽略待确认的资产变化
            m_pend = re.fullmatch(r"/api/pending/(\d+)",
                                  urllib.parse.urlparse(self.path).path)
            if m_pend:
                pid_p = int(m_pend.group(1))
                if not self._check_project(pid_p):
                    return
                body = self._body()
                ids = body.get("ids")
                if ids == "all" or ids is None:
                    ids = []
                u = self._current_user()
                self._json(store.decide_pending(
                    pid_p, ids, str(body.get("action") or ""),
                    user=(u or {}).get("username", "")))
                return

            # 手工新增资产到台账
            pid_add = self._pid("/add")
            if pid_add is not None:
                if not self._check_project(pid_add):
                    return
                self._json(store.add_ledger_asset(pid_add, self._body()))
                return

            # 改资产标签: 状态 / 服务分类 / 资产分类 / 基本信息
            pid_u, row_u = self._update_path()
            if pid_u is not None:
                if not self._check_project(pid_u):
                    return
                self._json(store.update_ledger_asset(pid_u, row_u, self._body()))
                return

            # 人工标记归属: 确认 / 待定 / 排除 (C 段资产由用户自己判定)
            pid_, row_ = self._ownership_path()
            if pid_ is not None:
                if not self._check_project(pid_):
                    return
                val = str(self._body().get("value") or "").strip()
                self._json({"ok": store.set_ledger_ownership(pid_, row_, val),
                            "value": val})
                return

            # 目标识别预览: 快速收集弹窗里边输边看
            if self._route(r"/api/targets/preview"):
                parsed = targets.parse_targets(
                    str(self._body().get("targets") or ""))
                self._json({
                    "summary": targets.summarize(parsed),
                    "parsed": parsed,
                    "kinds": {k: len(v) for k, v in parsed.items()
                              if isinstance(v, list) and v},
                })

            # 任务控制: 暂停 / 继续 / 停止
            elif self._run_action()[0]:
                run_id, action = self._run_action()
                ctl = control.get(run_id)
                if ctl is None:
                    label = {"pause": "暂停", "resume": "继续", "stop": "停止"}[action]
                    self._json({"error": "任务已结束，无法%s" % label}, 404)
                    return
                if action == "pause":
                    ok, new = ctl.pause(), "paused"
                elif action == "resume":
                    ok, new = ctl.resume(), "running"
                else:
                    ok, new = ctl.stop(), "stopped"
                if ok:
                    store.set_run_status(run_id, new)
                self._json({"ok": ok, "status": new})

            # 删除任务记录(该轮快照一并删除, 台账不动)
            elif self._run_id():
                run_id = self._run_id()
                ctl = control.get(run_id)
                if ctl is not None:
                    ctl.stop()      # 还在跑的先叫停
                self._json({"ok": store.delete_run(run_id)})

            # 快速收集: 混合目标 -> 自动建项目(或并入) -> 按开关跑一轮
            elif self._route(r"/api/quickscan"):
                body = self._body()
                text = str(body.get("targets") or "").strip()
                parsed = targets.parse_targets(text)
                hits = sum(len(parsed[k])
                           for k in ("ips", "domains", "companies", "cidrs"))
                if not hits:
                    self._json({"error": "没有识别到有效目标"
                                         "（支持 IP / 域名 / 公司名 / C 段）"}, 400)
                    return
                fields = targets.to_project_fields(parsed)
                st = targets.parse_stages(body.get("stages"))
                if not any(st[k] for k in ("beian", "fofa", "subdomain",
                                           "cidr", "portscan", "web")):
                    self._json({"error": "所有收集阶段都关了，没什么可做的"}, 400)
                    return

                ports = str(body.get("ports") or "top1000").strip()
                try:
                    conc = int(body.get("concurrency") or 1000)
                    tmo = int(body.get("timeout") or 2)
                except (TypeError, ValueError):
                    conc, tmo = 1000, 2

                # ---- 规模估算: 超过阈值先让用户确认, 避免误触"全端口 x 大网段" ----
                try:
                    n_ports = len(portscan.parse_ports(ports))
                except Exception:
                    n_ports = 0
                n_ips = len(fields["ips"])
                # 域名也要探端口(用域名直连), 一起算进规模估算, 别让用户
                # 以为只扫了那几个 IP
                n_doms = len(fields["domains"]) if st["portscan"] else 0
                cidr_note = ""
                if parsed["cidrs"]:
                    # C 段不会整段扫端口(只扫 FOFA 查回、且能确认归属的资产 IP),
                    # 每段按 100 个资产保守估, 实际取决于 FOFA 收录情况
                    n_ips += 100 * len(parsed["cidrs"])
                    cidr_note = ("（C 段按每段约 100 个资产估算，"
                                 "不是整段 256 个；且只扫能确认归属的）")
                if n_doms:
                    cidr_note += "（域名按 %d 个估算，子域名会在此基础上增加）" % n_doms
                est_probes = (n_ips + n_doms) * n_ports
                if est_probes >= 500000 and not body.get("confirm"):
                    mins = max(1, int(est_probes / 500 / 60))
                    self._json({
                        "need_confirm": True,
                        "estimate": {"ips": n_ips, "domains": n_doms,
                                     "ports": n_ports,
                                     "probes": est_probes, "minutes": mins},
                        "msg": "预计 %d 次探测（%d 个 IP + %d 个域名，各 × %d 个端口），"
                               "约 %d 分钟%s"
                               % (est_probes, n_ips, n_doms, n_ports, mins, cidr_note),
                    })
                    return

                save_to = int(body.get("save_to") or 0)
                if save_to and not self._check_project(save_to):
                    return
                proj = store.get_project(save_to) if save_to else None
                if proj:
                    pid = save_to
                    upd = {
                        "targets": _merge_csv(proj.get("targets"), text),
                        "domains": _merge_csv(proj.get("domains"),
                                              fields["domains"]),
                        "cidrs": _merge_csv(proj.get("cidrs"), fields["cidrs"]),
                        "stages": targets.stages_to_str(st),
                        "ports": ports, "concurrency": conc, "timeout": tmo,
                    }
                    if fields["company"] and not proj.get("company"):
                        upd["company"] = fields["company"]
                    store.update_project(pid, upd)
                else:
                    name = str(body.get("project_name") or "").strip() or (
                        "快速收集 · " + targets.summarize(parsed))
                    pid = store.add_project({
                        "name": name,
                        "owner": self._current_user()["username"],
                        "company": fields["company"], "icp_number": "",
                        "domains": fields["domains"], "targets": text,
                        "cidrs": fields["cidrs"], "ports": ports,
                        "concurrency": conc, "timeout": tmo,
                        "sub_wordlist": "", "sub_level": "standard",
                        "stages": targets.stages_to_str(st),
                        "dingtalk_webhook": "", "wecom_webhook": "",
                        "interval_hours": 0,
                    })

                base = store.get_project(pid) or {}
                override = {
                    "ips": fields["ips"],
                    "extra_ports": fields["extra_ports"],
                    "companies": fields["companies"],
                    "domains": base.get("domains") or fields["domains"],
                    "cidrs": base.get("cidrs") or fields["cidrs"],
                    "targets": base.get("targets") or text,
                    "stages": targets.stages_to_str(st),
                    "ports": ports, "concurrency": conc, "timeout": tmo,
                }
                started = pipeline.run_scan_async(pid, override)
                self._json({"id": pid, "started": started,
                            "name": base.get("name") or "",
                            "summary": targets.summarize(parsed),
                            "error": "" if started else "该项目正在收集，请稍后"})

            elif self._route(r"/api/projects"):
                data = self._clean_project(self._body())
                if not data.get("name"):
                    self._json({"error": "项目名称必填"}, 400)
                    return
                # 新项目归当前用户; 管理员可指定 owner
                u = self._current_user()
                data["owner"] = str(self._body().get("owner") or u["username"]) \
                    if u.get("is_admin") else u["username"]
                self._json({"id": store.add_project(data)})

            elif self._pid("/import") is not None:
                pid = self._pid("/import")
                if not self._check_project(pid):
                    return
                r = store.import_assets(pid, self._body().get("text", ""))
                self._json(r)

            # 清空种子池 (不影响台账)
            elif (m := re.fullmatch(r"/api/seeds/(\d+)/clear",
                                    urllib.parse.urlparse(self.path).path)):
                pid = int(m.group(1))
                if not self._check_project(pid):
                    return
                self._json({"cleared": store.clear_seeds(pid)})

            elif self._pid("/scan") is not None:
                pid = self._pid("/scan")
                if not self._check_project(pid):
                    return
                body = self._body()
                override = {}
                # 收集前确认页可以临时改端口 / 阶段（只对本轮生效，不改项目配置）
                if body.get("ports"):
                    override["ports"] = str(body["ports"]).strip()
                if body.get("stages") is not None:
                    override["stages"] = targets.stages_to_str(
                        targets.parse_stages(body["stages"]))
                started = pipeline.run_scan_async(pid, override or None)
                self._json({"started": started,
                            "error": "" if started else "该项目正在收集，请稍后"})

            elif self._pid() is not None:
                if not self._check_project(self._pid()):
                    return
                store.update_project(self._pid(), self._clean_project(self._body()))
                self._json({"ok": True})

            # 测试 FOFA Key: 用输入框当前值(未保存也能测), 空则回退到已存配置
            elif self._route(r"/api/settings/test_fofa"):
                body = self._body()
                email = str(body.get("email") or "").strip()
                key = str(body.get("key") or "").strip()
                if not email or not key:
                    s = store.all_settings()
                    email = email or str(s.get("fofa_email") or "").strip()
                    key = key or str(s.get("fofa_key") or "").strip()
                self._json(fofa.test_key(email, key))

            # ICP 备案查询: 启动异步查询
            elif self._route(r"/api/icp/query"):
                body = self._body()
                ok, tid, err = icp_task.start(
                    str(body.get("keyword") or "").strip(),
                    str(body.get("qtype") or "web").strip(),
                    str(body.get("kind") or "company").strip(),
                    max_pages=int(body.get("max_pages") or 20))
                if not ok:
                    self._json({"started": False, "error": err}, 400)
                    return
                self._json({"started": True, "id": tid})

            # 把某次 ICP 查询结果导入到指定项目的种子池
            elif self._route(r"/api/icp/import"):
                body = self._body()
                pid = int(body.get("project_id") or 0)
                if not self._check_project(pid):
                    return
                res = icp_task.get_result(str(body.get("id") or ""))
                seeds = icp_task.to_seeds(res.get("rows") or [])
                n = store.add_seeds(pid, seeds) if seeds else 0
                self._json({"imported": n, "total": len(seeds)})

            # ICP 定时查询任务: save / delete / toggle / run
            elif self._route(r"/api/icp/schedule"):
                body = self._body()
                action = str(body.get("action") or "")
                with ICP_SCHED_LOCK:
                    items = _icp_sched_load()
                    if action == "save":
                        sch = body.get("sch") or {}
                        # 新格式: keywords 数组 / qtypes 数组; 兼容旧 keyword/qtype 单值
                        kws = sch.get("keywords")
                        if not isinstance(kws, list):
                            kws = [sch.get("keyword")] if sch.get("keyword") else []
                        kws = [str(x).strip() for x in kws if str(x).strip()]
                        if not kws:
                            self._json({"error": "至少填写一个公司名/查询词"}, 400)
                            return
                        qts = sch.get("qtypes")
                        if not isinstance(qts, list):
                            qts = [sch.get("qtype")] if sch.get("qtype") else []
                        qts = [str(x).strip() for x in qts if str(x).strip()]
                        if not qts:
                            self._json({"error": "至少勾选一个资产类型"}, 400)
                            return
                        nt = str(sch.get("notify_type") or "")
                        hook = str(sch.get("notify_webhook") or "").strip()
                        if hook and nt not in ("dingtalk", "wecom"):
                            self._json({"error": "推送平台只能选钉钉或企业微信"}, 400)
                            return
                        sid = str(sch.get("id") or "")
                        rec = {
                            "id": sid or ("s" + str(int(time.time() * 1000))),
                            "label": str(sch.get("label") or "").strip(),
                            "keywords": kws, "keyword": kws[0],   # keyword 保留兼容
                            "qtypes": qts, "qtype": qts[0],        # qtype  保留兼容
                            "kind": str(sch.get("kind") or "company"),
                            "interval_hours": int(sch.get("interval_hours") or 24),
                            "enabled": bool(sch.get("enabled", True)),
                            "import_pid": int(sch.get("import_pid") or 0),
                            "max_pages": int(sch.get("max_pages") or 20),
                            # 查询间隔(秒): 每组查询之间等待, 默认30, 0=不等待, 上限600
                            "query_interval": max(0, min(
                                int(sch.get("query_interval", 30) or 0), 600)),
                            "notify_type": nt, "notify_webhook": hook,
                            # 推送模式: diff=只推差异(默认), full=每次推全部
                            "push_mode": ("full" if str(sch.get("push_mode")) == "full"
                                          else "diff"),
                            "last_run": "", "last_tid": "", "last_count": 0,
                            "last_error": "", "imported": False, "notified": False,
                            "created_at": str(sch.get("created_at") or
                                              time.strftime("%Y-%m-%d %H:%M:%S")),
                        }
                        # 更新时保留运行态字段(含基线快照)
                        old = next((x for x in items if x.get("id") == rec["id"]), None)
                        if old:
                            for k in ("last_run", "last_tid", "last_count",
                                      "last_error", "imported", "notified", "created_at",
                                      "baseline", "baseline_at", "last_push",
                                      "last_push_ok", "last_push_err", "last_add",
                                      "last_rm", "last_diff_full"):
                                # 用 rec.get 兜底: 新 rec 没有 baseline 等运行态字段,
                                # 直接写 rec[k] 会 KeyError(编辑保存曾因此 500)
                                if k in old:
                                    rec[k] = old[k]
                            # 查询范围变了 -> 旧基线失效, 清掉让下次推全量
                            scope = lambda x: (x.get("keywords") or [x.get("keyword")],
                                               x.get("qtypes") or [x.get("qtype")],
                                               x.get("kind") or "company")
                            if scope(rec) != scope(old):
                                rec["baseline"] = None
                                rec["baseline_at"] = ""
                            items[items.index(old)] = rec
                        else:
                            items.append(rec)
                        _icp_sched_save(items)
                        self._json({"ok": True, "id": rec["id"]})
                    elif action == "delete":
                        sid = str(body.get("id") or "")
                        _icp_sched_save([x for x in items if x.get("id") != sid])
                        self._json({"ok": True})
                    elif action == "toggle":
                        sid = str(body.get("id") or "")
                        target = next((x for x in items if x.get("id") == sid), None)
                        if not target:
                            self._json({"error": "任务不存在"}, 404)
                            return
                        target["enabled"] = bool(body.get("enabled"))
                        _icp_sched_save(items)
                        self._json({"ok": True})
                    elif action == "run":
                        sid = str(body.get("id") or "")
                        target = next((x for x in items if x.get("id") == sid), None)
                        if not target:
                            self._json({"error": "任务不存在"}, 404)
                            return
                        ok, tid, err = icp_task.start_plan(_sched_plan(target))
                        if not ok:
                            self._json({"error": err}, 400)
                            return
                        target["last_tid"] = tid
                        target["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        target["imported"] = False
                        target["notified"] = False   # 跑完后走同样的对比推送流程
                        target["last_error"] = ""    # 清掉上一次的旧错误, 别在列表里残留
                        _icp_sched_save(items)
                        self._json({"ok": True, "id": tid})
                    elif action == "reset_baseline":
                        sid = str(body.get("id") or "")
                        target = next((x for x in items if x.get("id") == sid), None)
                        if not target:
                            self._json({"error": "任务不存在"}, 404)
                            return
                        target["baseline"] = None
                        target["baseline_at"] = ""
                        _icp_sched_save(items)
                        self._json({"ok": True,
                                    "msg": "基线已清空, 下次推送将是全量结果"})
                    elif action == "test_notify":
                        nt = str(body.get("notify_type") or "")
                        hook = str(body.get("notify_webhook") or "").strip()
                        if not hook:
                            self._json({"ok": False, "error": "请先填写 Webhook 地址"}, 400)
                            return
                        text = ("### ICP备案定时监测 · 推送测试\n\n"
                                "如果你看到这条消息，说明 **%s** Webhook 配置正确。\n"
                                "任务跑完后，查到的备案明细会按这个通道推送。" %
                                ("钉钉" if nt == "dingtalk" else "企业微信"))
                        ok, err = notify.push_markdown(nt, hook,
                                                       "ICP备案推送测试", text)
                        self._json({"ok": ok, "error": err})
                    else:
                        self._json({"error": "未知操作"}, 400)

            elif self._route(r"/api/settings/test_notify"):
                body = self._body()
                kind = str(body.get("kind") or "dingtalk")
                hook = str(body.get("webhook") or "").strip()
                text = ("### ⚠️ 资产变化提醒 · 测试\n\n"
                        "如果你看到这条消息，说明机器人配置正确。\n\n"
                        "之后每轮采集结束，只要和**已确认台账**对不上"
                        "（新资产 / 疑似下线），就会发这类消息，"
                        "并提示需要人工确认。")
                ok, err = notify.push_markdown(kind, hook,
                                               "资产变化提醒 · 测试", text)
                self._json({"ok": ok, "error": err})

            elif self._route(r"/api/settings"):
                body = self._body()
                for k, v in body.items():
                    if k in ("fofa_email", "fofa_key", "shodan_key",
                             "notify_kind", "notify_webhook", "public_url"):
                        store.set_setting(k, str(v))
                # 认证开关仅管理员可改
                if "auth_enabled" in body:
                    if not self._current_user().get("is_admin"):
                        self._json({"error": "仅管理员可改认证开关"}, 403)
                        return
                    auth.set_auth_enabled(bool(body["auth_enabled"]))
                self._json({"ok": True})

            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            log.exception("POST 异常")
            self._json({"error": str(e)}, 500)

    # ================= DELETE =================
    def do_DELETE(self):
        self._body_cache = None      # 每请求重置
        try:
            if not self._require_auth():
                return
            # 删除用户(仅管理员)
            m = re.fullmatch(r"/api/users/([^/]+)",
                             urllib.parse.urlparse(self.path).path)
            if m:
                if not self._current_user().get("is_admin"):
                    self._json({"error": "仅管理员可管理用户"}, 403)
                    return
                store.delete_user(m.group(1))
                self._json({"ok": True})
                return
            # 删除任务(有 control 的先停掉, 避免线程还在写数据)
            rid = self._run_id()
            if rid:
                ctl = control.get(rid)
                if ctl is not None:
                    ctl.stop()
                self._json({"ok": store.delete_run(rid)})
                return
            pid, row_id = self._row_id()
            if pid is not None:
                if not self._check_project(pid):
                    return
                self._json({"ok": store.delete_ledger_row(pid, row_id)})
            elif self._pid() is not None:
                if not self._check_project(self._pid()):
                    return
                store.delete_project(self._pid())
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": str(e)}, 500)

    def _route(self, pattern: str) -> bool:
        return bool(re.fullmatch(pattern, urllib.parse.urlparse(self.path).path))

    @staticmethod
    def _clean_project(data: dict) -> dict:
        out = {}
        for k in PROJECT_FIELDS:
            if k not in data:
                continue
            v = data[k]
            if k in INT_FIELDS:
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    v = 0
            elif k == "stages":
                # 前端可能传 dict / 逗号串 / 数组, 统一存成逗号串
                v = targets.stages_to_str(targets.parse_stages(v))
            else:
                v = str(v or "").strip()
            out[k] = v
        return out


# ============ 前端页面 (单文件 SPA, 深色平台风格) ============
# 未过安全入口时展示的页面: 404 状态 + 输入框, 不泄露登录页存在
ENTRY_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>403 · AssetMonitor</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font:14px/1.6 "Segoe UI","Microsoft YaHei",sans-serif;background:#0b0f14;color:#d7dee8;
     display:flex;align-items:center;justify-content:center;height:100vh}
.box{width:400px;background:#111a26;border:1px solid #1e2a3a;border-radius:12px;padding:32px}
.box h1{font-size:16px;font-weight:500;margin-bottom:10px}
.box p{color:#8b98a9;font-size:13px;margin-bottom:22px}
input{width:100%;padding:10px 12px;background:#0d1420;border:1px solid #1e2a3a;border-radius:6px;
      color:#d7dee8;font-size:14px;margin-bottom:12px;outline:none}
input:focus{border-color:#2f81f7}
button{width:100%;padding:10px;background:#2f81f7;color:#fff;border:0;border-radius:6px;
       font-size:14px;cursor:pointer}
button:hover{background:#388bfd}
.err{color:#f85149;font-size:12px;min-height:20px;margin-bottom:6px}
.foot{margin-top:22px;padding-top:16px;border-top:1px solid #1e2a3a;color:#5f6d7e;font-size:11px;line-height:1.9}
.foot code{background:#0d1420;color:#79c0ff;padding:1px 5px;border-radius:3px;font-size:11px}
</style>
</head>
<body>
<div class="box">
  <h1>安全入口验证</h1>
  <p>该服务启用了安全入口，请输入启动横幅中显示的入口路径后继续。</p>
  <div id="err" class="err"></div>
  <input id="entry" placeholder="例如 am-xxxxxxxxxxxx" autocomplete="off" autofocus
         onkeydown="if(event.key==='Enter')doGate()">
  <button onclick="doGate()">验证并进入</button>
  <div class="foot">
    入口路径在服务启动时于控制台打印，形如 <code>am-xxxxxxxxxxxx</code>。<br>
    忘记入口可在服务端执行 <code>python cli.py entry</code> 查看或重置。
  </div>
</div>
<script>
async function doGate(){
  const err=document.getElementById('err'); err.textContent='';
  const r=await fetch('/api/gate',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({entry:document.getElementById('entry').value.trim()})});
  const d=await r.json();
  if(d.ok) location.href='/login'; else err.textContent=d.error||'验证失败';
}
</script>
</body>
</html>"""

LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · AssetMonitor</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font:14px/1.6 "Segoe UI","Microsoft YaHei",sans-serif;background:#0b0f14;color:#d7dee8;
     display:flex;align-items:center;justify-content:center;height:100vh}
.box{width:360px;background:#111a26;border:1px solid #1e2a3a;border-radius:12px;padding:32px}
.box h1{font-size:18px;font-weight:500;margin-bottom:6px}
.box .sub{color:#8b98a9;font-size:12px;margin-bottom:24px}
label{display:block;font-size:12px;color:#8b98a9;margin-bottom:6px}
input{width:100%;padding:10px 12px;background:#0d1420;border:1px solid #1e2a3a;border-radius:6px;
      color:#d7dee8;font-size:14px;margin-bottom:16px;outline:none}
input:focus{border-color:#2f81f7}
button{width:100%;padding:10px;background:#2f81f7;color:#fff;border:0;border-radius:6px;
       font-size:14px;cursor:pointer}
button:hover{background:#388bfd}
.err{color:#f85149;font-size:12px;min-height:20px;margin-bottom:8px}
.foot{margin-top:20px;text-align:center;color:#5f6d7e;font-size:11px}
</style>
</head>
<body>
<div class="box">
  <h1>资产测绘与监测平台</h1>
  <div class="sub">请登录后继续</div>
  <form onsubmit="doLogin();return false">
    <label>用户名</label>
    <input id="u" autocomplete="username" autofocus>
    <label>密码</label>
    <input id="p" type="password" autocomplete="current-password">
    <div class="err" id="err"></div>
    <button type="submit">登录</button>
  </form>
  <div class="foot">AssetMonitor · 内部系统</div>
</div>
<script>
async function doLogin(){
  const err=document.getElementById('err'); err.textContent='';
  const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:document.getElementById('u').value,
                         password:document.getElementById('p').value})});
  const d=await r.json();
  if(d.ok) location.href='/'; else err.textContent=d.error||'登录失败';
}
</script>
</body>
</html>"""

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AssetMonitor · 资产测绘与监测平台</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
 --bg:#0b0f14; --side:#0d1420; --panel:#111a26; --panel2:#16212f;
 --line:#1e2a3a; --text:#d7dee8; --muted:#8b98a9; --dim:#5f6d7e;
 --blue:#2f81f7; --green:#3fb950; --red:#f85149; --amber:#d29922; --purple:#a371f7;
}
body{font:13px/1.6 "Segoe UI","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text);height:100vh;overflow:hidden}
.app{display:flex;height:100vh}
/* ---- 侧边栏 ---- */
.side{width:218px;background:var(--side);border-right:1px solid var(--line);display:flex;flex-direction:column;flex-shrink:0}
.brand{display:flex;gap:10px;align-items:center;padding:16px 16px 14px}
.logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#2f81f7,#a371f7);display:flex;align-items:center;justify-content:center;font-weight:600;color:#fff;font-size:15px}
.brand b{font-size:14px;display:block}
.brand i{font-size:11px;color:var(--dim);font-style:normal}
nav{padding:6px 8px;border-bottom:1px solid var(--line);padding-bottom:12px}
nav a{display:flex;align-items:center;gap:9px;padding:8px 10px;border-radius:7px;color:var(--muted);text-decoration:none;font-size:13px;cursor:pointer;margin-bottom:2px}
nav a:hover{background:var(--panel);color:var(--text)}
nav a.on{background:#16283f;color:#cfe3ff}
nav a .ic{width:16px;text-align:center;font-size:13px;opacity:.85}
.projhead{display:flex;justify-content:space-between;align-items:center;padding:12px 16px 6px;font-size:11px;color:var(--dim);letter-spacing:.5px}
.projhead button{background:none;border:1px solid var(--line);color:var(--muted);width:20px;height:20px;border-radius:5px;cursor:pointer;line-height:1}
.projlist{flex:1;overflow:auto;padding:0 8px 12px}
.pitem{padding:8px 10px;border-radius:7px;cursor:pointer;margin-bottom:3px;border:1px solid transparent}
.pitem:hover{background:var(--panel)}
.pitem.on{background:#16283f;border-color:#1f3a5c}
.pitem b{display:block;font-size:12.5px;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pitem span{font-size:11px;color:var(--dim)}
/* ---- 主区域 ---- */
main{flex:1;display:flex;flex-direction:column;overflow:hidden}
.top{display:flex;justify-content:space-between;align-items:center;padding:13px 22px;border-bottom:1px solid var(--line);gap:14px;flex-shrink:0}
.top h1{font-size:15px;font-weight:500}
.top .sub{font-size:11.5px;color:var(--dim);margin-top:1px}
.acts{display:flex;gap:8px}
button{background:var(--panel2);border:1px solid var(--line);color:var(--text);padding:6px 13px;border-radius:6px;cursor:pointer;font-size:12.5px}
button:hover{border-color:#2c3d52;background:#1a2637}
button.primary{background:var(--blue);border-color:var(--blue);color:#fff}
button.primary:hover{background:#3d8ef8}
button.danger{color:var(--red);border-color:#3a2226}
button.danger:hover{background:#2a1518}
button:disabled{opacity:.5;cursor:not-allowed}
.scroll{flex:1;overflow:auto;padding:16px 22px 40px}
/* ---- 统计卡片 ---- */
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.chip{background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:4px 14px;font-size:12px;color:var(--muted);cursor:pointer;user-select:none}
.chip b{color:var(--text);font-weight:500;margin-left:5px}
.chip.on{border-color:#2f5f9e;background:#132536;color:#cfe3ff}
.chip.on b{color:#cfe3ff}
/* 三组标签之间的分隔线 */
.chip-sep{display:inline-block;width:1px;height:16px;background:var(--line);margin:0 3px}
/* 筛选栏右侧操作提示 */
.fhint{font-size:11px;color:var(--dim);margin-left:auto;white-space:nowrap}
/* 复检进度条 */
.rcbanner{display:flex;align-items:center;gap:8px;padding:8px 12px;margin-bottom:10px;
  border-radius:8px;background:#132536;border:1px solid #2f5f9e;font-size:12px;color:#cfe3ff}
.rcbanner b{color:#fff;font-weight:500}
/* ---- 筛选栏 ---- */
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.filters input[type=text]{flex:1;min-width:200px;background:var(--panel);border:1px solid var(--line);color:var(--text);padding:7px 11px;border-radius:6px;font-size:12.5px;outline:none}
.filters input[type=text]:focus{border-color:#2f5f9e}
select{background:var(--panel);border:1px solid var(--line);color:var(--text);padding:7px 9px;border-radius:6px;font-size:12.5px;outline:none}
/* 状态多选按钮组 */
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--panel)}
.seg button{background:transparent;border:0;border-right:1px solid var(--line);padding:7px 11px;font-size:12.5px;color:var(--muted);cursor:pointer;line-height:1}
.seg button:last-child{border-right:0}
.seg button:hover{color:var(--text)}
.seg button.on{background:#1c3a5e;color:#cfe3ff}
/* ---- 表格 ---- */
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.panel .phead{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{position:sticky;top:0;background:#14202e;color:var(--muted);font-weight:500;text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);white-space:nowrap;z-index:2}
td{padding:8px 12px;border-bottom:1px solid #16202e;vertical-align:middle}
tbody tr:hover{background:#141f2c}
.td-asset{color:#cfe3ff;font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.mono{font-family:Consolas,monospace;font-size:11.5px;color:var(--muted)}
.type{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;background:#1b2b3d;color:#8ab4e8}
.type.port{background:#1e2b1f;color:#7cc47f}
.src{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;background:#20242e;color:#a8b3c4}
.dot{display:inline-block;width:6px;height:6px;border-radius:50%;margin-right:5px}
.dot.a{background:var(--green)}.dot.o{background:#5f6d7e}
.dot.u{background:var(--amber,#d29922)}.dot.n{background:var(--blue,#2f81f7)}
/* ---- 服务类别标签 ---- */
.cat{display:inline-block;font-size:11px;padding:1px 7px;border-radius:4px;white-space:nowrap;border:1px solid transparent}
.cat-web{background:rgba(47,129,247,.14);color:#6cb0ff;border-color:rgba(47,129,247,.3)}
.cat-database{background:rgba(163,113,247,.14);color:#c0a0ff;border-color:rgba(163,113,247,.3)}
.cat-storage{background:rgba(210,153,34,.14);color:#e0b341;border-color:rgba(210,153,34,.3)}
.cat-remote{background:rgba(248,81,73,.13);color:#ff8f8b;border-color:rgba(248,81,73,.28)}
.cat-middleware{background:rgba(63,185,80,.13);color:#6fd39a;border-color:rgba(63,185,80,.28)}
.cat-mail,.cat-file{background:rgba(139,152,169,.14);color:var(--muted);border-color:var(--line)}
.cat-other{background:rgba(139,152,169,.10);color:var(--dim);border-color:var(--line)}
.cat-app{background:rgba(63,185,80,.14);color:#6fd39a;border-color:rgba(63,185,80,.3)}
.cat-miniapp{background:rgba(88,166,255,.14);color:#79c0ff;border-color:rgba(88,166,255,.3)}
.cat-official{background:rgba(210,153,34,.14);color:#e0b341;border-color:rgba(210,153,34,.3)}
.atype-tag{display:block;width:fit-content;margin-top:3px;font-size:10px;padding:0 4px;border-radius:3px;background:#1b2b3d;color:#8ab4e8;line-height:16px}
.atype-tag.p{background:#1e2b1f;color:#7cc47f}
.tech{display:inline-block;font-size:11px;padding:1px 6px;margin:1px 3px 1px 0;border-radius:4px;background:rgba(47,129,247,.10);color:#8cc0ff;border:1px solid rgba(47,129,247,.22)}
.td-title{max-width:230px;white-space:normal}
.td-title i{display:block;font-style:normal;font-size:11px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
td{white-space:nowrap}
td.td-title{white-space:normal}
table.tbl-ledger{table-layout:fixed;min-width:0}
table.tbl-ledger td{overflow:hidden;text-overflow:ellipsis}
table.tbl-ledger th:nth-child(1){width:9%}
table.tbl-ledger th:nth-child(2){width:18%}
table.tbl-ledger th:nth-child(3){width:13%}
table.tbl-ledger th:nth-child(4){width:8%}
table.tbl-ledger th:nth-child(5){width:13%}
table.tbl-ledger th:nth-child(6){width:13%}
table.tbl-ledger th:nth-child(7){width:7%}
table.tbl-ledger th:nth-child(8){width:9%}
table.tbl-ledger th:nth-child(9){width:10%}
table.tbl-plain{table-layout:fixed;min-width:0}
table.tbl-plain td{overflow:hidden;text-overflow:ellipsis}
table.tbl-plain td.td-title{white-space:normal}
.own{display:block;font-size:10.5px;font-style:normal;margin-top:3px;white-space:nowrap}
.own-confirmed{color:var(--green)}
.own-pending{color:var(--amber)}
.own-excluded{color:var(--dim);text-decoration:line-through}
button.mini{padding:2px 6px;font-size:11px;border-radius:5px;line-height:1.5}
.td-asset .sub2{display:block;font-style:normal;font-size:10.5px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;line-height:1.5}
.tag-off{color:var(--dim)}
/* ---- 概览卡片 ---- */
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}
/* 概览工具条: 新建 / 快速收集 / 说明 */
.obar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.obar .ohint{font-size:11.5px;color:var(--dim);margin-left:auto}
.obar .ohint b{color:var(--muted);font-weight:500}
/* 卡片上的「下一步」动作提示 */
.pnext{font-size:11.5px;color:var(--muted);margin:-4px 0 2px;line-height:1.7}
.pnext a{color:#6cb0ff;cursor:pointer;text-decoration:none}
.pnext a:hover{text-decoration:underline}
.pnext.todo{color:var(--amber)}
.pnext.todo a{color:#e0b341}
.pnext.warn{color:var(--red)}
.pcard{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:15px}
.pcard h3{font-size:14px;font-weight:500;margin-bottom:2px}
.pcard .meta{font-size:11.5px;color:var(--dim);margin-bottom:10px}
.mini{display:flex;gap:18px;margin:10px 0 12px}
.mini div{font-size:11px;color:var(--dim);min-width:46px}
.mini b{display:block;font-size:17px;color:var(--text);font-weight:500;line-height:1.3}
input,textarea{background:#0d1621;border:1px solid var(--line);color:var(--text);padding:7px 10px;border-radius:6px;font-size:12.5px;font-family:inherit;outline:none;width:100%}
input:focus,textarea:focus{border-color:#2f5f9e}
pre{background:#0a0e13;border:1px solid var(--line);border-radius:8px;padding:12px;font-size:12px;overflow:auto;color:#b8c4d4;font-family:Consolas,monospace;white-space:pre-wrap}
/* ---- 弹窗 ---- */
.mask{position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:50}
.modal{background:var(--panel);border:1px solid #24344a;border-radius:12px;width:620px;max-width:94vw;max-height:88vh;overflow:auto;padding:20px}
.modal h2{font-size:15px;font-weight:500;margin-bottom:14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px 12px}
label{display:block;font-size:11.5px;color:var(--dim);margin-bottom:4px}
.modal input,.modal textarea{width:100%;background:#0d1621;border:1px solid var(--line);color:var(--text);padding:7px 10px;border-radius:6px;font-size:12.5px;font-family:inherit;outline:none}
.modal textarea{height:180px;resize:vertical;font-family:Consolas,monospace;font-size:12px}
.modal input:focus,.modal textarea:focus{border-color:#2f5f9e}
.modal select{width:100%}
.mfoot{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}
.hint{font-size:11.5px;color:var(--dim);margin-top:8px;line-height:1.7}
.empty{padding:40px;text-align:center;color:var(--dim);font-size:12.5px}
.hidden{display:none}
.spin{display:inline-block;width:8px;height:8px;border:2px solid #2f81f7;border-top-color:transparent;border-radius:50%;animation:sp .8s linear infinite;margin-right:6px}
@keyframes sp{to{transform:rotate(360deg)}}
/* ---- FOFA Key 测试结果 ---- */
.testbox{display:none;margin-top:14px;padding:13px 15px;border-radius:8px;font-size:12.5px;line-height:1.7}
.testbox.ok{display:block;background:rgba(63,185,80,.07);border:1px solid rgba(63,185,80,.32)}
.testbox.bad{display:block;background:rgba(248,81,73,.07);border:1px solid rgba(248,81,73,.32)}
.testbox.wait{display:block;background:rgba(47,129,247,.06);border:1px solid var(--line);color:var(--muted)}
.testbox .tt{font-weight:600;margin-bottom:9px;font-size:13px}
.testbox.ok .tt{color:var(--green)}
.testbox.bad .tt{color:var(--red)}
.testbox .kvs{display:grid;grid-template-columns:1fr 1fr;gap:5px 26px}
.testbox .kv{display:flex;gap:10px;font-size:12px;min-width:0}
.testbox .kv span{color:var(--dim);min-width:96px;flex-shrink:0}
.testbox .kv b{color:var(--text);font-weight:500;word-break:break-all}
.testbox .th{margin-top:11px;padding-top:9px;border-top:1px solid var(--line);color:var(--dim);font-size:11.5px;line-height:1.7}
/* ---- 收集阶段勾选 ---- */
.stagegrid{display:grid;grid-template-columns:1fr 1fr;gap:6px 10px;margin-top:6px}
.stage{display:flex;gap:8px;align-items:flex-start;padding:7px 10px;border:1px solid var(--line);border-radius:6px;cursor:pointer;background:#0d1621;margin:0}
.stage:hover{border-color:var(--line2,#24344a)}
.stage input{width:auto;margin:3px 0 0}
.stage b{display:block;font-size:12.5px;font-weight:500;color:var(--text);line-height:1.4}
.stage i{display:block;font-size:11px;color:var(--dim);font-style:normal;line-height:1.5}
/* ---- ICP 备案查询 ---- */
.icpbar{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:12px}
.icpbar .fld{min-width:150px}
.icpbar .fld.wide{flex:1;min-width:240px}
.icpbar input,.icpbar select{margin:0}
.icpseg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--panel)}
.icpseg button{background:transparent;border:0;border-right:1px solid var(--line);padding:7px 13px;font-size:12.5px;color:var(--muted);cursor:pointer;line-height:1;border-radius:0}
.icpseg button:last-child{border-right:0}
.icpseg button:hover{background:var(--panel2)}
.icpseg button.on{background:#16283f;color:#cfe3ff}
.icpprog{padding:9px 13px;margin-bottom:12px;border-radius:8px;background:#132536;border:1px solid #2f5f9e;font-size:12px;color:#cfe3ff;display:flex;align-items:center;gap:9px}
.icpbar-wrap{height:5px;border-radius:3px;background:#0b1a2b;flex:1;overflow:hidden;min-width:80px}
.icpbar-fill{height:100%;background:linear-gradient(90deg,#2f81f7,#a371f7);transition:width .3s}
.icpnote{font-size:11.5px;color:var(--dim);line-height:1.75;margin:2px 0 12px}
.icpnote b{color:var(--muted);font-weight:500}
/* ---- 导航分组 ---- */
.navgrp{font-size:10.5px;color:var(--dim);letter-spacing:1px;padding:11px 10px 5px;text-transform:uppercase}
.navgrp:first-child{padding-top:4px}
/* ---- 项目级标签栏(台账/任务/基础资产/备案 都挂在某个项目下) ---- */
.projtabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:0 0 14px;padding:2px 0 0;overflow:auto}
.projtabs.hidden{display:none}
.projtabs button{background:none;border:none;border-bottom:2px solid transparent;color:var(--muted);
  padding:9px 14px;font-size:13px;cursor:pointer;border-radius:0;white-space:nowrap;display:flex;align-items:center;gap:7px}
.projtabs button:hover{color:var(--text)}
.projtabs button.on{color:#cfe3ff;border-bottom-color:var(--blue)}
.projtabs .pj-name{font-size:11px;color:var(--dim);padding:9px 10px 9px 2px;white-space:nowrap;display:flex;align-items:center}
.projtabs .tabcfg{margin-left:auto;background:none;border:none;color:var(--muted);font-size:12px;padding:9px 4px;cursor:pointer;white-space:nowrap}
.projtabs .tabcfg:hover{color:#cfe3ff}
.projtabs .tab-badge{display:inline-block;min-width:16px;padding:0 4px;margin-left:2px;
  border-radius:8px;background:var(--amber);color:#1b1300;font-size:10.5px;line-height:15px;
  text-align:center;font-weight:600}
/* ---- 工作流状态条: 输入 -> 执行 -> 结果 ---- */
.flow{display:flex;align-items:stretch;gap:0;margin-bottom:14px;border:1px solid var(--line);
  border-radius:9px;background:var(--panel);overflow:hidden;font-size:12px}
.flow .step{flex:1;padding:9px 12px;display:flex;flex-direction:column;gap:2px;cursor:pointer;min-width:0}
.flow .step:hover{background:var(--panel2)}
.flow .step+.step{border-left:1px dashed var(--line)}
.flow .step b{font-size:10.5px;color:var(--dim);font-weight:400;letter-spacing:.5px}
.flow .step span{color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.flow .step i{font-style:normal;color:var(--dim);font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.flow .step.todo span{color:var(--amber)}
.flow .step .go{color:#6cb0ff;font-size:11px;font-style:normal}
.flow .sep{display:flex;align-items:center;color:var(--dim);font-size:11px;padding:0 2px}
/* ---- 使用说明弹窗 ---- */
.hflow{display:flex;align-items:center;gap:8px;margin:6px 0 16px}
.hstep{flex:1;border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:#0d1621}
.hstep b{display:block;font-size:12.5px;color:#cfe3ff;font-weight:500}
.hstep span{display:block;font-size:11.5px;color:var(--muted);margin-top:2px}
.hstep i{display:block;font-size:11px;color:var(--dim);font-style:normal;margin-top:2px}
.harrow{color:var(--dim);font-size:14px}
.htitle{font-size:12px;font-weight:500;color:var(--muted);margin:16px 0 8px;letter-spacing:.5px}
.hrow{display:flex;gap:10px;padding:7px 0;border-bottom:1px dashed var(--line);font-size:12px;line-height:1.7}
.hrow b{flex:0 0 132px;color:var(--text);font-weight:500}
.hrow span{flex:0 0 260px;color:var(--muted)}
.hrow i{flex:1;color:var(--dim);font-style:normal}
/* ---- 收集预检弹窗 ---- */
.planbox{margin-bottom:12px;padding:10px 13px;border:1px solid var(--line);border-radius:8px;background:#0d1621}
.planbox h4{font-size:12px;font-weight:500;color:var(--muted);margin-bottom:7px}
.planbox .line{font-size:12px;color:var(--text);line-height:1.9;word-break:break-all}
.planbox .line em{font-style:normal;color:var(--dim)}
.planstage{display:flex;flex-wrap:wrap;gap:6px;margin-top:2px}
.planstage .ps{font-size:11.5px;padding:3px 9px;border-radius:12px;border:1px solid var(--line);color:var(--dim)}
.planstage .ps.on{border-color:#2f5f9e;background:#132536;color:#cfe3ff}
.planstage .ps.warn{border-color:#5a4416;background:#241d10;color:#e0b341}
.planwarn{margin-top:8px;font-size:11.5px;color:var(--amber);line-height:1.8}
.planwarn div:before{content:"! ";color:var(--amber)}
.planbig{display:flex;gap:22px;margin-top:2px}
.planbig div{text-align:left}
.planbig b{display:block;font-size:19px;font-weight:500;color:#cfe3ff;line-height:1.3}
.planbig span{font-size:11px;color:var(--dim)}
table.tbl-daily{table-layout:fixed;width:100%}
table.tbl-daily th:nth-child(1){width:11%}
table.tbl-daily th:nth-child(2){width:28%}
table.tbl-daily th:nth-child(3){width:19%}
table.tbl-daily th:nth-child(4){width:19%}
table.tbl-daily th:nth-child(5){width:12%}
table.tbl-daily th:nth-child(6){width:11%}
table.tbl-daily td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
table.tbl-daily td.td-title{white-space:normal}
.dayline{display:flex;gap:6px;overflow-x:auto;padding-bottom:4px}
.daychip{flex:0 0 auto;display:flex;flex-direction:column;align-items:center;gap:1px;
  padding:6px 10px;border:1px solid var(--line);background:transparent;border-radius:8px;
  cursor:pointer;line-height:1.25;min-width:56px}
.daychip b{font-size:11.5px;color:var(--muted);font-weight:500}
.daychip i{font-size:14px;font-style:normal;color:var(--text)}
.daychip em{font-size:10px;font-style:normal;color:var(--green)}
.daychip.on{border-color:var(--blue);background:#16263c}
.daychip.on b,.daychip.on i{color:var(--blue)}
.tag-new{display:inline-block;margin-left:6px;padding:0 5px;border-radius:4px;font-size:10px;
  color:var(--green);border:1px solid var(--green);vertical-align:middle}
.st{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px}
.st.on{color:var(--green);border:1px solid var(--green)}
.st.unv{color:var(--amber);border:1px solid var(--amber)}
.st.off{color:var(--dim);border:1px solid var(--line)}
.st-note{display:block;font-style:normal;font-size:10.5px;color:var(--dim);margin-top:2px}
/* 待确认变更表 */
table.tbl-pend{width:100%}
table.tbl-pend td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
table.tbl-pend td.td-title{white-space:normal}
td.td-chk{text-align:center}
.chg{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;border:1px solid var(--line)}
.chg.new{color:var(--amber);border-color:var(--amber)}
.chg.gone{color:var(--dim);border-color:var(--line)}
.chg.back{color:var(--blue);border-color:var(--blue)}
button.pbtn{padding:2px 8px;font-size:11px;border-radius:5px}
button.pbtn.ok{color:var(--green);border-color:var(--green)}
/* ---- 页内标签(手动查询 / 定时监测) ---- */
.icptabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:16px}.icptabs button{background:none;border:none;border-bottom:2px solid transparent;color:var(--muted);
  padding:8px 14px;font-size:13px;cursor:pointer;border-radius:0}
.icptabs button:hover{color:var(--text)}
.icptabs button.on{color:#cfe3ff;border-bottom-color:var(--blue);background:#16283f;border-radius:6px 6px 0 0}
/* ---- 定时任务 ---- */
.sched-item{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:10px}
.sched-item.off{opacity:.55}
.sched-hd{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sched-hd b{font-size:13px;font-weight:500}
.sched-tag{font-size:10.5px;padding:2px 7px;border-radius:10px;background:#1e2a3a;color:var(--muted)}
.sched-tag.on{background:#12311f;color:#5fd67c}
.sched-meta{font-size:11.5px;color:var(--dim);margin-top:6px;line-height:1.7}
.sched-meta b{color:var(--muted);font-weight:500}
.sched-acts{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap}
.sched-acts button{padding:4px 9px;font-size:11.5px}
.sched-label{font-size:12.5px;color:var(--text);font-weight:500}
.qtchecks{display:flex;gap:6px;flex-wrap:wrap}
.qtchecks label{display:inline-flex;align-items:center;gap:5px;padding:5px 10px;border:1px solid var(--line);
  border-radius:6px;background:var(--panel);font-size:12px;color:var(--muted);cursor:pointer;user-select:none}
.qtchecks label:hover{border-color:var(--blue)}
.qtchecks label:has(input:checked){background:#16283f;border-color:var(--blue);color:#cfe3ff}
.qtchecks input{width:auto;margin:0}
.icp-hint{font-size:11.5px;color:var(--dim);line-height:1.7;margin:6px 0 10px}
.icp-hint b{color:var(--muted);font-weight:500}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:5px;vertical-align:1px}
.dot.on{background:var(--green)} .dot.off{background:var(--dim)} .dot.err{background:var(--red)}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">
      <span class="logo">A</span>
      <div><b>AssetMonitor</b><i>资产测绘与监测</i></div>
    </div>
    <nav id="nav">
      <div class="navgrp">全局</div>
      <a data-view="overview" class="on"><span class="ic">▤</span>概览</a>
      <a data-view="settings"><span class="ic">⚙</span>设置</a>
    </nav>
    <div class="projhead" id="projHead">项目 <button onclick="openForm()">＋</button></div>
    <div class="projlist" id="projList"></div>
  </aside>
  <main>
    <div class="top">
      <div>
        <h1 id="curName">资产监测</h1>
        <div class="sub" id="curSub">选择一个项目开始</div>
      </div>
      <div class="acts">
        <button onclick="refresh()">刷新</button>
        <button class="proj-only" onclick="openHelp()" title="这个平台怎么用">? 使用说明</button>
        <button class="proj-only" onclick="openImport()">＋ 添加目标</button>
        <button class="proj-only" onclick="openForm(S.pid)" title="目标 / 端口 / 阶段 / 自动监测">⚙ 项目配置</button>
        <button id="scanBtn" class="primary proj-only" onclick="openScanPlan()">开始收集</button>
        <span id="userBox" style="display:flex;align-items:center;gap:6px;margin-left:6px;padding-left:12px;border-left:1px solid var(--line)">
          <span id="userName" style="font-size:12px;color:var(--muted)"></span>
          <button onclick="doLogout()" style="padding:4px 9px;font-size:11.5px">退出</button>
        </span>
      </div>
    </div>
    <div class="scroll" id="scroll">
      <div id="projTabs" class="projtabs hidden"></div>
      <div id="chips" class="chips"></div>
      <div id="rcBanner" class="rcbanner hidden"></div>
      <div id="filters" class="filters hidden"></div>
      <div id="content"></div>
    </div>
  </main>
</div>
<div id="modals"></div>

<script>
const S = { pid: +(localStorage.getItem('am_pid')||0), view: 'overview',
            q:'', source:'', status:'alive', atype:'', category:'',
            origin:'', ownership:'', projects: [], timer: null, dnsQ:'',
            dailyDate:'', dailyNew:false, dailyAll:false,
            icp: { kind:'company', qtype:'web', id:'', rows:[], running:false, tab:'query',
                   sched: [], schedEdit:'' } };
const OWN = {confirmed:'已确认', pending:'待确认', excluded:'已排除'};
const SRC = {beian_fofa:'FOFA备案', fofa_domain:'FOFA', fofa_cidr:'FOFA C段',
             portscan:'探活', shodan:'Shodan', subdomain:'子域名',
             webprobe:'Web探测', bucket:'存储桶', '导入':'导入'};
const CAT = {web:'Web 服务', database:'数据库', storage:'存储桶',
             app:'App', miniapp:'小程序', official:'公众号',
             remote:'远程访问', middleware:'中间件', mail:'邮件服务',
             file:'文件传输', other:'其他服务'};
const ST_LABEL = {alive:'存活', unverified:'待验证', offline:'下线'};
/* 台账主分类, 顺序即 chips / 下拉顺序 */
const CAT_MAIN = [['web','Web 服务'],['database','数据库'],['storage','存储桶'],
                  ['app','App'],['miniapp','小程序'],['official','公众号'],
                  ['remote','远程访问'],['middleware','中间件'],['mail','邮件服务'],
                  ['file','文件传输'],['other','其他服务']];
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
/* 状态多选: S.status 存逗号串(如 'alive,unverified'), 空串=不限 */
const statusSet = () => (S.status||'').split(',').map(s=>s.trim()).filter(Boolean);
function toggleStatus(v){
  const set = statusSet();
  const i = set.indexOf(v);
  if(i >= 0) set.splice(i,1); else set.push(v);
  S.status = set.join(',');
}

/* 端口配置: 预设 + 额外指定(取并集). 存库仍是单个字符串, 如 'top1000,8080,9000-9002' */
const PORT_PRESETS = [
  ['top1000','top1000 · 推荐（约1465个）'],
  ['common','常见端口（约47个）'],
  ['full','全端口 1-65535（很慢，谨慎）'],
  ['custom','不使用预设（只扫指定端口）']
];
function portPresetOpts(cur){
  return PORT_PRESETS.map(function(x){
    return `<option value="${x[0]}" ${x[0]===cur?'selected':''}>${x[1]}</option>`;
  }).join('');
}
function splitPortSpec(spec){
  const parts = (spec||'top1000').trim().toLowerCase().split(',').map(s=>s.trim()).filter(Boolean);
  let preset = ''; const extra = [];
  parts.forEach(function(x){
    if(['top1000','common','full','1-65535'].indexOf(x)>=0) preset = (x==='1-65535' ? 'full' : x);
    else extra.push(x);
  });
  return {preset: preset||'custom', extra: extra.join(',')};
}
function joinPortSpec(preset, extra){
  const e = (extra||'').trim().replace(/[，、\s]+/g,',').replace(/,+/g,',').replace(/^,+|,+$/g,'');
  if(preset==='custom') return e || 'top1000';
  return e ? preset+','+e : preset;
}
function _chk(r){ if(r.status===401){ location.href='/login'; throw new Error('未登录'); } return r; }
const api = p => fetch(p).then(_chk).then(r=>r.json());
const post = (p,b,m='POST') => fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})}).then(_chk).then(r=>r.json());
let ME = {username:'',is_admin:false,auth_enabled:true};
async function doLogout(){ await post('/api/logout',{}); location.href='/login'; }
const cur = () => S.projects.find(p=>p.id===S.pid) || null;
const hidden = el => el.classList.add('hidden');
const show = el => el.classList.remove('hidden');

/* ---------- 侧边栏项目列表 ---------- */
function renderSide(){
  const el = document.getElementById('projList');
  if(!S.projects.length){ el.innerHTML = '<div style="padding:10px 12px;font-size:11.5px;color:var(--dim)">暂无项目</div>'; return; }
  el.innerHTML = S.projects.map(p=>`<div class="pitem ${p.id===S.pid?'on':''}" onclick="selectProject(${p.id})">
    <b>${esc(p.name)}</b><span>${p.stats.all} 资产 · ${p.runs_count} 任务</span></div>`).join('');
}
/* ---------- 视图分类 ---------- */
// 项目级视图:必须挂在某个项目下, 在顶部项目标签栏里切换
const PROJECT_VIEWS = ['ledger','pending','daily','dns','tasks','seeds','icp'];
const VIEW_LABEL = {ledger:'资产台账', pending:'待确认变更', daily:'每日台账', dns:'解析记录', tasks:'收集任务', seeds:'基础资产', icp:'备案查询'};
const VIEW_ICON  = {ledger:'◈', pending:'⚑', daily:'◷', dns:'◎', tasks:'⟳', seeds:'◉', icp:'▣'};
const PROJ_TABS  = [['ledger','资产台账'],['pending','待确认'],['daily','每日台账'],['dns','解析记录'],['tasks','收集任务'],['seeds','基础资产'],['icp','备案查询']];

function selectProject(id){
  S.pid = id; localStorage.setItem('am_pid', id);
  // 切项目默认回到「只看存活」—— 台账的口径是当前存活资产
  S.q='';S.source='';S.status='alive';S.atype='';S.category='';S.origin='';S.ownership='';
  renderSide();                       // 立即更新左侧项目高亮, 不等下次刷新
  // 选项目 = 进入这个项目的资产台账(项目级默认页); 已在项目级视图则保持当前标签
  const target = PROJECT_VIEWS.includes(S.view) ? S.view : 'ledger';
  S.view = target;
  if(location.hash.replace('#','') === target) render();   // hash 没变, 手动重绘
  else location.hash = target;                              // 交给 hashchange -> router
}

function switchProjView(v){
  if(!PROJECT_VIEWS.includes(v) || v===S.view) return;
  S.view = v;
  location.hash = v;    // 切标签只换视图, 不动 pid
}

/* ---------- 项目级标签栏 ---------- */
function renderProjTabs(){
  const el = document.getElementById('projTabs');
  if(!el) return;
  if(!PROJECT_VIEWS.includes(S.view) || !S.pid){ hidden(el); el.innerHTML=''; return; }
  const p = cur();
  show(el);
  const pendN = p && p.stats ? (p.stats.pending||0) : 0;
  el.innerHTML = `<span class="pj-name">${p?'▸ '+esc(p.name):'▸ 项目'}</span>`
    + PROJ_TABS.map(([v,label])=>{
        const badge = (v==='pending' && pendN) ? ` <b class="tab-badge">${pendN}</b>` : '';
        return `<button class="${v===S.view?'on':''}"
        onclick="switchProjView('${v}')">${VIEW_ICON[v]} ${label}${badge}</button>`;
      }).join('')
    + `<button class="tabcfg" onclick="openForm(${S.pid})" title="改目标 / 端口 / 收集阶段 / 自动监测">⚙ 项目配置</button>`;
}

/* ---------- 顶部信息 ---------- */
function renderTop(){
  const p = cur();
  const inProject = PROJECT_VIEWS.includes(S.view) && !!p;
  // 项目级视图: 标题=项目名, 副标题=当前标签; 全局视图: 标题=功能名
  const title = inProject ? p.name
              : S.view==='settings' ? '系统设置'
              : '总览';
  document.getElementById('curName').textContent = title;
  document.getElementById('curSub').textContent =
    inProject ? (VIEW_LABEL[S.view]||'')
    : S.view==='settings' ? '全局账号、密钥与用户管理'
    : '全部项目 · 资产测绘总览';
  // 项目类操作按钮只在项目视图显示
  document.querySelectorAll('.acts .proj-only').forEach(b=>{
    b.style.display = inProject ? '' : 'none';
  });
  const btn = document.getElementById('scanBtn');
  btn.innerHTML = p && p.queued ? '<span class="spin"></span>排队中'
    : (p && p.running ? '<span class="spin"></span>收集中' : '开始收集');
  btn.disabled = !p || p.running;
}

/* ---------- 统计 chips ---------- */
function renderChips(stats, ctx){
  const el = document.getElementById('chips');
  if(!stats){ el.innerHTML=''; hidden(el); return; }
  show(el);
  // 三组: 状态(可多选) | 服务分类(单选) | 资产分类(单选)，null 表示组分隔
  const defs = [
    ['存活', stats.alive||0, 'status:alive', '本地探测确认可达'],
    ['待验证', stats.unverified||0, 'status:unverified', '仅有第三方数据或手工新增，尚未验证'],
    ['下线', stats.offline||0, 'status:offline', '曾经存活，最近一轮未再出现'],
    ['新上线', stats.new||0, 'status:new', '最近一轮扫描首次发现（时间维度，可与其他状态叠加）'],
    null,
    ['Web', stats.web||0, 'cat:web', ''],
    ['数据库', stats.database||0, 'cat:database', ''],
    ['存储桶', stats.storage||0, 'cat:storage', ''],
    ['App', stats.app||0, 'cat:app', ''],
    ['小程序', stats.miniapp||0, 'cat:miniapp', ''],
    ['公众号', stats.official||0, 'cat:official', ''],
    null,
    ['C段', stats.c_asset||0, 'atype:C段', '网段类资产'],
    ['端口', stats.port, 'atype:端口', 'IP:端口'],
    ['域名', stats.domain, 'atype:域名', '域名/子域名'],
    null,
    ['全部', stats.all, 'status:all', '清空所有筛选'],
  ];
  const ss = statusSet();
  const isOn = f => {
    if(f === 'status:all')
      return !S.status && !S.category && !S.atype && !S.origin && !S.source && !S.q;
    if(f.startsWith('status:')) return ss.indexOf(f.slice(7)) >= 0;
    if(f.startsWith('cat:')) return S.category === f.slice(4);
    if(f.startsWith('atype:')) return S.atype === f.slice(6);
    if(f.startsWith('origin:')) return S.origin === f.slice(7);
    return false;
  };
  el.innerHTML = defs.map(d => d === null
    ? '<span class="chip-sep"></span>'
    : `<div class="chip ${isOn(d[2])?'on':''}" title="${d[3]||''}" onclick="chipClick('${d[2]}')">${d[0]}<b>${d[1]}</b></div>`
  ).join('');
}
function chipClick(f){
  if(!f) return;
  // 状态类: 多选 toggle(可同时选中 存活+待验证...), 不影响其他维度
  if(f.startsWith('status:')){
    const v = f.slice(7);
    if(v === 'all'){
      // 「全部」= 清空所有筛选维度(状态/服务/资产/来源/关键词)
      S.status='';S.category='';S.atype='';S.origin='';S.ownership='';
      S.source='';S.q='';
    } else toggleStatus(v);
    if(S.view!=='ledger'){ location.hash='ledger'; return; }
    loadLedger();
    return;
  }
  // 其他维度: 单选 toggle, 与状态多选组合生效(如"存活 + Web")
  if(f.startsWith('atype:')){
    const v = f.slice(6)==='__sub' ? '子域名' : f.slice(6);
    S.atype = (S.atype === v) ? '' : v;
  }
  else if(f.startsWith('cat:')){ const v=f.slice(4); S.category = (S.category===v)?'':v; }
  else if(f.startsWith('origin:')){ const v=f.slice(7); S.origin = (S.origin===v)?'':v; }
  else if(f.startsWith('own:')){ const v=f.slice(4); S.ownership = (S.ownership===v)?'':v; }
  if(S.view!=='ledger'){ location.hash='ledger'; return; }
  loadLedger();
}

/* ---------- 筛选栏 ---------- */
function renderFilters(sources){
  const el = document.getElementById('filters');
  show(el);
  const opts = (arr, val) => arr.map(([v,t])=>`<option value="${v}" ${v===val?'selected':''}>${t}</option>`).join('');
  // 服务/资产/状态筛选统一由上方标签承担，这里只留搜索与来源，避免两套控件不同步
  el.innerHTML = `
    <input type="text" id="fq" placeholder="搜索资产 / 标题 / IP / URL / 指纹" value="${esc(S.q)}" onkeydown="if(event.key==='Enter')doSearch()">
    <select id="fsrc">${opts([['','全部来源'],...(sources||[]).map(s=>[s,SRC[s]||s])], S.source)}</select>
    <button onclick="doSearch()">查询</button>
    <button onclick="exportCsv()">导出 CSV</button>
    <span class="fhint">上方标签点一下即筛选，可组合（如 存活 + Web）</span>`;
}
function doSearch(){
  S.q = document.getElementById('fq').value.trim();
  S.source = document.getElementById('fsrc').value;
  S.ownership = '';   // 归属维度已从 UI 移除，数据仍保留在库里
  loadLedger();
}
function exportCsv(){
  const p = new URLSearchParams({q:S.q, source:S.source, status:S.status,
    atype:S.atype, category:S.category});
  location.href = `/api/ledger/${S.pid}/export?` + p.toString();
}

/* ---------- 视图: 概览 ---------- */
function viewOverview(){
  hidden(document.getElementById('filters'));
  const sum = k => S.projects.reduce((a,p)=>a+((p.stats&&p.stats[k])||0),0);
  renderChips({all:sum('all'), domain:sum('domain'), port:sum('port'),
    sub:sum('sub'), ip:sum('ip'), alive:sum('alive'),
    unverified:sum('unverified'), offline:sum('offline'), new:sum('new'),
    web:sum('web'), database:sum('database'), storage:sum('storage')}, '');
  let html = `<div class="obar">
    <button class="primary" onclick="openForm()">＋ 新建项目</button>
    <button onclick="openQuick()" title="手上已经有一批目标，直接扫一轮，自动建项目">⚡ 快速收集</button>
    <button onclick="openHelp()">? 平台怎么用</button>
    <span class="ohint">一个项目 = 一家单位 / 一个目标范围。建好后在项目里：<b>加目标 → 开始收集 → 看台账</b>。</span>
  </div>`;
  html += `<div class="cards">`;
  if(!S.projects.length) html += `<div class="empty">还没有项目。点上面「＋ 新建项目」，或者用「快速收集」直接丢一批目标进去。</div>`;
  for(const p of S.projects){
    const lr = p.last_run;
    const s = p.stats || {};
    const seeds = p.seeds || 0;
    // 下一步提示: 新手最容易卡在"建完项目不知道干嘛"
    let next;
    if(!seeds && !s.all && !p.runs_count)
      next = `<div class="pnext todo">下一步：先加目标（域名 / IP / 公司名）→ <a onclick="S.pid=${p.id};openImport()">添加目标</a></div>`;
    else if(!p.runs_count)
      next = `<div class="pnext todo">已有 ${seeds} 条基础资产，还没跑过 → <a onclick="S.pid=${p.id};openScanPlan()">开始收集</a></div>`;
    else if(lr && lr.status==='error')
      next = `<div class="pnext warn">上一轮失败：${esc((lr.summary||'').slice(0,60))}</div>`;
    else
      next = `<div class="pnext">${s.alive||0} 条存活 · ${seeds} 条基础资产 · ${p.interval_hours?('每 '+p.interval_hours+' 小时自动跑'):'手动收集'}</div>`;
    html += `<div class="pcard">
      <h3>${esc(p.name)} ${p.running?'<span class="spin"></span>':''}</h3>
      <div class="meta">${esc(p.company||'未填公司')} ${p.icp_number?'· '+esc(p.icp_number):''}</div>
      <div class="mini">
        <div><b style="color:var(--green)">${p.stats.alive||0}</b>存活</div>
        <div><b style="color:var(--amber)">${p.stats.unverified||0}</b>待验证</div>
        <div><b style="color:var(--dim)">${p.stats.offline||0}</b>下线</div>
        <div><b>${p.runs_count}</b>任务</div>
      </div>
      <div class="meta">最近收集: ${lr?esc((lr.started_at||'').slice(0,16))+' · '+lr.total_assets+' 条':'尚未收集'}</div>
      ${next}
      <div class="acts" style="margin-top:12px">
        <button onclick="selectProject(${p.id})">查看台账</button>
        <button class="primary" ${p.running?'disabled':''} onclick="S.pid=${p.id};openScanPlan()">${p.queued?'排队中':(p.running?'收集中':'开始收集')}</button>
        <button onclick="openForm(${p.id})">配置</button>
      </div></div>`;
  }
  html += `</div>`;
  document.getElementById('content').innerHTML = html;
}

/* ---------- 视图: 资产台账 ---------- */
/* 工作流状态条: 把「输入 -> 执行 -> 结果」摆在一行, 一眼看清卡在哪一步 */
function flowBar(lSt, sSt, dSt){
  const p = cur() || {};
  const lr = p.last_run || null;
  const runTxt = lr ? `${(lr.started_at||'').slice(5,16)} · ${lr.status==='done'?'完成'
    : lr.status==='error'?'失败':lr.status==='stopped'?'已停止':'进行中'} ${lr.total_assets||0} 条`
    : '从未收集';
  const dnsTxt = (dSt.records||0) ? `${dSt.records} 条记录 · ${dSt.domains||0} 个域名` : '还没有解析记录';
  return `<div class="flow">
    <div class="step ${(sSt.all||0)?'':'todo'}" onclick="switchProjView('seeds')" title="基础资产 = 分析起点，从备案 / FOFA / 手工导入来">
      <b>① 输入 · 基础资产</b>
      <span>${sSt.all||0} 条 <i style="display:inline">域名 ${sSt.domain||0} · IP ${sSt.ip||0}</i></span>
      <i>${(sSt.all||0)?'扫描的分析起点':'还没有目标 — 点这里添加'}</i></div>
    <div class="sep">›</div>
    <div class="step ${lr?'':'todo'}" onclick="openScanPlan()" title="按项目配置 + 种子池跑一轮，跑之前会先给你看预检">
      <b>② 执行 · 收集任务</b>
      <span>${runTxt}</span>
      <i>${lr?'再跑一轮':'点这里开始第一次收集'}</i></div>
    <div class="sep">›</div>
    <div class="step" onclick="switchProjView('ledger')" title="本地探测确认过的资产；第三方数据未探活的是「待验证」">
      <b>③ 结果 · 资产台账</b>
      <span>${lSt.all||0} 条 <i style="display:inline">存活 ${lSt.alive||0} · 待验证 ${lSt.unverified||0}</i></span>
      <i>探测出来的资产都进这张表</i></div>
    <div class="sep">›</div>
    <div class="step ${(dSt.records||0)?'':'todo'}" onclick="switchProjView('dns')" title="域名的 A / CNAME / MX 等记录，和上一轮比增减">
      <b>④ 旁证 · 解析记录</b>
      <span>${dnsTxt}</span>
      <i>域名指向变了没有</i></div>
  </div>`;
}
/* 状态三态: 存活(已验证) / 待验证(仅第三方或手工新增) / 下线(曾存活现消失) */
function statusCell(r){
  const st = r.status || 'alive';
  if(st==='unverified')
    return `<span class="dot u"></span><span style="color:var(--amber)" title="尚未验证可达性，可在「编辑」中改为存活">待验证</span>`;
  if(st==='offline')
    return `<span class="dot o"></span><span style="color:var(--dim)" title="下线于 ${esc(r.offline_at||'-')}">下线</span>`;
  return `<span class="dot a"></span>存活`;
}
async function loadLedger(){
  if(!S.pid){ document.getElementById('content').innerHTML = '<div class="empty">请先在左侧选择一个项目</div>'; return; }
  const p = new URLSearchParams({q:S.q, source:S.source, status:S.status,
    atype:S.atype, category:S.category, origin:S.origin, ownership:S.ownership});
  // 台账 + 种子池 + 解析记录一起来: 顶部流程条要显示「输入 -> 执行 -> 结果」三段
  const [d, seed, dns] = await Promise.all([
    api(`/api/ledger/${S.pid}?` + p.toString()),
    api(`/api/seeds/${S.pid}`).catch(()=>({stats:{}})),
    api(`/api/dns/${S.pid}`).catch(()=>({stats:{}})),
  ]);
  renderChips(d.stats);   // 高亮由 renderChips 内部按 S 的当前选择判断
  renderFilters(d.sources);
  S.ledgerRows = d.rows;   // 供「编辑」弹窗按 id 取当前行
  const flow = flowBar(d.stats, seed.stats||{}, dns.stats||{});
  if(!d.rows.length){
    document.getElementById('content').innerHTML = flow + `<div class="panel"><div class="empty">
      ${S.q||S.category||S.source?'当前筛选下没有资产，换个条件试试。':'还没有资产。这个平台就三步：'}<br><br>
      ${S.q||S.category||S.source?'':'① 在「基础资产」加目标（域名 / IP / 公司名）<br>② 点右上「开始收集」，先看预检再跑<br>③ 探测结果自动进这张台账<br><br>'}
      <button class="primary" onclick="openImport()">＋ 添加目标</button>
      <button onclick="openScanPlan()">开始收集</button></div></div>`;
    return;
  }
  const rows = d.rows.map(r=>{
    const atypeLabel = (r.atype==='端口' && /[a-zA-Z]/.test(r.asset||''))
      ? '域名端口' : (r.atype||'域名');
    const catCell = (r.category
      ? `<span class="cat cat-${r.category}">${CAT[r.category]||r.category}</span>`
      : `<span class="cat cat-other">未分类</span>`)
      + `<span class="atype-tag ${r.atype==='端口'?'p':''}" title="资产分类">${esc(atypeLabel)}</span>`;
    const tech = (r.tech||'').split(',').filter(Boolean)
      .map(t=>`<span class="tech">${esc(t)}</span>`).join('');
    const acts = [];
    acts.push(`<button class="mini" title="改状态 / 服务分类 / 资产分类" onclick="openAssetForm(${r.id})">编辑</button>`);
    acts.push(`<button class="mini danger" onclick="delRow(${r.id})">删除</button>`);
    return `<tr>
    <td>${catCell}</td>
    <td class="td-asset" title="${esc(r.asset)}">${esc(r.asset)}${r.domain&&r.domain!==r.asset?`<i class="sub2" title="归属域名">归属 ${esc(r.domain)}</i>`:''}</td>
    <td class="td-title">${esc(r.title||'-')}${r.url?`<i title="${esc(r.url)}">${esc(r.url)}</i>`:''}</td>
    <td>${tech||'-'}</td>
    <td class="mono">${esc(r.ip||'-')}${r.port?':'+r.port:''}</td>
    <td class="mono" ${r.favicon?`title="favicon hash: ${esc(r.favicon)}"`:''}>${esc(r.banner||r.service||'-')}</td>
    <td>${statusCell(r)}</td>
    <td class="mono" title="首次发现 ${esc(r.first_seen||'-')}${r.offline_at?' / 下线于 '+esc(r.offline_at):''}">${esc((r.last_seen||'').slice(5,16)||'-')}</td>
    <td><div style="display:flex;gap:3px;align-items:center;white-space:nowrap">${acts.join('')}</div></td>
  </tr>`;}).join('');
  const pendN = (d.stats && d.stats.pending) || 0;
  const pendBar = pendN ? `<div class="panel" style="padding:10px 14px;margin-bottom:12px;border-color:var(--amber)">
    <span style="color:var(--amber)">⚑ 有 <b>${pendN}</b> 条资产变化（新发现 / 疑似下线）还没确认，确认后才进这份台账。</span>
    <button class="primary" style="margin-left:12px" onclick="switchProjView('pending')">去处理</button></div>` : '';
  document.getElementById('content').innerHTML = pendBar + flow + `<div class="panel">
    <div class="phead"><span>资产台账 · 共 ${d.total} 条${d.total>d.rows.length?'（显示前 '+d.rows.length+' 条）':''}</span>
      <span style="display:flex;gap:8px;align-items:center">
        <button onclick="startRecheck()" title="对现有资产重新做一次 TCP 探活 / DNS 解析，只更新存活状态">⟳ 重新探测存活</button>
        <button class="primary" onclick="openAssetForm(0)">＋ 添加资产</button></span></div>
    <div style="max-height:calc(100vh - 260px);overflow:auto">
    <table class="tbl-ledger"><thead><tr>
      <th>服务 / 资产分类</th><th>资产（含归属域名）</th><th>标题 / 地址</th><th>指纹</th>
      <th>IP:端口</th><th>服务 / 版本</th><th>状态</th><th>最近更新</th><th>操作</th>
    </tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

/* ---------- 视图: 每日台账(按天看当天在册的资产) ---------- */
async function loadDaily(){
  if(!S.pid){ document.getElementById('content').innerHTML = '<div class="empty">请先在左侧选择一个项目</div>'; return; }
  hidden(document.getElementById('filters'));
  hidden(document.getElementById('chips'));
  const q = new URLSearchParams();
  if(S.dailyDate) q.set('date', S.dailyDate);
  if(S.dailyNew) q.set('only_new','1');
  const d = await api(`/api/daily/${S.pid}?` + q.toString());
  S.dailyDate = d.date || '';
  const dates = d.dates || [];
  if(!dates.length){
    document.getElementById('content').innerHTML = `<div class="panel"><div class="empty">
      还没有台账数据。点右上「开始收集」跑一轮，之后每天都能在这里看当天快照。<br><br>
      <button class="primary" onclick="openScanPlan()">开始收集</button></div></div>`;
    return;
  }
  const cur = dates.find(x=>x.date===d.date) || dates[0] || {};
  // 默认只列"有活动"的天(跑了采集 / 有新增 / 有消失)。没跑采集的那些天
  // 快照跟昨天一模一样, 全列出来会把日期条撑得很长, 想看再点"全部"。
  const active = dates.filter(x=>x.runs||x.new||x.gone);
  let shown = S.dailyAll || !active.length ? dates : active;
  if(!shown.find(x=>x.date===d.date)) shown = [cur].concat(shown);
  const chips = shown.map(x=>{
    const on = x.date===d.date;
    const tip = `${x.date} · 在册 ${x.total} · 当天新增 ${x.new}`
      + (x.gone?` · 此后消失 ${x.gone}`:'') + (x.runs?` · 跑了 ${x.runs} 轮`:' · 这天没采购集');
    return `<button class="daychip ${on?'on':''}" title="${tip}"
      onclick="S.dailyDate='${x.date}';loadDaily()">
      <b>${x.date.slice(5)}</b><i>${x.total}</i>${x.new?`<em>+${x.new}</em>`:''}</button>`;
  }).join('')
  + (dates.length > active.length
     ? `<button class="daychip" onclick="S.dailyAll=!S.dailyAll;loadDaily()"
          title="没跑采集的天也要看"><b>${S.dailyAll?'收起':'全部'}</b><i>${dates.length}</i></button>`
     : '');

  const rows = (d.rows||[]).map(r=>{
    const catCell = (r.category
      ? `<span class="cat cat-${r.category}">${CAT[r.category]||r.category}</span>`
      : `<span class="cat cat-other">未分类</span>`)
      + `<span class="atype-tag ${r.atype==='端口'?'p':''}" title="资产分类">${r.atype==='端口' && /[a-zA-Z]/.test(r.asset||'') ? '域名端口' : (r.atype||'域名')}</span>`;
    // 状态按「那天」算: 快照里出现的资产那天都是在的。之后没再出现
    // 只作为附注, 不能写成"当天消失" —— 会把当天刚发现的资产标成消失。
    let st = r.status==='unverified'
      ? '<span class="st unv">待验证</span>'
      : '<span class="st on">存活</span>';
    if(r.day_gone) st += '<i class="st-note" title="这天之后没再扫到, 已标下线">此后未再现</i>';
    const fresh = r.day_new ? '<span class="tag-new">当天新增</span>' : '';
    return `<tr>
    <td>${catCell}</td>
    <td class="td-asset" title="${esc(r.asset)}">${esc(r.asset)}${fresh}${r.domain&&r.domain!==r.asset?`<i class="sub2" title="归属域名">归属 ${esc(r.domain)}</i>`:''}</td>
    <td class="td-title">${esc(r.title||'-')}${r.url?`<i title="${esc(r.url)}">${esc(r.url)}</i>`:''}</td>
    <td class="mono">${esc(r.ip||'-')}${r.port?':'+r.port:''}</td>
    <td>${st}</td>
    <td class="mono" title="首次发现 ${esc(r.first_seen||'-')}">${esc((r.first_seen||'').slice(0,10)||'-')}</td>
  </tr>`;}).join('');

  const body = rows || `<tr><td colspan="6" class="empty">
    ${S.dailyNew?'这天没有新增资产':'这天没有在册资产'}。${cur.runs?'':'这天没有跑采集，快照沿用前一天。'}</td></tr>`;
  const needScan = cur.runs ? '' :
    `<span style="color:var(--amber)">这一天没跑采集</span> · `;
  document.getElementById('content').innerHTML = `
  <div class="panel" style="padding:14px 16px;margin-bottom:12px">
    <div class="phead" style="margin-bottom:10px">
      <span>每日台账 · <b class="mono">${esc(d.date)}</b>
        <span style="color:var(--muted);font-weight:400;margin-left:8px">
          当天在册 <b style="color:var(--text)">${cur.total||0}</b> 条 ·
          当天新增 <b style="color:var(--green)">${cur.new||0}</b> 条${cur.gone?` · 此后消失 <b style="color:var(--muted)">${cur.gone}</b> 条`:''}</span></span>
      <span style="display:flex;gap:8px;align-items:center">
        <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:5px;cursor:pointer">
          <input type="checkbox" ${S.dailyNew?'checked':''}
            onchange="S.dailyNew=this.checked;loadDaily()"> 只看当天新增</label>
        <button onclick="S.dailyDate='';loadDaily()">回到最新</button>
      </span>
    </div>
    <div class="dayline">${chips}</div>
    <div class="hint" style="margin-top:10px">
      ${needScan}统计口径：一天一条快照，展示的是<b>那天还有效</b>的资产（
      首次发现 ≤ 当天，且当天没下线），不是那天扫出来的条数。点日期切换，绿字 +N 是当天新冒出来的。
    </div>
  </div>
  <div class="panel">
    <div class="phead"><span>${esc(d.date)} 台账快照 · ${d.total||0} 条${d.total>(d.rows||[]).length?`（显示前 ${(d.rows||[]).length} 条）`:''}</span>
      <span style="font-size:12px;color:var(--muted)">${S.dailyNew?'仅当天新增':'全部当天在册'}</span></div>
    <div style="max-height:calc(100vh - 400px);overflow:auto">
    <table class="tbl-daily"><thead><tr>
      <th>服务 / 资产分类</th><th>资产（含归属域名）</th><th>标题 / 地址</th>
      <th>IP:端口</th><th>当天状态</th><th>首次发现</th>
    </tr></thead><tbody>${body}</tbody></table></div>
  </div>`;
}

/* ---------- 视图: 待确认变更(扫描变化, 人工确认才进台账) ---------- */
let PEND_SEL = new Set();
const CHG_LABEL = {new:'新发现', back:'恢复上线', gone:'疑似下线'};

async function loadPending(){
  if(!S.pid){ document.getElementById('content').innerHTML = '<div class="empty">请先在左侧选择一个项目</div>'; return; }
  hidden(document.getElementById('filters'));
  hidden(document.getElementById('chips'));
  const d = await api(`/api/pending/${S.pid}`);
  const rows = d.rows||[], st = d.stats||{};
  PEND_SEL = new Set();
  if(!rows.length){
    document.getElementById('content').innerHTML = `<div class="panel"><div class="empty">
      <b>没有待确认的资产变化。</b><br><br>
      扫描结果和「已确认台账」一致时，这里就是空的。<br>
      点右上「开始收集」跑一轮，有新资产或资产消失时才会出现在这里，同时推送到群里。</div></div>`;
    return;
  }
  const body = rows.map(r=>{
    const gone = r.change_type==='gone';
    const tag = `<span class="chg ${r.change_type}">${CHG_LABEL[r.change_type]||r.change_type}</span>`;
    const st2 = gone
      ? '<span class="st off">疑似下线</span>'
      : (r.verified
         ? '<span class="st on">已实测</span>'
         : '<span class="st unv">第三方未实测</span>');
    return `<tr>
      <td class="td-chk"><input type="checkbox" data-id="${r.id}" onclick="pendPick(this)"></td>
      <td>${tag}${r.hit_count>1?`<i class="st-note" title="连续 ${r.hit_count} 轮都检测到">×${r.hit_count}</i>`:''}</td>
      <td class="td-asset" title="${esc(r.asset)}">${esc(r.asset)}${r.domain&&r.domain!==r.asset?`<i class="sub2">归属 ${esc(r.domain)}</i>`:''}</td>
      <td class="td-title">${esc(r.title||'-')}${r.url?`<i title="${esc(r.url)}">${esc(r.url)}</i>`:''}</td>
      <td class="mono">${esc(r.ip||'-')}${r.port?':'+r.port:''}</td>
      <td>${st2}</td>
      <td class="mono">${esc((r.first_seen||'').slice(0,16)||'-')}</td>
      <td style="white-space:nowrap">
        <button class="pbtn ok" onclick="pendAct('confirm',[${r.id}])">确认纳入</button>
        <button class="pbtn" onclick="pendAct('ignore',[${r.id}])">忽略</button>
      </td>
    </tr>`;}).join('');
  document.getElementById('content').innerHTML = `
  <div class="panel" style="padding:14px 16px;margin-bottom:12px">
    <div class="phead" style="margin-bottom:8px">
      <span>待确认变更 ·
        <b style="color:var(--amber)">${st.pending||0}</b> 条
        <span style="color:var(--muted);font-weight:400;margin-left:8px">
          新发现 ${st.new||0} · 疑似下线 ${st.gone||0}${st.back?` · 恢复上线 ${st.back}`:''}
        </span></span>
      <span style="display:flex;gap:8px;align-items:center">
        <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:5px;cursor:pointer">
          <input type="checkbox" id="pAll" style="width:auto;margin:0" onclick="pendPickAll(this)"> 全选</label>
        <button class="primary" onclick="pendAct('confirm','sel')">确认纳入所选</button>
        <button onclick="pendAct('ignore','sel')">忽略所选</button>
        <button onclick="pendAct('confirm','all')">全部确认纳入</button>
      </span>
    </div>
    <div class="hint">
      扫描结果没有直接写台账，而是先落在这里：<b>资产发生变化，需要人工确认后才纳入台账</b>。<br>
      对比基线是<b>人工确认过的台账</b>，不是昨天那轮扫描。没处理的会<b>每轮都重报</b>（群里也重推），
      直到确认或忽略。确认「新发现」→ 写进资产台账；确认「疑似下线」→ 台账标下线；
      忽略 → 之后扫到也不再提醒。
    </div>
  </div>
  <div class="panel">
    <table class="tbl-pend"><thead><tr>
      <th style="width:34px"></th><th style="width:88px">变化</th><th>资产</th>
      <th>标题 / 地址</th><th style="width:150px">IP:端口</th>
      <th style="width:100px">证据</th><th style="width:130px">首次检测</th>
      <th style="width:150px">处理</th>
    </tr></thead><tbody>${body}</tbody></table>
  </div>`;
}

function pendPick(el){
  const id = +el.dataset.id;
  if(el.checked) PEND_SEL.add(id); else PEND_SEL.delete(id);
}
function pendPickAll(el){
  PEND_SEL = new Set();
  document.querySelectorAll('.tbl-pend input[data-id]').forEach(c=>{
    c.checked = el.checked;
    if(el.checked) PEND_SEL.add(+c.dataset.id);
  });
}
async function pendAct(action, ids){
  if(ids==='sel') ids = Array.from(PEND_SEL);
  if(ids==='all') ids = 'all';
  if(!ids.length) return alert('请先勾选要处理的条目');
  const n = action==='confirm' ? '确认纳入' : '忽略';
  if(!confirm(`确定${n} ${ids==='all'?'全部':ids.length+' 条'}？`)) return;
  const r = await post(`/api/pending/${S.pid}`, {action, ids});
  if(r.error) return alert(r.error);
  await loadPending();
  refresh();
}

/* ---------- 视图: 基础资产(种子池) ---------- */
async function loadSeeds(){
  if(!S.pid){ document.getElementById('content').innerHTML = '<div class="empty">请先在左侧选择一个项目</div>'; return; }
  hidden(document.getElementById('filters'));
  hidden(document.getElementById('chips'));
  const d = await api(`/api/seeds/${S.pid}`);
  const rows = d.rows||[];
  const st = d.stats||{};
  const bySrc = st.by_source||{};
  const srcChips = Object.keys(bySrc).sort().map(k=>
    `<span class="tag" style="display:inline-block;padding:3px 9px;margin:0 6px 6px 0;border:1px solid var(--line);border-radius:12px;font-size:11.5px;color:var(--muted)">${esc(k)} <b style="color:var(--fg)">${bySrc[k]}</b></span>`).join('');
  let body = '';
  if(!rows.length){
    body = '<tr><td colspan="5" class="empty">种子池为空 · 点右上「＋ 添加目标」粘贴备案响应包或域名/IP</td></tr>';
  } else {
    body = rows.map(r=>`<tr>
      <td><span class="type ${r.atype==='ip'?'port':''}">${r.atype==='ip'?'IP':'域名'}</span></td>
      <td class="td-asset mono" title="${esc(r.asset)}">${esc(r.asset)}</td>
      <td>${esc(r.source||'-')}</td>
      <td class="td-title" title="${esc(r.title||'')}">${esc(r.title||'-')}</td>
      <td class="mono">${esc((r.first_seen||'').slice(0,16)||'-')}</td>
    </tr>`).join('');
  }
  document.getElementById('content').innerHTML = `<div class="panel">
    <div class="phead"><span>基础资产 · 种子池 ${st.all!=null?`（共 ${st.all} 条 · 域名 ${st.domain||0} · IP ${st.ip||0}）`:''}</span>
      <span><button class="primary" onclick="openImport()">＋ 添加目标</button> <button class="danger" onclick="clearSeedsFromPage()">清空种子池</button></span></div>
    <div style="padding:0 14px 12px"><div class="hint">这里是从备案 / FOFA / 手工导入捞回来的<b>基础资产</b>，只作为分析起点。点「开始收集」后按类型分流：<b>域名</b> → 查子域名 + 探这个域名自己的端口；<b>IP</b> → 探这个 IP 的端口。<b>域名解析出来的 IP 不会再单独拿去扫端口</b>（那些往往是 CDN/负载均衡，扫了不准）。<b>扫描真正发现的结果在「资产台账」</b>，两者分开存放。</div>
      ${srcChips?`<div style="margin-top:8px">${srcChips}</div>`:''}</div>
    <div style="max-height:calc(100vh - 320px);overflow:auto">
    <table class="tbl-plain"><thead><tr>
      <th style="width:7%">类型</th><th>资产</th><th style="width:11%">来源</th>
      <th style="width:32%">标题</th><th style="width:14%">首次录入</th>
    </tr></thead><tbody>${body}</tbody></table></div></div>`;
}
async function clearSeedsFromPage(){
  if(!confirm('清空当前项目的种子池？只删分析起点，不动资产台账。')) return;
  const r = await post(`/api/seeds/${S.pid}/clear`, {});
  alert(`已清空 ${r.cleared} 条种子`);
  loadSeeds();
}

/* ---------- 视图: 解析记录 ---------- */
async function loadDns(){
  if(!S.pid){ document.getElementById('content').innerHTML='<div class="empty">请先在左侧选择一个项目</div>'; return; }
  hidden(document.getElementById('filters'));
  hidden(document.getElementById('chips'));
  const q = (S.dnsQ||'').trim();
  const d = await api(`/api/dns/${S.pid}${q?'?q='+encodeURIComponent(q):''}`);
  const st = d.stats||{}, rows = d.rows||[];
  const badge = s => s==='new' ? '<span style="color:var(--blue)">新增</span>'
    : s==='changed' ? '<span style="color:var(--amber)">值变化</span>'
    : s==='gone' ? '<span style="color:var(--muted)">已消失</span>'
    : '<span style="color:var(--dim)">—</span>';
  const tname = t => `<span class="type">${esc(t)}</span>`;
  let body;
  if(!rows.length){
    body = `<tr><td colspan="6" class="empty">暂无解析记录。<br><br>
      解析记录在「开始收集」的<b>「解析记录」阶段</b>采集（A / AAAA / CNAME / MX / NS / TXT），
      项目开了自动监测后每轮都会存一份快照，这里就能看到与上一轮相比的增减。</td></tr>`;
  } else {
    body = rows.map(r=>`<tr>
      <td>${badge(r.status)}</td>
      <td class="td-asset mono" title="${esc(r.domain)}">${esc(r.domain)}</td>
      <td>${tname(r.rtype)}</td>
      <td class="mono" style="word-break:break-all">${esc(r.value)}</td>
      <td class="mono">${r.ttl||'-'}</td>
      <td class="mono" style="word-break:break-all;color:var(--muted)">${esc(r.prev_value||'')}</td>
    </tr>`).join('');
  }
  const runInfo = d.run_id
    ? `本轮 <b class="mono">${esc(d.run_id)}</b>${d.running?' <span style="color:var(--amber)">（采集中，端口扫描还没跑完）</span>':''}${d.prev_run_id?` · 对比上一轮 <span class="mono">${esc(d.prev_run_id)}</span>`:' · <span style="color:var(--amber)">暂无上一轮可比</span>'}`
    : '还没有跑过扫描';
  document.getElementById('content').innerHTML = `<div class="panel">
    <div class="phead"><span>解析记录 · 共 ${st.all||0} 条 · ${st.domains||0} 个域名</span>
      <span style="display:flex;gap:8px;align-items:center">
        <input id="dnsQ" placeholder="搜域名或记录值" value="${esc(q)}"
          onkeydown="if(event.key==='Enter'){S.dnsQ=this.value;loadDns();}"
          style="width:190px;background:var(--bg);border:1px solid var(--line);color:var(--text);border-radius:6px;padding:5px 9px;font-size:12px">
        <button onclick="S.dnsQ=document.getElementById('dnsQ').value;loadDns()">搜索</button>
      </span></div>
    <div style="padding:0 14px 10px">
      <div class="hint">${runInfo}</div>
      <div style="margin-top:8px;display:flex;gap:14px;font-size:12px;color:var(--muted)">
        <span>新增 <b style="color:var(--blue)">${st.new||0}</b></span>
        <span>值变化 <b style="color:var(--amber)">${st.changed||0}</b></span>
        <span>已消失 <b style="color:var(--muted)">${st.gone||0}</b></span>
        <span>记录数 <b style="color:var(--text)">${st.records||0}</b></span>
      </div>
    </div>
    <div style="max-height:calc(100vh - 330px);overflow:auto">
    <table class="tbl-plain"><thead><tr>
      <th style="width:8%">状态</th><th>域名</th><th style="width:9%">类型</th>
      <th>记录值</th><th style="width:8%">TTL</th><th style="width:22%">上一轮</th>
    </tr></thead><tbody>${body}</tbody></table></div></div>`;
}

/* ---------- 视图: 收集任务 ---------- */
async function viewTasks(){
  hidden(document.getElementById('filters'));
  if(!S.pid){ document.getElementById('content').innerHTML='<div class="empty">请先选择项目</div>'; return; }
  const [runs, diff] = await Promise.all([
    api(`/api/projects/${S.pid}/runs`), api(`/api/projects/${S.pid}/diff`)]);
  const tr = runs.map(r=>{
    const st = r.status || 'done';
    const badge = st==='done' ? '<span style="color:var(--green)">完成</span>'
      : st==='error' ? '<span style="color:var(--red)">失败</span>'
      : st==='paused' ? '<span style="color:var(--amber)">已暂停</span>'
      : st==='stopped' ? '<span style="color:var(--muted)">已停止</span>'
      : st==='stopping' ? '<span class="spin"></span>停止中'
      : '<span class="spin"></span>运行中';
    const bt = 'style="padding:3px 9px;font-size:11.5px"';
    const acts = [];
    if(st==='running') acts.push(`<button ${bt} onclick="runAction('${r.run_id}','pause')">暂停</button>`);
    if(st==='paused') acts.push(`<button class="primary" ${bt} onclick="runAction('${r.run_id}','resume')">继续</button>`);
    if(st==='running' || st==='paused') acts.push(`<button class="danger" ${bt} onclick="runAction('${r.run_id}','stop')">停止</button>`);
    acts.push(`<button class="danger" ${bt} onclick="delRun('${r.run_id}')">删除</button>`);
    return `<tr>
    <td class="mono">${esc(r.run_id)}</td>
    <td class="mono">${esc(r.started_at||'-')}</td>
    <td class="mono">${esc(r.finished_at||'-')}</td>
    <td>${r.total_assets}</td>
    <td>${badge}</td>
    <td class="mono" style="max-width:280px;overflow:hidden;text-overflow:ellipsis">${esc(r.summary||'')}</td>
    <td style="white-space:nowrap">${acts.join(' ')}</td></tr>`;}).join('')
    || '<tr><td colspan="7" class="empty">还没有收集任务</td></tr>';
  document.getElementById('content').innerHTML = `
    <div class="panel" style="margin-bottom:14px">
      <div class="phead"><span>收集任务 · 共 ${runs.length} 个</span>
        <button class="primary" onclick="openScanPlan()">开始收集</button></div>
      <div class="hint" style="padding:0 14px 10px">每点一次「开始收集」= 一条任务记录。任务只记录这轮跑了什么、扫到多少；
        <b>资产本身存在台账里、跨轮累计</b>，所以删任务不会删资产。</div>
      <table><thead><tr><th>任务</th><th>开始</th><th>结束</th><th>资产数</th><th>状态</th><th>摘要</th><th>操作</th></tr></thead>
      <tbody>${tr}</tbody></table>
    </div>
    <div class="panel"><div class="phead"><span>最近两轮变更报告</span></div>
      <div style="padding:14px"><pre>${esc(diff.report || diff.msg || '暂无对比数据')}</pre></div></div>`;
  // 有任务在跑/暂停时自动刷新, 方便看进度
  clearTimeout(S.timer);
  if(runs.some(r=>r.status==='running' || r.status==='paused')){
    S.timer = setTimeout(function(){ if(S.view==='tasks') viewTasks(); }, 3000);
  }
}

/* ---------- 视图: ICP 备案查询 ---------- */
function icpSetKind(k){ S.icp.kind=k; viewIcp(); }
function icpSetQtype(t){ S.icp.qtype=t; viewIcp(); }
function icpSetTab(t){ if(S.icp.tab===t) return; clearTimeout(S.schedTimer); S.icp.tab=t; viewIcp(); }

async function viewIcp(){
  hidden(document.getElementById('filters'));
  document.getElementById('chips').innerHTML='';
  const st = S.icp;
  const kinds = [['company','公司名'],['bcno','备案号'],['domain','域名']];
  const qtypes = [['web','网站'],['app','APP'],['mapp','小程序'],['kapp','快应用']];
  const ph = {company:'如：深圳市腾讯计算机系统有限公司', bcno:'如：粤B2-20090059', domain:'如：baidu.com'};
  document.getElementById('content').innerHTML = `
  <div class="panel" style="padding:0 18px 18px;margin-bottom:14px">
    <div class="icptabs" style="margin-bottom:16px;padding-top:6px">
      <button class="${st.tab==='query'?'on':''}" onclick="icpSetTab('query')">手动查询</button>
      <button class="${st.tab==='schedule'?'on':''}" onclick="icpSetTab('schedule')">定时监测</button>
    </div>
    <div id="icp_tab_query" class="${st.tab==='schedule'?'hidden':''}">
      <h2 style="font-size:14px;font-weight:500;margin-bottom:4px">工信部 ICP 备案查询</h2>
      <div class="icpnote">直接查工信部备案库(网站 / APP / 小程序 / 快应用)，自动过滑块验证码。
        按 <b>公司名</b> 可列出该主体名下全部备案；按 <b>域名</b> / <b>备案号</b> 精确匹配。
        查到的结果可导出 CSV，或一键导入到当前项目的种子池继续深挖。</div>
      <div class="icpbar">
        <div class="fld wide"><label>查询词</label>
          <input id="icp_kw" value="${esc(st.keyword||'')}" placeholder="${ph[st.kind]}"
                 onkeydown="if(event.key==='Enter')icpStart()"></div>
        <div class="fld"><label>查询方式</label>
          <div class="icpseg">${kinds.map(x=>`<button class="${x[0]===st.kind?'on':''}"
            onclick="icpSetKind('${x[0]}')">${x[1]}</button>`).join('')}</div></div>
        <div class="fld"><label>资产类型</label>
          <div class="icpseg">${qtypes.map(x=>`<button class="${x[0]===st.qtype?'on':''}"
            onclick="icpSetQtype('${x[0]}')">${x[1]}</button>`).join('')}</div></div>
        <div><label>&nbsp;</label><button class="primary" id="icp_btn" onclick="icpStart()">开始查询</button></div>
      </div>
      <div id="icp_prog" class="icpprog hidden"></div>
    </div>
    <div id="icp_tab_schedule" class="${st.tab==='schedule'?'':'hidden'}">
      <h2 style="font-size:14px;font-weight:500;margin-bottom:4px">定时监测任务</h2>
      <div class="icpnote">每个任务可填<b>多个公司名</b>、勾选<b>网站 / APP / 小程序 / 快应用</b>里要查的类型，到点逐个查询并汇总（<b>不去重</b>，接口返回多少条就显示多少条）。
        查完可选：自动导入项目种子池、通过<b>钉钉 / 企业微信</b> Webhook 推送结果。
        推送内容可选<b>只推差异</b>（首次全量、之后只推新增/减少）或<b>每次全量</b>（不管变化每次都推全部）；
        差异模式下改了查询范围会自动清基线，也可手动「重置基线」重新推全量。任务随时可点「编辑」改。
        一个任务里拆成多组查询时，<b>每组之间默认等 30 秒</b>（可在编辑里改），避免查太快被限流报「过验证码异常」。
        调度器<b>每分钟</b>检查一次，同一时刻<b>只跑一个</b>备案查询（和手动查询共用队列）。
        间隔从上次成功触发算起；服务重启后配置不丢，但到点判断会重新计时。</div>
      <div id="schedList"><div class="empty">加载中…</div></div>
      <div id="schedFormBox"></div>
      <div style="margin-top:12px"><button class="primary" onclick="schedOpenForm()">＋ 新建定时任务</button></div>
    </div>
  </div>
  <div class="panel" id="icp_result_panel">
    <div class="phead"><span id="icp_rtitle">查询结果</span>
      <span id="icp_racts" style="display:none;gap:8px">
        <button onclick="icpExport()">导出 CSV</button>
        <button class="primary" onclick="icpImport()">导入到当前项目</button>
      </span></div>
    <div id="icp_result"><div class="empty">输入查询词开始</div></div>
  </div>`;
  // 切 kind/qtype 会重绘, 恢复之前查到的结果
  if(st.id && st.rows && st.rows.length) renderIcpRows();
  // 若后台仍在跑, 继续轮询
  if(st.running) icpPoll();
  // 定时页: 拉列表
  if(st.tab==='schedule') loadSchedules();
}

async function icpStart(){
  const kw = (document.getElementById('icp_kw')?.value||'').trim();
  if(!kw) return alert('请输入查询词');
  const btn = document.getElementById('icp_btn');
  if(btn){ btn.disabled=true; btn.textContent='提交中…'; }
  const r = await post('/api/icp/query', {keyword:kw, kind:S.icp.kind,
                                          qtype:S.icp.qtype, max_pages:20});
  if(r.error){ alert(r.error); if(btn){btn.disabled=false;btn.textContent='开始查询';} return; }
  S.icp.id = r.id; S.icp.rows=[]; S.icp.keyword=kw; S.icp.running=true;
  document.getElementById('icp_result').innerHTML='<div class="empty">查询中…</div>';
  document.getElementById('icp_racts').style.display='none';
  icpPoll();
}

function icpPoll(){
  clearTimeout(S.icpTimer);
  const id = S.icp.id;
  if(!id) return;
  api('/api/icp/status?id='+encodeURIComponent(id)).then(st=>{
    const bar = document.getElementById('icp_prog');
    if(bar && st.exists){
      bar.classList.remove('hidden');
      const pct = st.total ? Math.min(100, Math.round(st.done/st.total*100)) : 0;
      bar.innerHTML = `<span class="spin"></span><span>${esc(st.phase||'查询中')}</span>
        <span class="icpbar-wrap"><span class="icpbar-fill" style="width:${pct}%"></span></span>
        <span>${st.done}${st.total?' / '+st.total:''} 条</span>`;
    }
    if(st.running){
      S.icpTimer = setTimeout(icpPoll, 1200);
    } else {
      S.icp.running=false;
      if(bar) bar.classList.add('hidden');
      const btn=document.getElementById('icp_btn');
      if(btn){ btn.disabled=false; btn.textContent='开始查询'; }
      if(st.error){ alert('查询失败：'+st.error); return; }
      api('/api/icp/result?id='+encodeURIComponent(id)).then(res=>{
        S.icp.rows = res.rows||[];
        renderIcpRows();
      });
    }
  }).catch(()=>{ S.icpTimer=setTimeout(icpPoll, 2000); });
}

function renderIcpRows(){
  const rows = S.icp.rows||[];
  document.getElementById('icp_rtitle').textContent = `查询结果 · 共 ${rows.length} 条`;
  document.getElementById('icp_racts').style.display = rows.length ? 'flex' : 'none';
  if(!rows.length){ document.getElementById('icp_result').innerHTML='<div class="empty">没有查到备案记录</div>'; return; }
  const tr = rows.map((r,i)=>`<tr><td class="mono">${i+1}</td>
    <td>${esc(r['类型'])}</td><td>${esc(r['名称']||'-')}</td>
    <td class="mono">${esc(r['备案号']||'-')}</td>
    <td>${esc(r['主办单位']||'-')}</td><td>${esc(r['单位性质']||'-')}</td>
    <td class="mono">${esc(r['审核日期']||'-')}</td></tr>`).join('');
  document.getElementById('icp_result').innerHTML =
    `<table><thead><tr><th>#</th><th>类型</th><th>名称</th><th>备案号</th>
     <th>主办单位</th><th>性质</th><th>审核日期</th></tr></thead><tbody>${tr}</tbody></table>`;
}

function icpExport(){ if(S.icp.id) location.href='/api/icp/export?id='+encodeURIComponent(S.icp.id); }
function icpImport(){
  if(!S.pid) return alert('请先在左侧选择一个项目');
  if(!S.icp.id) return;
  post('/api/icp/import', {id:S.icp.id, project_id:S.pid}).then(r=>{
    if(r.error) return alert(r.error);
    alert('已导入 '+r.imported+' 条到当前项目的种子池');
  });
}

/* ---------- ICP 定时监测 ---------- */
const SK_LABEL = {company:'公司名', bcno:'备案号', domain:'域名'};
const SQ_LABEL = {web:'网站', app:'APP', mapp:'小程序', kapp:'快应用'};

async function loadSchedules(){
  const r = await api('/api/icp/schedules');
  S.icp.sched = r.rows||[];
  renderSchedList();
  // 继续轮询的条件(两个都要覆盖, 否则会停在旧状态):
  //   a) 有任务正在跑 -> 实时显示"等待Xs"倒计时
  //   b) 有任务跑完了但调度层还没处理完(notified=false) -> 等它把新结果/新基线刷出来
  // 之前只判断 running, 任务11:15:36跑完就停了, 而调度层11:15:52才更新, 前端就一直挂着旧错误。
  S.schedPollN = S.schedPollN||0;
  const busy = S.icp.sched.some(s =>
      (s._live && s._live.running) || (s.last_tid && s.notified===false));
  clearTimeout(S.schedTimer);
  if(S.view==='icp' && S.icp.tab==='schedule' && busy && S.schedPollN < 600){
    S.schedPollN++;
    S.schedTimer = setTimeout(loadSchedules, 1500);
  } else {
    S.schedPollN = 0;
  }
}

function _schedKws(s){
  if(Array.isArray(s.keywords) && s.keywords.length) return s.keywords;
  return s.keyword ? [s.keyword] : [];
}
function _schedQts(s){
  if(Array.isArray(s.qtypes) && s.qtypes.length) return s.qtypes;
  return [s.qtype||'web'];
}

function renderSchedList(){
  const el = document.getElementById('schedList');
  if(!el) return;
  const rows = S.icp.sched;
  if(!rows.length){
    el.innerHTML = '<div class="empty">还没有定时任务，点下面「新建定时任务」添加一个</div>';
    return;
  }
  const pname = pid => (S.projects.find(p=>p.id===pid)||{}).name || ('项目#'+pid);
  el.innerHTML = rows.map(s=>{
    const live = s._live||{};
    const dot = live.running ? '<span class="dot on"></span>运行中'+(live.phase?' · '+esc(live.phase):'')
              : s.last_error ? '<span class="dot err"></span>'+esc(s.last_error).slice(0,30)
              : s.last_run ? '<span class="dot on"></span>上次 '+esc(s.last_run)
              : '<span class="dot off"></span>未运行';
    const kws = _schedKws(s), qts = _schedQts(s);
    const kwText = kws.length>2 ? kws.slice(0,2).map(esc).join('、')+` 等${kws.length}个`
                                : kws.map(esc).join('、');
    const qtTags = qts.map(q=>`<span class="sched-tag">${SQ_LABEL[q]||esc(q)}</span>`).join('');
    const ntTag = s.notify_type && s.notify_webhook
      ? `<span class="sched-tag on">${s.notify_type==='dingtalk'?'钉钉':'企微'}推送</span>
         <span class="sched-tag">${s.push_mode==='full'?'每次全量':'只推差异'}</span>` : '';
    const diffTag = (s.notify_type && s.notify_webhook && s.last_push)
      ? (s.last_diff_full
          ? `<span class="sched-tag">上次全量 ${s.last_count||0} 条</span>`
          : `<span class="sched-tag">上次 +${s.last_add||0} / -${s.last_rm||0}</span>`)
      : '';
    return `<div class="sched-item ${s.enabled?'':'off'}">
      <div class="sched-hd">
        ${s.label?`<span class="sched-label">${esc(s.label)}</span>`:''}
        <b>${kwText}</b>
        <span class="sched-tag">${SK_LABEL[s.kind]||esc(s.kind||'公司名')}</span>
        ${qtTags}
        <span class="sched-tag">每 ${s.interval_hours} 小时</span>
        <span class="sched-tag">间隔 ${s.query_interval!=null?s.query_interval:30}s</span>
        <span class="sched-tag ${s.enabled?'on':''}">${s.enabled?'已启用':'已停用'}</span>
        ${ntTag} ${diffTag}
        <span class="sched-acts">
          <button onclick="schedRun('${s.id}')" ${live.running?'disabled':''}>立即执行</button>
          <button onclick="schedToggle('${s.id}',${!s.enabled})">${s.enabled?'停用':'启用'}</button>
          <button onclick="schedOpenForm('${s.id}')">编辑</button>
          ${s.notify_type&&s.notify_webhook?`<button onclick="schedResetBaseline('${s.id}')">重置基线</button>`:''}
          <button onclick="schedDelete('${s.id}')">删除</button>
        </span>
      </div>
      <div class="sched-meta">${dot}
        · 最近条数 <b>${s.last_count||0}</b>
        ${s.import_pid ? ' · 结果自动导入 <b>'+esc(pname(s.import_pid))+'</b>' : ' · 不自动导入'}
        ${s.last_push ? ' · 上次推送 '+esc(s.last_push)+' '+(s.last_push_ok?'<span style="color:var(--green)">✓</span>':'<span style="color:var(--red)">✗ '+esc(s.last_push_err||'')+'</span>') : ''}
        ${s._has_baseline ? ' · 已有基线 '+(s.baseline_at?esc(s.baseline_at):'') : (s.notify_type&&s.notify_webhook?' · <span style="color:var(--amber)">尚无基线(下次推全量)</span>':'')}</div>
    </div>`;
  }).join('');
}

function schedOpenForm(id){
  const box = document.getElementById('schedFormBox');
  if(!box) return;
  const s = (S.icp.sched||[]).find(x=>x.id===id) || {};
  S.icp.schedEdit = id||'';
  const kinds = [['company','公司名'],['bcno','备案号'],['domain','域名']];
  const qtypes = [['web','网站'],['app','APP'],['mapp','小程序'],['kapp','快应用']];
  const kws = _schedKws(s), qts = _schedQts(s);
  const nt = s.notify_type||'', hook = s.notify_webhook||'';
  const opts = (S.projects||[]).map(p=>`<option value="${p.id}" ${p.id===s.import_pid?'selected':''}>${esc(p.name)}</option>`).join('');
  box.innerHTML = `
    <div style="border-top:1px solid var(--line);margin-top:16px;padding-top:16px">
      <h3 style="font-size:13px;font-weight:500;margin-bottom:10px">${id?'编辑定时任务':'新建定时任务'}</h3>
      <div class="icp-hint">本任务<b>不需要先建项目</b>，公司名写在这里即可。只有想把结果<b>自动导入种子池</b>时，才需要在下面选一个项目。</div>
      <div class="grid2">
        <div><label>任务名称（可选，用于推送标题）</label><input id="sf_label" value="${esc(s.label||'')}" placeholder="例：XX单位备案监测"></div>
        <div><label>查询方式</label><div class="icpseg" id="sf_kind">
          ${kinds.map(x=>`<button type="button" data-v="${x[0]}" class="${x[0]===(s.kind||'company')?'on':''}" onclick="segPick('sf_kind',this)">${x[1]}</button>`).join('')}
        </div></div>
      </div>
      <div style="margin-top:6px"><label>公司名 / 查询词（每行一个，可写多个）</label>
        <textarea id="sf_kw" style="height:80px" placeholder="某某科技有限公司&#10;另一个公司名称">${esc(kws.join('\n'))}</textarea></div>
      <div style="margin-top:6px"><label>资产类型（勾选要查的，可多选）</label>
        <div class="qtchecks" id="sf_qtypes">
          ${qtypes.map(x=>`<label><input type="checkbox" data-v="${x[0]}" ${qts.includes(x[0])?'checked':''}>${x[1]}</label>`).join('')}
        </div></div>
      <div class="grid2" style="margin-top:10px">
        <div><label>执行周期（小时）</label><input id="sf_iv" type="number" min="1" value="${s.interval_hours||24}"></div>
        <div><label>结果自动导入项目（可选）</label><select id="sf_pid"><option value="0" ${!s.import_pid?'selected':''}>不自动导入</option>${opts}</select></div>
      </div>
      <div style="margin-top:6px"><label>每组查询间隔（秒）</label>
        <input id="sf_qi" type="number" min="0" max="600" value="${s.query_interval!=null?s.query_interval:30}" style="width:140px">
        <div class="icp-hint">一个任务里写了多个公司名 / 勾了多个类型时，会拆成多组<b>逐个</b>查询。每组之间默认等 <b>30 秒</b>，避免查太快被工信部限流、报「过验证码异常」。填 <b>0</b> 则不等待（不推荐）。</div>
      </div>
      <div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px">
        <label>结果推送 Webhook（可选，任务跑完后推送）</label>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <select id="sf_nt" style="width:150px">
            <option value="" ${!nt?'selected':''}>不推送</option>
            <option value="dingtalk" ${nt==='dingtalk'?'selected':''}>钉钉</option>
            <option value="wecom" ${nt==='wecom'?'selected':''}>企业微信</option>
          </select>
          <input id="sf_hook" style="flex:1;min-width:220px" placeholder="粘贴机器人 Webhook 地址" value="${esc(hook)}">
          <button onclick="schedTestNotify()">测试推送</button>
        </div>
        <div style="margin-top:8px"><label>推送内容</label>
          <select id="sf_pmode" style="width:260px">
            <option value="diff" ${(s.push_mode||'diff')!=='full'?'selected':''}>只推差异（首次全量，之后推新增/减少）</option>
            <option value="full" ${s.push_mode==='full'?'selected':''}>每次都推全量（全部结果）</option>
          </select>
        </div>
        <div class="icp-hint">选好平台并粘贴地址后点「测试推送」验证能收到消息；留空则不推送。
          <b>只推差异</b>：第一次把全部结果发到群里建基线，之后只发新增/减少；<b>每次全量</b>：不管有没有变化，每次都发全部结果。
          查询范围变更会自动重置基线。地址别外泄，谁拿到都能往你群里发消息。</div>
      </div>
      <div style="margin-top:10px"><label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--muted)">
        <input type="checkbox" id="sf_enabled" style="width:auto;margin:0" ${s.enabled===false?'':'checked'}>启用此任务（不勾选则保存后为停用状态）</label></div>
      <div class="mfoot">
        <button onclick="schedCloseForm()">取消</button>
        <button class="primary" onclick="schedSave()">${id?'保存修改':'创建任务'}</button>
      </div>
    </div>`;
  box.scrollIntoView({behavior:'smooth', block:'nearest'});
}

function segPick(boxId, btn){
  document.querySelectorAll('#'+boxId+' button').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
}
function segVal(boxId){
  const on = document.querySelector('#'+boxId+' button.on');
  return on ? on.dataset.v : '';
}
function schedCloseForm(){
  const box = document.getElementById('schedFormBox');
  if(box) box.innerHTML='';
  S.icp.schedEdit='';
}
async function schedTestNotify(){
  const nt = document.getElementById('sf_nt')?.value||'';
  const hook = (document.getElementById('sf_hook')?.value||'').trim();
  if(!hook) return alert('请先粘贴 Webhook 地址');
  const r = await post('/api/icp/schedule', {action:'test_notify', notify_type:nt, notify_webhook:hook});
  alert(r.ok ? '测试消息已发送，请到群里确认' : ('推送失败：'+(r.error||'未知错误')));
}

async function schedSave(){
  const kws = (document.getElementById('sf_kw')?.value||'')
      .split(/[\n,，;；]+/).map(x=>x.trim()).filter(Boolean);
  if(!kws.length) return alert('至少填写一个公司名/查询词');
  const qts = [...document.querySelectorAll('#sf_qtypes input:checked')].map(x=>x.dataset.v);
  if(!qts.length) return alert('至少勾选一个资产类型');
  const qiRaw = document.getElementById('sf_qi')?.value;
  const qi = (qiRaw===''||qiRaw==null) ? 30 : (+qiRaw||0);  // 留空=默认30, 显式0=不等待
  const sch = {
    id: S.icp.schedEdit || '',
    label: (document.getElementById('sf_label')?.value||'').trim(),
    keywords: kws, qtypes: qts,
    kind: segVal('sf_kind')||'company',
    interval_hours: Math.max(1, +document.getElementById('sf_iv')?.value||24),
    query_interval: Math.min(600, Math.max(0, qi)),
    import_pid: +document.getElementById('sf_pid')?.value||0,
    notify_type: document.getElementById('sf_nt')?.value||'',
    notify_webhook: (document.getElementById('sf_hook')?.value||'').trim(),
    push_mode: document.getElementById('sf_pmode')?.value||'diff',
    enabled: document.getElementById('sf_enabled')?.checked !== false,
  };
  const r = await post('/api/icp/schedule', {action:'save', sch});
  if(r.error) return alert(r.error);
  schedCloseForm();
  await loadSchedules();
}

async function schedToggle(id, enabled){
  const r = await post('/api/icp/schedule', {action:'toggle', id, enabled});
  if(r.error) return alert(r.error);
  loadSchedules();
}
async function schedDelete(id){
  if(!confirm('确定删除这个定时任务？')) return;
  const r = await post('/api/icp/schedule', {action:'delete', id});
  if(r.error) return alert(r.error);
  loadSchedules();
}
async function schedRun(id){
  const r = await post('/api/icp/schedule', {action:'run', id});
  if(r.error) return alert(r.error);
  loadSchedules();
  alert('已提交执行，几秒后刷新看下运行状态');
}
async function schedResetBaseline(id){
  if(!confirm('清空基线后，下次推送会把全部备案结果当"新增"全量发一遍。确定?')) return;
  const r = await post('/api/icp/schedule', {action:'reset_baseline', id});
  if(r.error) return alert(r.error);
  alert(r.msg||'已重置');
  loadSchedules();
}

/* ---------- 任务控制 ---------- */
async function runAction(runId, action){
  const r = await post(`/api/runs/${runId}/${action}`);
  if(r.error) return alert(r.error);
  await viewTasks();
}
async function delRun(runId){
  if(!confirm('删除这条任务记录？\n该轮的原始快照会一起删除，已收集的资产仍保留在台账里。')) return;
  const r = await post(`/api/runs/${runId}`, null, 'DELETE');
  if(r.error) return alert(r.error);
  await viewTasks();
  refresh();
}

/* ---------- 视图: 设置 ---------- */
async function viewSettings(){
  hidden(document.getElementById('filters'));
  document.getElementById('chips').innerHTML='';
  const s = await api('/api/settings');
  const p = cur() || {};
  const psp = splitPortSpec(p.ports);
  document.getElementById('content').innerHTML = `
  <div class="panel" style="padding:18px;margin-bottom:14px">
    <h2 style="font-size:14px;font-weight:500;margin-bottom:14px">全局账号</h2>
    <div class="grid2">
      <div><label>FOFA 邮箱</label><input id="s_email" value="${esc(s.fofa_email||'')}"></div>
      <div><label>FOFA API Key</label><input id="s_key" value="${esc(s.fofa_key||'')}"></div>
      <div><label>Shodan Key（可空）</label><input id="s_shodan" value="${esc(s.shodan_key||'')}"></div>
    </div>
    <div class="hint">FOFA 高级会员支持 icp= / icp_name= 备案反查与 10000 条配额。<br>
      测试会校验 Key 是否有效、读取会员等级与剩余配额，并实测 icp= 备案语法权限（消耗 1 次查询次数）。</div>
    <div class="mfoot">
      <button id="btn_test" onclick="testFofa()">测试连接</button>
      <button class="primary" onclick="saveSettings()">保存账号</button>
    </div>
    <div id="fofa_test" class="testbox"></div>
  </div>
  <div class="panel" style="padding:18px;margin-bottom:14px">
    <h2 style="font-size:14px;font-weight:500;margin-bottom:14px">全局群机器人 <span style="font-size:11.5px;color:var(--dim);font-weight:400">· 资产变化提醒的默认通道</span></h2>
    <div class="grid2">
      <div><label>机器人类型</label><select id="s_notifykind">
        <option value="dingtalk" ${s.notify_kind!=='wecom'?'selected':''}>钉钉</option>
        <option value="wecom" ${s.notify_kind==='wecom'?'selected':''}>企业微信</option>
      </select></div>
      <div><label>Webhook 地址</label><input id="s_notifyhook" value="${esc(s.notify_webhook||'')}" placeholder="https://oapi.dingtalk.com/robot/send?access_token=..."></div>
      <div style="grid-column:1/-1"><label>平台访问地址（推送里给的处理入口，可空）</label>
        <input id="s_publicurl" value="${esc(s.public_url||'')}" placeholder="http://103.242.12.203:8765/am-xxxxxxxx"></div>
    </div>
    <div class="hint">扫描结束后，如果本轮和<b>人工确认过的台账</b>对不上（有新资产 / 疑似下线 / 恢复上线），
      就把待确认清单发到这个机器人，并提示<b>需人工确认</b>。项目里单独填了 Webhook 的，优先用项目自己的。<br>
      只要还有没处理的变化，<b>每轮都会重报</b>；确认或忽略之后就不再报。</div>
    <div class="mfoot">
      <button onclick="testNotify()">发送测试消息</button>
      <button class="primary" onclick="saveNotify()">保存推送配置</button>
    </div>
    <div id="notify_test" class="testbox"></div>
  </div>
  ${ME.is_admin ? `
  <div class="panel" style="padding:18px;margin-bottom:14px">
    <h2 style="font-size:14px;font-weight:500;margin-bottom:14px">用户管理 <span style="font-size:11.5px;color:var(--dim);font-weight:400">· 项目按用户隔离，普通用户只能看到自己的项目</span></h2>
    <div id="userList">加载中…</div>
    <div class="grid2" style="margin-top:14px">
      <div><label>新用户名</label><input id="nu_name" placeholder="英文/数字"></div>
      <div><label>初始密码</label><input id="nu_pwd" placeholder="至少 6 位"></div>
    </div>
    <div style="margin-top:8px;display:flex;gap:8px;align-items:center">
      <label style="display:flex;align-items:center;gap:5px;font-size:12px;color:var(--muted)"><input type="checkbox" id="nu_admin" style="width:auto;margin:0">设为管理员</label>
      <button class="primary" onclick="addUser()">添加用户</button>
      <label style="display:flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);margin-left:auto"><input type="checkbox" id="authOff" style="width:auto;margin:0" ${!ME.auth_enabled?'checked':''}>关闭认证（危险）</label>
    </div>
    <div class="hint">改密码/停用/删除点用户行里的按钮。关闭认证后任何人无需登录可访问全部功能，仅调试时用。</div>
  </div>` : ''}
  <div class="panel" style="padding:18px">
    <h2 style="font-size:14px;font-weight:500;margin-bottom:10px">项目配置</h2>
    <div class="hint" style="line-height:1.9">项目自己的东西——目标清单、端口、收集阶段、自动监测间隔、群通知——
      都在<b>项目内</b>改：进入项目后点标签栏右侧的 <b>⚙ 项目配置</b>，或者右上角同名按钮。<br>
      放在项目里是为了不串：每个项目一套目标和端口，改一个不影响别的。</div>
    ${p.id?`<div class="mfoot" style="justify-content:flex-start">
      <button class="primary" onclick="openForm(${p.id})">打开「${esc(p.name)}」的项目配置</button></div>`:''}
  </div>`;
  if(ME.is_admin) loadUsers();
  const ao = document.getElementById('authOff');
  if(ao) ao.onchange = async ()=>{
    await post('/api/settings',{auth_enabled:!ao.checked});
    ME.auth_enabled = !ao.checked;
    alert(ao.checked?'认证已关闭（任何人可访问）':'认证已开启');
  };
}

/* ---------- 用户管理 ---------- */
async function loadUsers(){
  const d = await api('/api/users');
  const box = document.getElementById('userList');
  if(!box) return;
  box.innerHTML = `<table class="tbl-plain" style="font-size:12px"><thead><tr>
    <th>用户名</th><th>角色</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead><tbody>
    ${d.rows.map(u=>`<tr>
      <td>${esc(u.username)}</td>
      <td>${u.is_admin?'管理员':'普通用户'}</td>
      <td>${u.disabled?'<span style="color:var(--red)">已停用</span>':'<span style="color:var(--green)">正常</span>'}</td>
      <td class="mono">${esc(u.created_at||'-')}</td>
      <td><div style="display:flex;gap:5px">
        <button onclick="chgPwd('${esc(u.username)}')" style="padding:3px 8px;font-size:11px">改密码</button>
        <button onclick="chgUser('${esc(u.username)}','status',${!u.disabled})" style="padding:3px 8px;font-size:11px">${u.disabled?'启用':'停用'}</button>
        <button onclick="chgUser('${esc(u.username)}','admin',${!u.is_admin})" style="padding:3px 8px;font-size:11px">${u.is_admin?'降为普通':'设为管理员'}</button>
        <button class="danger" onclick="delUser('${esc(u.username)}')" style="padding:3px 8px;font-size:11px">删除</button>
      </div></td></tr>`).join('')}
    </tbody></table>`;
}
async function addUser(){
  const name = document.getElementById('nu_name').value.trim();
  const pwd = document.getElementById('nu_pwd').value;
  const admin = document.getElementById('nu_admin').checked;
  if(!name || pwd.length<6) return alert('用户名必填，密码至少 6 位');
  const r = await post('/api/users/'+encodeURIComponent(name),{password:pwd,is_admin:admin});
  if(r.error) return alert(r.error);
  document.getElementById('nu_name').value=''; document.getElementById('nu_pwd').value='';
  loadUsers();
}
async function chgPwd(name){
  const pwd = prompt('给 '+name+' 设置新密码（至少 6 位）：');
  if(!pwd) return;
  if(pwd.length<6) return alert('至少 6 位');
  const r = await post('/api/users/'+encodeURIComponent(name)+'/password',{password:pwd});
  if(r.error) alert(r.error); else alert('已修改');
}
async function chgUser(name, action, val){
  const r = await post('/api/users/'+encodeURIComponent(name)+'/'+action,
                       action==='status'?{disabled:val}:{is_admin:val});
  if(r.error) return alert(r.error);
  loadUsers();
}
async function delUser(name){
  if(!confirm('确定删除用户 '+name+'？其项目会变成无主(管理员可见)')) return;
  const r = await fetch('/api/users/'+encodeURIComponent(name),{method:'DELETE'}).then(x=>x.json());
  if(r.error) return alert(r.error);
  loadUsers();
}

/* ---------- 动作 ---------- */
async function refresh(){
  S.projects = await api('/api/overview');
  if(!S.pid && S.projects.length) { S.pid = S.projects[0].id; localStorage.setItem('am_pid', S.pid); }
  if(S.pid && !S.projects.find(p=>p.id===S.pid)) S.pid = S.projects.length ? S.projects[0].id : 0;
  renderSide(); renderTop();
  if(S.view==='icp') return;   // 备案页内容由 viewIcp / icpPoll 自己管, 别覆盖(否则会被刷成设置页)
  if(S.view==='overview') viewOverview();
  else if(S.view==='seeds') loadSeeds();
  else if(S.view==='dns') loadDns();
  else if(S.view==='ledger') loadLedger();
  else if(S.view==='pending') loadPending();
  else if(S.view==='daily') loadDaily();
  else if(S.view==='tasks') viewTasks();
  else viewSettings();
}
async function scanProject(id){
  const r = await post(`/api/projects/${id}/scan`);
  if(!r.started) alert(r.error||'已在收集中');
  S.pid = id; renderTop(); setTimeout(refresh, 1500);
}
async function startScan(){ if(S.pid) scanProject(S.pid); }

/* ---------- 弹窗: 使用说明 ---------- */
function openHelp(){
  const box = (k, t, d) => `<div class="hrow"><b>${k}</b><span>${t}</span><i>${d}</i></div>`;
  document.getElementById('modals').innerHTML = `<div class="mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:760px;max-height:86vh;overflow:auto">
    <h2>这个平台怎么用</h2>
    <div class="hflow">
      <div class="hstep"><b>① 加目标</b><span>基础资产</span><i>域名 / IP / 公司名</i></div>
      <div class="harrow">→</div>
      <div class="hstep"><b>② 开始收集</b><span>收集任务</span><i>先看预检，再跑</i></div>
      <div class="harrow">→</div>
      <div class="hstep"><b>③ 人工确认</b><span>待确认</span><i>确认后才进台账</i></div>
      <div class="harrow">→</div>
      <div class="hstep"><b>④ 看结果</b><span>资产台账 / 每日台账</span><i>跨轮累计 + 按天回看</i></div>
    </div>
    <h3 class="htitle">六个概念，别混</h3>
    ${box('基础资产（种子池）', '你要查的<b>清单</b>，不是资产。', '来自 ICP 备案、FOFA、手工粘贴。只是分析起点，本身不计入资产数。')}
    ${box('收集任务', '每点一次「开始收集」= 一条任务记录。', '记录这轮跑了多久、扫到多少、和已确认台账比多了/少了什么。删任务不会删资产。')}
    ${box('待确认', '本轮和<b>已确认台账</b>对不上的变化，先放这里。', '新资产 / 疑似下线 / 恢复上线都要人工点确认才落台账；没确认的每轮都重报。确认后的台账才是下一轮的对比基线。')}
    ${box('资产台账', '<b>人工确认过</b>的探测结果，跨轮累计。', '本地端口/Web 探测确认过的才算「存活」；FOFA、备案带回来没探活的记「待验证」；确认下线的标「下线」。')}
    ${box('每日台账', '一天一条快照，看的是<b>那天还活着</b>的资产。', '不是那天扫出来的条数。日期条上 +N 是当天新增，「此后消失」是这天之后没再扫到。日更项目直接当日报用。')}
    ${box('解析记录', '域名的 DNS 记录（A / CNAME / MX…），和上一轮比增减。', '它证明域名指向哪，不是资产清单；一台 IP 上可能挂很多域名。')}
    <h3 class="htitle">几条规则</h3>
    <div class="hint" style="line-height:2">
      · <b>域名</b> → 查子域名 + 用域名本身探端口；<b>IP</b> → 直接探端口。域名和 IP <b>共用同一套端口配置</b>。<br>
      · <b>不拿域名解析出的 IP 去扫端口</b>：那多半是 CDN / 负载均衡节点，扫出来不是客户自己的服务，反而不准。<br>
      · 某个 IP 几乎每个端口都"开放" → 判定为防火墙回包设备，整台丢弃，免得几千条假资产。<br>
      · 一个目标开放端口超过 30 个且占九成，也会被当成回包设备。
    </div>
    <h3 class="htitle">从哪开始</h3>
    <div class="hint" style="line-height:2">
      不清楚要查谁 → 「备案查询」按公司名查，结果可一键导入种子池。<br>
      已经有目标清单 → 「＋ 添加目标」粘进去，或「⚡ 快速收集」直接扫。<br>
      想每天自动跑 → 「⚙ 项目配置」里把自动监测间隔填上（小时）。
    </div>
    <div class="mfoot"><button onclick="closeModal()">知道了</button>
      <button class="primary" onclick="closeModal();openImport()">去加目标</button></div>
    </div></div>`;
}

/* ---------- 弹窗: 收集预检(点「开始收集」先看这一轮扫什么) ---------- */
function _shortList(arr, n){
  const a = arr||[];
  return esc(a.slice(0, n).join(', ') + (a.length>n ? ' … 等 '+a.length+' 个' : ''));
}
async function openScanPlan(){
  if(!S.pid) return alert('请先在左侧选择一个项目');
  let d;
  try{ d = await api(`/api/projects/${S.pid}/plan`); }
  catch(e){ return alert('预检失败：'+e); }
  const t = d.targets||{}, es = d.estimate||{}, stg = d.stages||[], pc = d.ports||{};
  const sp = splitPortSpec(pc.spec||'top1000');
  const ps = stg.map(function(x){
    const skip = /跳过/.test(x.note||'');
    const cls = !x.on ? '' : (skip ? 'warn' : 'on');
    const icon = !x.on ? '—' : (skip ? '!' : '✓');
    const th = x.desc + (x.note ? ' — ' + x.note : (x.on ? '' : ' — 本轮未勾选'));
    return `<span class="ps ${cls}" title="${esc(th)}">${icon} ${esc(x.label)}${x.note?' · '+esc(x.note):''}</span>`;
  }).join('');
  const warn = (d.warnings||[]).map(function(w){ return `<div>${esc(w)}</div>`; }).join('');
  const lr = d.last_run;
  const lastTxt = lr ? `上次 ${esc((lr.started_at||'').slice(5,16))} ${lr.status==='done'?'完成':(lr.status==='error'?'失败':'已停止')} · ${lr.total||0} 条`
                     : '还没跑过';
  document.getElementById('modals').innerHTML = `<div class="mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:720px"><h2>开始收集 · ${esc(d.project.name||'')}</h2>
    <div class="planbox">
      <h4>① 这一轮要扫的目标（项目配置 + 基础资产，合并去重后）</h4>
      <div class="line">域名 <b>${t.domains.length}</b> 个 <em>${t.domains.length?_shortList(t.domains,6):'—'}</em></div>
      <div class="line">IP <b>${t.ips.length}</b> 个 <em>${t.ips.length?_shortList(t.ips,8):'—'}</em></div>
      <div class="line">C 段 <b>${t.cidrs.length}</b> 个 <em>${t.cidrs.length?_shortList(t.cidrs,4):'—'}</em></div>
      <div class="line">公司名 <b>${t.companies.length}</b> 个 <em>${t.companies.length?_shortList(t.companies,3):'—'}</em></div>
      <div class="line" style="font-size:11.5px;color:var(--dim)">来源：项目配置（域名 ${t.from_config.domains} · IP ${t.from_config.ips}） ｜
        种子池 ${t.from_seeds.total} 条（域名 ${t.from_seeds.domains} · IP ${t.from_seeds.ips}${t.from_seeds.skipped?' · 跳过 '+t.from_seeds.skipped+' 条非域名':''}）
        <a style="color:#6cb0ff;cursor:pointer" onclick="closeModal();openImport()">去添加</a></div>
    </div>
    <div class="planbox">
      <h4>② 端口（IP 和域名共用这一套；域名用域名本身连，不先转 IP）</h4>
      <div style="display:flex;gap:8px;align-items:center">
        <select id="sp_preset" style="flex:0 0 40%">${portPresetOpts(sp.preset)}</select>
        <input id="sp_ports" style="flex:1" value="${esc(sp.extra)}" placeholder="额外端口，如 8080,9000-9100（可空）">
      </div>
      <div class="line" style="margin-top:6px;font-size:11.5px;color:var(--dim)">
        当前配置 <b class="mono" style="color:var(--muted)">${esc(pc.spec||'')}</b> · 约 ${pc.count||0} 个端口 · 这里改只对本轮生效
      </div>
    </div>
    <div class="planbox">
      <h4>③ 收集阶段（关掉的跳过，改开关去「项目配置」）</h4>
      <div class="planstage">${ps}</div>
      <div class="planbig">
        <div><b>${(t.domains.length+t.ips.length).toLocaleString()}</b><span>探测目标</span></div>
        <div><b>${(es.probes||0).toLocaleString()}</b><span>预计探测次数</span></div>
        <div><b>${es.minutes||0}</b><span>预计分钟</span></div>
        <div style="align-self:center"><span>${lastTxt}</span></div>
      </div>
      ${warn?`<div class="planwarn">${warn}</div>`:''}
    </div>
    <div class="mfoot"><button onclick="closeModal()">取消</button>
      <button onclick="closeModal();openForm(${S.pid})">改项目配置</button>
      <button class="primary" id="sp_go" onclick="doScanPlan()">${d.ready?'开始收集':'仍然开始'}</button></div>
    </div></div>`;
}
async function doScanPlan(){
  const btn = document.getElementById('sp_go');
  const ports = joinPortSpec(document.getElementById('sp_preset').value,
                            document.getElementById('sp_ports').value);
  btn.disabled = true; btn.textContent = '启动中…';
  const r = await post(`/api/projects/${S.pid}/scan`, {ports});
  if(!r.started){
    btn.disabled = false; btn.textContent = '开始收集';
    return alert(r.error||'启动失败');
  }
  closeModal();
  await refresh();
  location.hash = 'tasks';
  setTimeout(refresh, 2000);
}
async function setOwn(id, value){
  const r = await post(`/api/ledger/${S.pid}/${id}/ownership`, {value});
  if(!r.ok) return alert('标记失败，可能该资产已被删除');
  await loadLedger();
}
async function delRow(id){
  if(!confirm('确定从台账删除这条资产?')) return;
  await post(`/api/ledger/${S.pid}/${id}`, null, 'DELETE');
  loadLedger(); refresh();
}
/* ---------- 弹窗: 添加 / 编辑资产 ---------- */
function openAssetForm(id){
  const row = id ? (S.ledgerRows||[]).find(x=>x.id===id) : null;
  const val = k => esc(row ? (row[k]||'') : '');
  const svcOpts = CAT_MAIN.map(([k,t])=>
    `<option value="${k}" ${row&&row.category===k?'selected':''}>${t}</option>`).join('');
  const atOpts = ['域名','端口','C段'].map(t=>
    `<option value="${t}" ${(row?row.atype:'域名')===t?'selected':''}>${t}</option>`).join('');
  const stOpts = [['unverified','待验证'],['alive','存活'],['offline','下线']].map(([k,t])=>
    `<option value="${k}" ${(row?row.status:'unverified')===k?'selected':''}>${t}</option>`).join('');
  document.getElementById('modals').innerHTML = `<div class="mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:640px"><h2>${row?'编辑资产 · '+esc(row.asset):'添加资产'}</h2>
    <div class="grid2">
      <div style="grid-column:1/-1"><label>资产标识 *（域名 / IP:端口 / C段）</label>
        ${row ? `<input id="a_asset" value="${val('asset')}" disabled>`
              : `<input id="a_asset" placeholder="例: identity.hebeitour.com.cn、121.29.50.21:8080、10.0.0.0/24">`}</div>
      <div><label>服务分类</label><select id="a_cat"><option value="">未分类</option>${svcOpts}</select></div>
      <div><label>资产分类</label><select id="a_atype">${atOpts}</select></div>
      <div><label>状态（标签可随时改）</label><select id="a_status">${stOpts}</select></div>
      <div><label>业务标题 / 备注</label><input id="a_title" value="${val('title')}" placeholder="例: 乐游冀小程序后台"></div>
      <div><label>归属主域名</label><input id="a_domain" value="${val('domain')}"></div>
      <div><label>IP</label><input id="a_ip" value="${val('ip')}"></div>
      <div><label>端口</label><input id="a_port" value="${row&&row.port?row.port:''}" placeholder="留空则自动提取"></div>
      <div><label>服务 / 组件</label><input id="a_service" value="${val('service')}"></div>
      <div style="grid-column:1/-1"><label>访问地址 URL</label><input id="a_url" value="${val('url')}"></div>
      <div style="grid-column:1/-1"><label>指纹标签（逗号分隔）</label><input id="a_tech" value="${val('tech')}"></div>
    </div>
    <div class="hint">手工添加或改过标签的资产会被标记，下一轮收集只刷新「来源 / 最近更新」，不会覆盖你选的服务分类和状态。</div>
    <div class="mfoot"><button onclick="closeModal()">取消</button>
      <button class="primary" onclick="saveAsset(${id||0})">保存</button></div>
    </div></div>`;
}

async function saveAsset(id){
  const body = {
    asset: a_asset.value.trim(),
    category: a_cat.value, atype: a_atype.value, status: a_status.value,
    title: a_title.value.trim(), domain: a_domain.value.trim(),
    ip: a_ip.value.trim(), port: a_port.value.trim(),
    service: a_service.value.trim(), url: a_url.value.trim(),
    tech: a_tech.value.trim()
  };
  if(!body.asset) return alert('资产标识不能为空');
  const r = id ? await post(`/api/ledger/${S.pid}/${id}/update`, body)
               : await post(`/api/ledger/${S.pid}/add`, body);
  if(r.error) return alert(r.error);
  closeModal(); await loadLedger(); refresh();
}

/* ---------- 存活复检 ---------- */
let RC_TIMER = null;
function rcBanner(html){
  const b = document.getElementById('rcBanner');
  if(!b) return;
  b.innerHTML = html; show(b);
}
function rcBannerHide(){
  const b = document.getElementById('rcBanner');
  if(b){ b.innerHTML = ''; hidden(b); }
}
async function startRecheck(){
  if(!S.pid) return alert('请先选择项目');
  if(!confirm('对当前项目的资产重新做一次存活探测：\n\n'
    + '· 端口类 —— TCP 探活：握手成功=存活，连接被拒=下线，超时无响应保持原状\n'
    + '· 域名类 —— DNS 解析：解析成功=存活，解析失败且原为存活则下线\n\n'
    + '不会新增资产，也不改动服务分类、资产分类、标题等人工维护的信息。\n\n继续？')) return;
  const r = await post(`/api/ledger/${S.pid}/recheck`, {scope: 'all'});
  if(r.error) return alert(r.error);
  rcBanner('<span class="spin"></span>正在准备探测…');
  pollRecheck();
}
async function pollRecheck(){
  if(RC_TIMER) clearTimeout(RC_TIMER);
  let st = null;
  try{ st = await api(`/api/ledger/${S.pid}/recheck`); }catch(e){}
  if(!st){ RC_TIMER = setTimeout(pollRecheck, 1500); return; }
  if(st.running){
    rcBanner(`<span class="spin"></span>${esc(st.phase||'探测中')} `
      + `<b>${st.done||0}</b> / ${st.total||0}`);
    RC_TIMER = setTimeout(pollRecheck, 900);
    return;
  }
  if(st.error){
    rcBanner(`<span style="color:#ff8f8b">复检失败：${esc(st.error)}</span>`);
  } else if(st.result){
    const R = st.result;
    rcBanner(`复检完成 · 可达 <b>${R.open + R.dns_ok}</b> · 明确下线 <b>${R.closed + R.dns_fail}</b>`
      + ` · 无响应保持原状 <b>${R.filtered}</b> · 状态变更 <b>${R.changed}</b> 条`);
  }
  await loadLedger(); refresh();
  setTimeout(rcBannerHide, 15000);
}

/* ---------- 测试 FOFA Key ---------- */
async function testFofa(){
  const box = document.getElementById('fofa_test');
  const btn = document.getElementById('btn_test');
  if(!box || !btn) return;
  btn.disabled = true; btn.textContent = '测试中…';
  box.className = 'testbox wait';
  box.innerHTML = '<span class="spin"></span>正在连接 fofa.info 校验 API Key，并实测备案语法权限（约 5~30 秒）…';
  try{
    const r = await post('/api/settings/test_fofa',
      {email: s_email.value.trim(), key: s_key.value.trim()});
    if(r.ok){
      const kvs = (r.detail||[]).map(d =>
        `<div class="kv"><span>${esc(d.k)}</span><b>${esc(d.v)}</b></div>`).join('');
      const ic = r.icp_ok===true
        ? `<div class="kv"><span>备案反查</span><b style="color:var(--green)">✓ ${esc(r.icp_msg)}</b></div>`
        : r.icp_ok===false
        ? `<div class="kv"><span>备案反查</span><b style="color:var(--red)">✗ ${esc(r.icp_msg)}</b></div>`
        : `<div class="kv"><span>备案反查</span><b style="color:var(--amber)">? ${esc(r.icp_msg||'未探测')}</b></div>`;
      box.className = 'testbox ok';
      box.innerHTML = `<div class="tt">✓ ${esc(r.msg||'连接成功，API Key 有效')}</div>
        <div class="kvs">${kvs}${ic}</div>
        ${r.hint?`<div class="th">${esc(r.hint)}</div>`:''}`;
    }else{
      box.className = 'testbox bad';
      box.innerHTML = `<div class="tt">✗ ${esc(r.error||'连接失败')}</div>
        ${r.hint?`<div class="th">${esc(r.hint)}</div>`:''}`;
    }
  }catch(e){
    box.className = 'testbox bad';
    box.innerHTML = `<div class="tt">✗ 请求失败</div><div class="th">${esc(String(e))}</div>`;
  }finally{
    btn.disabled = false; btn.textContent = '测试连接';
  }
}
async function saveSettings(){
  await post('/api/settings', {fofa_email:s_email.value, fofa_key:s_key.value, shodan_key:s_shodan.value});
  alert('已保存');
}
async function saveNotify(){
  const kind = document.getElementById('s_notifykind').value;
  const hook = document.getElementById('s_notifyhook').value.trim();
  const url = document.getElementById('s_publicurl').value.trim();
  await post('/api/settings', {notify_kind:kind, notify_webhook:hook, public_url:url});
  alert('推送配置已保存');
}
async function testNotify(){
  const kind = document.getElementById('s_notifykind').value;
  const hook = document.getElementById('s_notifyhook').value.trim();
  const box = document.getElementById('notify_test');
  if(!hook) return alert('请先填写 Webhook 地址');
  box.className = 'testbox'; box.innerHTML = '发送中…';
  const r = await post('/api/settings/test_notify', {kind, webhook:hook});
  box.className = 'testbox ' + (r.ok?'ok':'bad');
  box.innerHTML = r.ok ? '✓ 已发送，去群里看看有没有收到'
                       : '✗ 发送失败：' + esc(r.error||'未知错误');
}
async function saveProjectCfg(){
  await post(`/api/projects/${S.pid}`, {company:p_company.value, icp_number:p_icp.value,
    domains:p_domains.value, targets:p_targets.value, cidrs:p_cidrs.value,
    ports:joinPortSpec(p_ppreset.value, p_ports.value), stages:readStages('p'),
    concurrency:+p_conc.value, timeout:+p_to.value, interval_hours:+p_iv.value,
    dingtalk_webhook:p_ding.value, wecom_webhook:p_wecom.value});
  await refresh(); alert('项目配置已保存');
}

/* ---------- 收集阶段开关 ---------- */
const STAGES = [
  ['portscan', '端口扫描', 'IP 探 IP 端口；域名探域名自己的端口（不转成 IP）'],
  ['web', 'Web 服务识别', '抓标题/指纹/favicon'],
  ['beian', '备案反查', '公司名 → 备案号 → 资产'],
  ['fofa', 'FOFA 查询', '按域名/备案号查已收录资产'],
  ['subdomain', '子域名收集', 'crt.sh + FOFA + DNS 爆破'],
  ['dnsrec', '解析记录', 'A/AAAA/CNAME/MX/NS/TXT'],
  ['cidr', 'C 段', '把 C 段纳入 FOFA 查询'],
  ['auto_cidr', '自动推导 C 段', '从发现的 IP 推 /24 再查'],
  ['shodan', 'Shodan 补盲', '需在设置里填 key'],
];
function stageBoxes(prefix, st){
  return STAGES.map(function(x){
    const k = x[0], on = (st && st[k]) ? 'checked' : '';
    return '<label class="stage"><input type="checkbox" id="' + prefix + '_' + k + '" ' + on +
      '><span><b>' + x[1] + '</b><i>' + x[2] + '</i></span></label>';
  }).join('');
}
function readStages(prefix){
  const o = {};
  STAGES.forEach(function(x){
    const el = document.getElementById(prefix + '_' + x[0]);
    o[x[0]] = !!(el && el.checked);
  });
  return o;
}
function parseStagesRaw(raw){
  const o = {};
  STAGES.forEach(function(x){ o[x[0]] = true; });
  o.auto_cidr = false;
  if(raw === null || raw === undefined || raw === '') return o;
  const s = String(raw).trim();
  if(s.toLowerCase() === 'none'){ STAGES.forEach(function(x){ o[x[0]] = false; }); return o; }
  if(!s) return o;
  const on = {};
  s.split(',').forEach(function(x){ on[x.trim()] = 1; });
  STAGES.forEach(function(x){ o[x[0]] = !!on[x[0]]; });
  return o;
}

/* ---------- 弹窗: 快速收集 ---------- */
function openQuick(){
  const opts = (S.projects || []).map(function(p){
    return '<option value="' + p.id + '">并入项目：' + esc(p.name) + '</option>';
  }).join('');
  document.getElementById('modals').innerHTML =
    '<div class="mask" onclick="if(event.target===this)closeModal()">' +
      '<div class="modal" style="width:700px">' +
      '<h2>快速收集</h2>' +
      '<label>目标（每行一个，可混着写）</label>' +
      '<textarea id="q_targets" style="height:104px" placeholder="1.2.3.4&#10;1.2.3.4:8080&#10;example.com&#10;10.0.0.0/24&#10;某某科技有限公司"></textarea>' +
      '<div class="hint" id="q_hint">支持 IP / IP:端口 / 域名 / C 段 / 公司名；公司名会自动走备案反查</div>' +
      '<div class="grid2" style="margin-top:12px">' +
        '<div style="grid-column:1/-1"><label>端口范围（预设 + 额外指定，取并集）</label>' +
          '<div style="display:flex;gap:8px">' +
            '<select id="q_ppreset" style="flex:0 0 42%">' + portPresetOpts('top1000') + '</select>' +
            '<input id="q_ports" style="flex:1" placeholder="额外指定端口，如 8080,9000-9100（可空）">' +
          '</div></div>' +
        '<div><label>并发数 / 连接超时(秒)</label>' +
          '<div style="display:flex;gap:8px"><input id="q_conc" value="1000"><input id="q_to" value="2"></div></div>' +
      '</div>' +
      '<label style="margin-top:14px">收集阶段</label>' +
      '<div class="stagegrid">' + stageBoxes('q', parseStagesRaw('')) + '</div>' +
      '<div class="grid2" style="margin-top:12px">' +
        '<div><label>保存到</label><select id="q_save"><option value="0">新建项目（推荐）</option>' + opts + '</select></div>' +
        '<div><label>项目名称（新建时生效）</label><input id="q_name" placeholder="留空按目标自动命名"></div>' +
      '</div>' +
      '<div class="mfoot"><button onclick="closeModal()">取消</button>' +
        '<button class="primary" id="q_btn" onclick="doQuick()">开始收集</button></div>' +
      '</div></div>';
  const ta = document.getElementById('q_targets');
  ta.oninput = quickPreview;
  ta.focus();
}
let qTimer = null;
function quickPreview(){
  clearTimeout(qTimer);
  const box = document.getElementById('q_hint');
  qTimer = setTimeout(async function(){
    const t = document.getElementById('q_targets').value;
    if(!t.trim()){
      box.innerHTML = '支持 IP / IP:端口 / 域名 / C 段 / 公司名；公司名会自动走备案反查';
      return;
    }
    try{
      const r = await post('/api/targets/preview', {targets: t});
      box.innerHTML = '识别到：<b style="color:var(--text)">' + esc(r.summary) + '</b>';
    }catch(e){ /* 忽略 */ }
  }, 300);
}
async function doQuick(){
  const btn = document.getElementById('q_btn');
  const targets = document.getElementById('q_targets').value.trim();
  if(!targets) return alert('请输入目标');
  const st = readStages('q');
  if(!st.portscan && !st.beian && !st.fofa && !st.subdomain && !st.cidr && !st.web)
    return alert('至少勾选一个收集阶段');
  const body = {
    targets: targets,
    ports: joinPortSpec(document.getElementById('q_ppreset').value,
                        document.getElementById('q_ports').value),
    concurrency: +document.getElementById('q_conc').value || 1000,
    timeout: +document.getElementById('q_to').value || 2,
    stages: st,
    save_to: +document.getElementById('q_save').value || 0,
    project_name: document.getElementById('q_name').value.trim(),
  };
  btn.disabled = true; btn.textContent = '启动中…';
  try{
    let r = await post('/api/quickscan', body);
    if(r.need_confirm){
      const e = r.estimate;
      const ok = confirm([
        '这次规模比较大：', '',
        '  ' + e.ips + ' 个 IP + ' + (e.domains||0) + ' 个域名，各 × ' + e.ports + ' 个端口',
        '  = ' + e.probes.toLocaleString() + ' 次探测',
        '  预计约 ' + e.minutes + ' 分钟', '',
        '建议：改成 top1000 端口，或缩小目标范围。', '',
        '确定继续吗？'
      ].join(String.fromCharCode(10)));
      if(!ok){ btn.disabled = false; btn.textContent = '开始收集'; return; }
      body.confirm = true;
      r = await post('/api/quickscan', body);
    }
    if(r.error){ btn.disabled = false; btn.textContent = '开始收集'; return alert(r.error); }
    closeModal();
    S.pid = r.id;
    localStorage.setItem('am_pid', S.pid);
    await refresh();
    location.hash = 'tasks';
    setTimeout(refresh, 2500);
  }catch(e){
    btn.disabled = false; btn.textContent = '开始收集';
    alert('启动失败：' + e);
  }
}

/* ---------- 弹窗: 新建/编辑项目 ---------- */
async function openForm(id){
  const p = id ? await api(`/api/projects/${id}`) : {name:'',company:'',cert_org:'',icp_number:'',
    domains:'',targets:'',stages:'',cidrs:'',ports:'top1000',concurrency:1000,timeout:2,
    sub_wordlist:'',sub_level:'standard',dingtalk_webhook:'',wecom_webhook:'',interval_hours:0};
  const fsp = splitPortSpec(p.ports);
  document.getElementById('modals').innerHTML = `<div class="mask" onclick="if(event.target===this)closeModal()">
    <div class="modal"><h2>${id?'编辑项目':'新建项目'}</h2>
    ${id?'':`<div class="hint" style="margin-bottom:12px">💡 只是想用 <b>ICP 备案定时监测</b> 的话，这里<b>什么都不用填</b>，填个项目名保存即可 —— 定时查询任务在「备案查询 → 定时监测」里单独新建，不依赖这里的信息。只有想把查到的备案资产<b>自动导入种子池</b>继续扫描时，才需要认真填下面的域名 / 目标等字段。</div>`}
    <div class="grid2">
      <div><label>项目名称 *</label><input id="f_name" value="${esc(p.name)}"></div>
      <div><label>公司名（ICP 反查用）</label><input id="f_company" value="${esc(p.company)}"></div>
      <div><label>证书组织名（cert.subject.org= 查询用）</label>
        <input id="f_certorg" value="${esc(p.cert_org||'')}" placeholder="例：河北省文化和旅游厅"></div>
      <div><label>备案号（建议填，icp= 精确查询用）</label><input id="f_icp" value="${esc(p.icp_number)}"></div>
      <div><label>主域名（逗号分隔）</label><input id="f_domains" value="${esc(p.domains)}"></div>
      <div><label>C 段（逗号分隔）</label><input id="f_cidrs" value="${esc(p.cidrs)}"></div>
      <div style="grid-column:1/-1"><label>目标清单（混合：IP / IP:端口 / 域名 / C 段 / 公司名，每行一个）</label>
        <textarea id="f_targets" style="height:70px" placeholder="1.2.3.4&#10;example.com&#10;某某科技有限公司">${esc(p.targets||'')}</textarea></div>
      <div style="grid-column:1/-1"><label>端口范围（预设 + 额外指定，取并集）</label>
        <div style="display:flex;gap:8px">
          <select id="f_ppreset" style="flex:0 0 42%">${portPresetOpts(fsp.preset)}</select>
          <input id="f_ports" style="flex:1" value="${esc(fsp.extra)}" placeholder="额外指定端口，如 8080,9000-9100（可空）">
        </div></div>
      <div><label>并发数</label><input id="f_conc" value="${p.concurrency}"></div>
      <div><label>连接超时（秒）</label><input id="f_to" value="${p.timeout}"></div>
      <div><label>自动监测间隔（小时，0=手动）</label><input id="f_iv" value="${p.interval_hours}"></div>
      <div><label>子域名爆破等级</label><select id="f_lvl">
        <option value="fast" ${p.sub_level==='fast'?'selected':''}>快速 · 约60前缀（含 test/staging/uat）</option>
        <option value="standard" ${!p.sub_level||p.sub_level==='standard'?'selected':''}>标准 · 约150前缀（含 test/staging/uat）</option>
        <option value="deep" ${p.sub_level==='deep'?'selected':''}>深度 · 约245前缀 + 二级组合</option>
      </select></div>
      <div><label>子域名字典路径（可空，填了则覆盖等级）</label><input id="f_wl" value="${esc(p.sub_wordlist)}"></div>
      <div style="grid-column:1/-1"><label>群通知 Webhook（可选，留空就不推送）</label>
        <div style="display:flex;gap:8px">
          <input id="f_ding" style="flex:1" placeholder="钉钉机器人 Webhook" value="${esc(p.dingtalk_webhook)}">
          <input id="f_wecom" style="flex:1" placeholder="企业微信机器人 Webhook" value="${esc(p.wecom_webhook)}">
        </div>
        <div class="hint">每轮采集结束后，只要还有<b>没确认</b>的变化（新资产 / 疑似下线），就把清单发到群里并提示需人工确认；
          留空则用「设置」里的全局机器人。没确认的每轮都会重报，确认或忽略后不再报。地址别外泄，谁拿到都能往你群里发消息。</div>
      </div>
      <div style="grid-column:1/-1;margin-top:4px"><label>收集阶段（关掉的阶段本轮直接跳过）</label>
        <div class="stagegrid">${stageBoxes('f', parseStagesRaw(p.stages))}</div></div>
    </div>
    <div class="mfoot">${id?`<button class="danger" style="margin-right:auto" onclick="delProject(${id})">删除项目</button>`:''}
      <button onclick="closeModal()">取消</button><button class="primary" onclick="saveProject(${id||0})">保存</button></div>
    </div></div>`;
}
async function saveProject(id){
  const body = {name:f_name.value, company:f_company.value, cert_org:f_certorg.value,
    icp_number:f_icp.value,
    domains:f_domains.value, targets:f_targets.value, cidrs:f_cidrs.value,
    ports:joinPortSpec(f_ppreset.value, f_ports.value), stages:readStages('f'),
    concurrency:+f_conc.value, timeout:+f_to.value, interval_hours:+f_iv.value,
    sub_wordlist:f_wl.value, sub_level:f_lvl.value,
    dingtalk_webhook:f_ding.value, wecom_webhook:f_wecom.value};
  const r = id ? await post(`/api/projects/${id}`, body) : await post('/api/projects', body);
  if(r.error) return alert(r.error);
  closeModal(); if(r.id) S.pid = r.id; await refresh();
}
async function delProject(id){
  if(!confirm('删除项目会连同台账和任务历史一起删除，确定?')) return;
  await post(`/api/projects/${id}`, null, 'DELETE');
  closeModal(); S.pid = 0; refresh();
}

/* ---------- 弹窗: 导入资产 ---------- */
function openImport(){
  if(!S.projects.length) return alert('请先创建一个项目再导入');
  const opts = S.projects.map(p=>`<option value="${p.id}" ${p.id===S.pid?'selected':''}>${esc(p.name)}</option>`).join('');
  document.getElementById('modals').innerHTML = `<div class="mask" onclick="if(event.target===this)closeModal()">
    <div class="modal"><h2>添加目标</h2>
    <label>导入到项目</label>
    <select id="imp_pid" style="width:100%;margin-bottom:10px" onchange="loadSeedInfo()">${opts}</select>
    <div id="seed_info" class="hint" style="margin-bottom:10px">种子池载入中…</div>
    <label>粘贴资产（两种方式都支持，自动识别）</label>
    <textarea id="imp_text" placeholder="方式一：工信部备案响应包，整段 JSON 直接粘贴（自动提取域名/IP/备案号，标记为已确认）&#10;&#10;方式二：每行一条域名 或 ip:port"></textarea>
    <div class="hint">导入的资产<b>只进「基础资产」(种子池)</b>，不进资产台账；开始收集时自动拿域名查子域、拿 IP 扫端口，扫描真正发现的结果才会进台账。</div>
    <div class="mfoot"><button class="danger" style="margin-right:auto" onclick="clearSeeds()">清空种子池</button>
      <button onclick="closeModal()">取消</button>
      <button class="primary" onclick="doImport()">导入</button></div></div></div>`;
  loadSeedInfo();
}
async function loadSeedInfo(){
  const pid = +document.getElementById('imp_pid').value;
  const d = await api(`/api/seeds/${pid}`);
  const el = document.getElementById('seed_info');
  if(!el) return;
  const rows = d.rows||[];
  if(!rows.length){ el.textContent = '种子池：空 · 导入的备案/FOFA资产会自动存入这里'; return; }
  const dom = rows.filter(r=>r.atype==='域名').length;
  const ip = rows.filter(r=>r.atype==='ip').length;
  el.innerHTML = `种子池：<b>${rows.length}</b> 条基础资产（域名 ${dom} · IP ${ip}）· 开始收集时作为分析起点`;
}
async function clearSeeds(){
  const pid = +document.getElementById('imp_pid').value;
  if(!confirm('清空种子池？只删分析起点，不动台账里已有的资产。')) return;
  const r = await post(`/api/seeds/${pid}/clear`, {});
  alert(`已清空 ${r.cleared} 条种子`);
  loadSeedInfo();
}
async function doImport(){
  const pid = +document.getElementById('imp_pid').value;
  const r = await post(`/api/ledger/${pid}/import`, {text: imp_text.value});
  closeModal();
  let msg = `已导入 ${r.imported} 条`;
  if(r.kind === 'beian' && r.meta){
    const m = r.meta;
    msg += `\n来源：工信部备案 [${m.main_licence||m.unit||''}]`;
    if(Number(m.total) > Number(m.extracted)){
      msg += `\n\n注意：响应里共 ${m.total} 条，本次只提取到 ${m.extracted} 条（第 ${m.page}/${m.pages} 页）。`;
      msg += `\n请把其余页的响应也粘贴导入，才能拿全。`;
    }
  }
  if(S.pid !== pid){ S.pid = pid; localStorage.setItem('am_pid', pid); }
  alert(msg); refresh();
}
function closeModal(){ document.getElementById('modals').innerHTML=''; }

/* ---------- 路由 ---------- */
function render(){
  // 项目级视图必须有项目上下文, 否则回总览
  if(PROJECT_VIEWS.includes(S.view) && !S.pid){ S.view='overview'; location.hash='overview'; }
  // 左侧菜单高亮: 项目级视图统一高亮"概览"那一项(真正的位置在顶部标签栏 + 左侧项目列表)
  document.querySelectorAll('#nav a').forEach(a=>a.classList.toggle('on', a.dataset.view===S.view));
  renderProjTabs();
  renderTop();                // 标题 + 项目按钮按视图显隐
  clearTimeout(S.timer);
  clearTimeout(S.icpTimer);   // 离开备案页时停止轮询
  clearTimeout(S.schedTimer); // 停止定时任务列表轮询
  if(S.view==='overview') viewOverview();
  else if(S.view==='seeds') loadSeeds();
  else if(S.view==='dns') loadDns();
  else if(S.view==='ledger') loadLedger();
  else if(S.view==='pending') loadPending();
  else if(S.view==='daily') loadDaily();
  else if(S.view==='tasks') viewTasks();
  else if(S.view==='icp') viewIcp();
  else viewSettings();
  const p = cur();
  if(p && p.running) S.timer = setTimeout(refresh, 4000);
}
function router(){
  const v = (location.hash||'#overview').replace('#','');
  S.view = ['overview','seeds','ledger','pending','daily','dns','tasks','icp','settings'].includes(v) ? v : 'overview';
  render();
}
document.querySelectorAll('#nav a').forEach(a=>a.onclick=()=>{ location.hash = a.dataset.view; });
window.onhashchange = router;
(async()=>{
  try{ ME = await api('/api/me'); }catch(e){}
  if(ME.auth_enabled && !ME.logged_in){ location.href='/login'; return; }
  document.getElementById('userName').textContent =
    ME.username + (ME.is_admin?' · 管理员':'');
  await refresh(); router();
})();
</script>
</body>
</html>"""


def _lan_ip() -> str:
    """取本机出口网卡 IP(不真的发包), 用于横幅显示真实可访问地址."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # UDP 不握手, 只为让内核选出口网卡
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _print_banner(port: int, initial_password: str | None):
    """安全入口: 启动时醒目显示访问方式、凭据、安全提示."""
    line = "=" * 64
    entry = auth.get_entry_path()
    lan = _lan_ip()
    print("\n" + line)
    print("  资产测绘与监测平台 · 安全入口")
    print(line)
    print(f"  安全入口   /{entry}")
    print(f"  本机访问   http://127.0.0.1:{port}/{entry}")
    print(f"  局域网访问 http://{lan}:{port}/{entry}")
    print("             ↑ 绑定 0.0.0.0；只认这个路径，其他路径一律 404")
    print(f"  管理员账号 {auth.ADMIN_USER}")
    if initial_password:
        print(f"  初始密码   {initial_password}   ← 仅显示这一次，登录后请修改")
    else:
        print("  初始密码   （已设置，如忘记可用 python cli.py resetpwd 重置）")
    print(f"  认证状态   {'已启用' if auth.auth_enabled() else '已关闭（任何人可访问，危险）'}")
    print("-" * 64)
    print("  安全提示:")
    print("   · 服务监听 0.0.0.0，同一网络的人都能访问，请勿暴露到公网")
    print("   · 安全入口不是密码，只是隐藏登录口；真正防护靠登录密码")
    print("   · FOFA / Shodan Key 明文存在本地 assets.db，注意文件权限")
    print("   · 项目按用户隔离；普通用户只能看到自己的项目")
    print(line + "\n")


def main():
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765

    # ---- 启动预检: 环境和依赖一次性检查, 不通过就拒绝启动 ----
    from core import preflight
    ok, checks = preflight.check()
    print("\n=== 启动预检 ===")
    for name, passed, msg in checks:
        print(f"  [{'OK' if passed else 'FAIL'}] {name}: {msg}")
    if not ok:
        print("\n预检未通过，服务未启动。请先解决上面的问题。\n")
        sys.exit(1)
    print("预检全部通过。\n")

    # ---- 首次启动: 建管理员 + 老项目归给管理员 ----
    _, initial_pw = auth.ensure_bootstrap()
    old = [p for p in store.list_projects() if not p.get("owner")]
    if old:
        store.reassign_projects("", auth.ADMIN_USER)
        log.info("已把 %d 个存量项目归给管理员 %s", len(old), auth.ADMIN_USER)

    # 上一进程被重启打断的任务, 状态还挂在 running -> 调度器会一直跳过该项目
    store.mark_stale_runs()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    _print_banner(port, initial_pw)
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已退出")
        server.shutdown()


if __name__ == "__main__":
    main()
