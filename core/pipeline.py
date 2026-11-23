# -*- coding: utf-8 -*-
"""扫描流水线: 按「阶段开关」组装采集->扫描->入库->diff->通知

可被 Web 后台线程或命令行(cli.py)调用. 阻塞式, 扫完才返回.
阶段由 project['stages'] 控制, 缺什么就跳过什么, 不再强制走完整链路.
"""
from __future__ import annotations
import logging
import os
import threading

from . import (asyncutil, beian, cdn, control, differ, fofa, notify,
               portscan, servicecat, shodan_api, store, subdomain, webprobe)
from . import targets as tgt

log = logging.getLogger("asset_monitor")

# 全局: 正在扫描的项目集合, 防止同一个项目被并发扫
RUNNING_LOCK = threading.Lock()
RUNNING: set[int] = set()

# 全局执行槽位: 同时最多跑几个项目的扫描, 其余排队。
# 为什么要串行: 单次扫描的内存上限是按「整个服务器 50%」算的(见 resources.py),
# 如果三个项目并行, 每个都按满额申请, 总占用会翻三倍把机器打爆。
# 2 核机器默认只放 1 个, 大机器可用 AM_MAX_PARALLEL 调大。
MAX_PARALLEL = max(1, int(os.environ.get("AM_MAX_PARALLEL", "1") or 1))
RUN_SEM = threading.BoundedSemaphore(MAX_PARALLEL)

# 排队中的项目(已提交但还没拿到槽位), 供前端区分「排队」与「扫描中」
QUEUED_LOCK = threading.Lock()
QUEUED: set[int] = set()


def is_running(project_id: int) -> bool:
    with RUNNING_LOCK:
        return project_id in RUNNING


def run_scan_async(project_id: int, override: dict | None = None) -> bool:
    """在后台线程启动一轮扫描. 项目已在扫则返回 False.

    override: 本轮临时覆盖项(端口/阶段/目标等), 不写进项目配置,
              给「快速收集」用——同一个项目可以用不同参数跑.
    """
    with RUNNING_LOCK:
        if project_id in RUNNING:
            return False
        RUNNING.add(project_id)

    t = threading.Thread(target=_worker, args=(project_id, override), daemon=True)
    t.start()
    return True


def _worker(project_id: int, override: dict | None = None):
    acquired = False
    try:
        # 拿不到槽位就在这里等, 前面的扫完自动接上
        if RUN_SEM.acquire(blocking=False):
            acquired = True
        else:
            with QUEUED_LOCK:
                QUEUED.add(project_id)
            log.info("[队列] 项目 %s 排队中(同时最多 %d 个), 等待前序任务结束…",
                     project_id, MAX_PARALLEL)
            RUN_SEM.acquire()
            acquired = True
            with QUEUED_LOCK:
                QUEUED.discard(project_id)
            log.info("[队列] 项目 %s 获得执行槽位, 开始扫描", project_id)
        run_scan(project_id, override)
    except Exception as e:
        log.exception("项目 %s 扫描异常: %s", project_id, e)
    finally:
        with QUEUED_LOCK:
            QUEUED.discard(project_id)
        if acquired:
            try:
                RUN_SEM.release()
            except ValueError:
                pass
        with RUNNING_LOCK:
            RUNNING.discard(project_id)


def is_queued(project_id: int) -> bool:
    with QUEUED_LOCK:
        return project_id in QUEUED


def run_scan(project: dict | int, override: dict | None = None) -> str:
    """执行一轮扫描 (阻塞). 传项目 dict / 项目 id 均可, 可带 override."""
    if isinstance(project, int):
        project = store.get_project(project)
        if not project:
            raise ValueError("项目不存在")
    p = dict(project)
    if override:
        p.update(override)
    pid = p["id"]
    run_id = store.new_run_id()
    store.init_db()
    store.create_run(pid, run_id)

    ctl = control.register(run_id)
    # holder 让「已收集的资产」在异常/停止时也能拿到, 不至于白扫
    holder = {"assets": [], "domains": []}

    try:
        total, report = _pipeline(pid, run_id, p, ctl, holder)
        status = "stopped" if ctl.stopped else "done"
        ps = holder.get("port_stats") or {}
        summary = f"{total} 条资产"
        if ps:
            summary += (" · 端口 确认服务 %d / 仅TCP %d / 关闭 %d / 过滤 %d"
                        % (ps.get("open", 0), ps.get("open_silent", 0),
                           ps.get("closed", 0), ps.get("filtered", 0)))
        store.finish_run(pid, run_id, status, total, summary, report)
        log.info("项目 [%s] 本轮 [%s] %s: %s",
                 project["name"], run_id,
                 "已停止" if status == "stopped" else "完成", summary)
        return run_id

    except control.ScanStopped:
        # 用户点了停止: 已扫到的资产照样入库, 不丢数据
        n = len(holder["assets"])
        store.save_assets(pid, run_id, holder["assets"])
        if holder["assets"]:
            store.upsert_ledger(pid, _build_ledger_entries(
                holder["assets"], holder["domains"]))
        store.finish_run(pid, run_id, "stopped", n,
                         "已停止，保留已收集的 %d 条资产" % n)
        log.info("项目 [%s] 本轮 [%s] 被用户停止, 已保留 %d 条资产",
                 project["name"], run_id, n)
        return run_id

    except Exception as e:
        log.exception("项目 [%s] 本轮 [%s] 失败", project["name"], run_id)
        store.finish_run(pid, run_id, "error", 0, f"扫描失败: {e}")
        raise

    finally:
        control.unregister(run_id)


def _is_owned_domain(d: str, roots: list[str]) -> bool:
    """判断域名是否属于客户(等于主域或为其子域)."""
    d = (d or "").strip().lower()
    if not d:
        return False
    for r in roots:
        r = (r or "").strip().lower()
        if r and (d == r or d.endswith("." + r)):
            return True
    return False


def _icp_base(icp: str) -> str:
    """备案号去后缀: 京ICP备12345678号-15 -> 京ICP备12345678号."""
    s = (icp or "").strip()
    return s.split("-")[0] if s else ""


def _domain_trusted(d: str, trusted_roots: list[str],
                    rec_icp: str = "", icp_no: str = "") -> bool:
    """判断 FOFA/备案 查回的一个域名能否确认属于客户.

    这是反复踩的坑: FOFA 记录的 domain 字段是"该 IP 上挂的**所有**域名",
    共享 IP 会把别人的域名(jeffcasper.com)、上级父域(hebei.gov.cn)一起
    带回来。宁可少收, 也不能把别人的资产当客户去挖。

    **唯一可信证据: 域名等于已知客户域, 或为其子域。**
      - whly.hebei.gov.cn     等于客户域        -> 可信
      - www.whly.hebei.gov.cn 是客户域子域      -> 可信
      - hebei.gov.cn          是客户域的父域    -> 不可信(省级父域下几十个厅局)
      - jeffcasper.com        无关域名          -> 不可信

    为什么不用 FOFA 的 icp 字段判: 该字段是"整条记录"的备案号, 同一 IP
    上任何一个站点的备案号都可能被填进来, 实测 jeffcasper.com 就带着客户
    备案号漏了进来 —— 所以 icp 匹配不能作为归属证据, 参数保留仅为兼容签名。

    新增客户域的唯一权威入口: 导入工信部备案响应包(其中域名↔主体是官方
    对应关系), 那些域名会进种子池成为客户主域, 之后才可能被规则认可。
    """
    d = (d or "").strip().lower()
    if not d:
        return False
    return _is_owned_domain(d, trusted_roots)


def _build_ledger_entries(assets: list[dict], domains: list[str]) -> list[dict]:
    """把本轮原始资产压成台账条目.

    - 域名一条、ip:port 一条、存储桶一条
    - 多来源字段合并: Web 探测(标题/指纹/URL/favicon) > 探活(banner) > FOFA 元数据
    - 每条带 category(服务类别), 台账按"服务"组织而不是按端口
    """
    PRIORITY = {"webprobe": 6, "portscan": 5, "bucket": 4, "shodan": 4,
                "beian_fofa": 3, "fofa_domain": 2, "fofa_cidr": 2, "subdomain": 1}

    # 哪些来源算「本地验证过」: TCP 探活通 / Web 有响应 / 存储桶探测 / Shodan 实测
    # / 子域名 DNS 解析成功(域名确实存在)。FOFA、备案属第三方数据, 未探活, 记待验证。
    VERIFIED_SOURCES = {"portscan", "webprobe", "bucket", "shodan", "subdomain"}

    # 先建 IP -> 域名 映射, 给端口资产找归属
    ip2domain: dict[str, str] = {}
    for a in assets:
        if not a.get("port") and a.get("domain") and a.get("ip"):
            ip2domain.setdefault(a["ip"], a["domain"])

    def attribute(domain: str) -> str:
        """把子域名归到项目主域名下, 归不上就记自身"""
        for d in domains:
            if domain == d or domain.endswith("." + d):
                return d
        return domain

    merged: dict[str, dict] = {}

    def merge_tech(*vals) -> str:
        """指纹取并集: 端口扫描给的 OS 和 Web 探测给的组件指纹都是有效信息,
        不能互相覆盖(之前会丢一边)。"""
        parts: list[str] = []
        for v in vals:
            for x in str(v or "").split(","):
                x = x.strip()
                if x and x not in parts:
                    parts.append(x)
        return ",".join(parts)

    def put(key: str, cand: dict):
        cur = merged.get(key)
        if cur is None:
            merged[key] = cand
            return
        # 来源优先级更高时, 服务指纹相关字段整体覆盖
        if cand["_prio"] > cur["_prio"]:
            for f in ("source", "service", "banner", "category", "_prio"):
                if cand.get(f) or f == "_prio":
                    cur[f] = cand[f]
        # 其余字段谁有值就补谁(tech 特殊: 取并集)
        for f in ("title", "domain", "url", "favicon", "category",
                  "origin", "ownership"):
            if not cur.get(f) and cand.get(f):
                cur[f] = cand[f]
        cur["tech"] = merge_tech(cur.get("tech"), cand.get("tech"))

    for a in assets:
        ip = a.get("ip") or ""
        port = int(a.get("port") or 0)
        src = a.get("source") or ""
        service = (a.get("service") or "").strip()
        banner = (a.get("banner") or "").strip()
        cat = a.get("category") or servicecat.classify(service, port, banner)["cat"]
        common = {
            "source": src,
            "title": (a.get("title") or "").strip(),
            "service": service,
            "banner": banner,
            "category": cat,
            "url": (a.get("url") or "").strip(),
            "tech": (a.get("tech") or "").strip(),
            "favicon": str(a.get("favicon") or ""),
            "origin": a.get("origin") or "",
            "ownership": a.get("ownership") or "",
            "_prio": PRIORITY.get(src, 0),
        }

        # 存储桶: 自己一条, 资产名就是桶域名
        if a.get("atype") == "存储桶" and a.get("asset"):
            merged[a["asset"]] = {
                **common, "atype": "存储桶", "asset": a["asset"],
                "domain": a.get("domain") or "", "ip": ip, "port": 0,
            }
            continue

        if port and ip:
            key = "%s:%s" % (ip, port)
            put(key, {**common, "atype": "端口", "asset": key,
                      "domain": ip2domain.get(ip, ""), "ip": ip, "port": port})
        elif a.get("domain"):
            d = a["domain"]
            put(d, {**common, "atype": "域名", "asset": d,
                    "domain": attribute(d), "ip": ip, "port": 0})

    for e in merged.values():
        e.pop("_prio", None)
        # 合并后 source 是优先级最高的那个: 只要本地验证过(portscan/webprobe/
        # bucket/shodan/DNS解析)就记 verified=1, 纯 FOFA/备案记 0(待验证)
        # 注意 *_unknown(归属待确认的C段) 不在集合里, 一律按未验证处理
        e["verified"] = 1 if e.get("source") in VERIFIED_SOURCES else 0
    return list(merged.values())


def _pipeline(pid: int, run_id: str, p: dict, ctl=None,
              holder: dict | None = None) -> tuple[int, str]:
    """按 stages 开关组装采集阶段. 缺什么就跳过什么, 不再强制走完整链路.

    ctl    : control.RunControl, 提供暂停/停止检查点(可为 None)
    holder : 供上层在停止/异常时取回已收集的资产
    """
    from . import targets as tgt

    st = tgt.parse_stages(p.get("stages"))
    email = store.get_setting("fofa_email") or ""
    key = store.get_setting("fofa_key") or ""
    fofa_ready = bool(email and key)

    def can_fofa() -> bool:
        if fofa_ready:
            return True
        log.warning("FOFA 账号未配置, 跳过所有需要 API 的阶段(不影响本地端口扫描)")
        return False

    domains = [d.strip() for d in (p.get("domains") or "").split(",") if d.strip()]
    cidrs = [c.strip() for c in (p.get("cidrs") or "").split(",") if c.strip()]
    explicit_ips = [str(x).strip() for x in (p.get("ips") or []) if x]
    extra_ports = [int(x) for x in (p.get("extra_ports") or []) if x]
    companies = list(p.get("companies") or [])
    if not companies and p.get("company"):
        companies = [p["company"]]

    # 项目里保存的混合目标清单(快速收集存下来的), 与结构化字段合并去重
    raw_targets = str(p.get("targets") or "").strip()
    if raw_targets:
        tp = tgt.parse_targets(raw_targets)
        for ip in tp["ips"]:
            if ip not in explicit_ips:
                explicit_ips.append(ip)
        for d in tp["domains"]:
            if d not in domains:
                domains.append(d)
        for c in tp["cidrs"]:
            if c not in cidrs:
                cidrs.append(c)
        for comp in tp["companies"]:
            if comp not in companies:
                companies.append(comp)
        for pt in tp["extra_ports"]:
            if pt not in extra_ports:
                extra_ports.append(pt)
        log.info("[目标] 从目标清单解析: %s", tgt.summarize(tp))

    # 基础资产种子池: 备案/FOFA/手工导入捞到的资产, 是本轮分析的起点.
    # 域名的主域并入 domains(去查子域), IP 并入 explicit_ips(去扫端口).
    try:
        seed_rows = store.list_seeds(pid)
    except Exception:
        seed_rows = []          # 老库还没建 seeds 表时不影响主流程
    if seed_rows:
        seed_roots: list[str] = []
        n_seed_ip = 0
        n_v6 = 0
        for sd in seed_rows:
            a = str(sd.get("asset") or "").strip()
            if not a:
                continue
            if tgt.is_ip(a):
                # 备案/导入的 IPv4 -> 直接进端口扫描队列
                if a not in explicit_ips:
                    explicit_ips.append(a)
                    n_seed_ip += 1
            elif ":" in a:
                # IPv6 地址: 保留在种子池里, 但不拿去做子域分析
                # (is_ip 只认 IPv4, 若不拦住会被当域名去 crt.sh/DNS 爆破, 白跑)
                n_v6 += 1
            else:
                rd = tgt.root_domain(a) or a
                if rd not in domains and rd not in seed_roots:
                    seed_roots.append(rd)
        for rd in seed_roots:
            if rd not in domains:
                domains.append(rd)
        log.info("[种子] 从种子池读取 %d 条基础资产: %d 个主域名, %d 个 IPv4(扫端口), %d 个 IPv6(保留不分析)",
                 len(seed_rows), len(seed_roots), n_seed_ip, n_v6)

    # 手填/粘贴的 domains 里可能混了 IP / C 段 / 子域名, 逐一处理:
    #   IP、C 段   -> 直接进扫描目标, 否则会拿 IP 去查 crt.sh(查不到还白等)
    #   子域名     -> 归一成主域名并去重, 避免对同一主域重复爆破
    if domains:
        keep: list[str] = []
        for d in domains:
            kind = tgt.classify(d)
            if kind == "ip":
                if d not in explicit_ips:
                    explicit_ips.append(d)
                log.info("[目标] %s 是 IP, 从主域名里拆出来直接扫端口", d)
            elif kind == "cidr":
                if d not in cidrs:
                    cidrs.append(d)
                log.info("[目标] %s 是 C 段, 从主域名里拆出来", d)
            else:
                rd = tgt.root_domain(d) or d
                if rd not in keep:
                    keep.append(rd)
        if len(keep) < len(domains):
            log.info("[目标] 域名归一化: %d 个 -> %d 个主域名 (%s)",
                     len(domains), len(keep), ", ".join(keep))
        domains = keep

    all_assets: list[dict] = []
    alive_subs: dict[str, str] = {}
    cdn_ips: dict[str, str] = {}   # CDN/托管 IP -> 厂商, 不纳入端口扫描

    if holder is not None:
        holder["assets"] = all_assets
        holder["domains"] = domains

    def ck():
        """阶段检查点: 暂停在这里原地等, 停止在这里抛 ScanStopped."""
        if ctl is not None:
            ctl.checkpoint()

    def add_fofa(rows: list[dict], source: str, default_domain: str = "",
                 icp_no: str = ""):
        """把 FOFA 结果并入本轮资产 + 种子池.

        **无论哪个阶段, 域名都必须过归属校验**: FOFA 一条记录的 domain
        字段是"该 IP 上挂的所有域名", 共享 IP 会带回别人的域名和上级父域
        (hebei.gov.cn / jeffcasper.com 就是这么漏进来的)。不可信的域名
        一律剔除, 该记录若只剩 IP 就只留 IP 当线索, 绝不进种子池当锚点。
        """
        seed_items = []
        n_rejected = 0
        for r in rows:
            # 归属未确认的(C 段场景)单独标记, 不参与端口扫描
            owned = r.get("_owned", True)
            title = r.get("title") or ""
            dom_list = [d.strip() for d in str(r.get("domain") or "").split(",")
                        if d.strip()]
            if dom_list:
                trusted = [d for d in dom_list
                           if _domain_trusted(d, domains, r.get("icp") or "",
                                              icp_no)]
                n_rejected += len(dom_list) - len(trusted)
                dom_list = trusted
                if not dom_list:
                    owned = False       # 域名一个都不可信, 只保留 IP 作为线索
            if not owned and title[:8] != "[归属待确认]":
                title = ("[归属待确认] " + title).strip()
            # FOFA 查回的域名/IP 作为基础资产入种子池(归属未确认的不入,
            # 避免别人的资产被当种子反复挖). 下一轮就能驱动子域+端口.
            if owned:
                for d in dom_list:
                    seed_items.append({"asset": d, "atype": "域名",
                                       "source": source, "title": title})
            if r.get("ip"):
                seed_items.append({"asset": str(r["ip"]).strip(), "atype": "ip",
                                   "source": source, "title": title})
            all_assets.append({
                "source": source if owned else source + "_unknown",
                "ip": r.get("ip") or "", "port": int(r.get("port") or 0),
                "service": r.get("protocol") or "", "banner": "",
                "domain": ",".join(dom_list) or default_domain,
                "title": title, "server": r.get("server") or "",
                "origin": r.get("_origin") or "",
                "ownership": r.get("_ownership") or "",
            })
        if n_rejected:
            log.info("[归属] %d 个域名无法确认属于客户(共享IP/上级父域), "
                     "已忽略, 不加进种子池/不当扫描锚点", n_rejected)
        if seed_items:
            try:
                store.add_seeds(pid, seed_items)
            except Exception as e:
                log.warning("[种子] FOFA 结果入种子池失败: %s", e)

    ck()
    # ---------- 阶段 1: 备案查询 (手填备案号 + 备案主体名) ----------
    icp_no = (p.get("icp_number") or "").strip()
    cert_org = (p.get("cert_org") or "").strip()
    if st["beian"] and (companies or icp_no or cert_org):
        if can_fofa():
            if icp_no:
                log.info("[备案] 使用手填备案号: %s", icp_no)
            for comp in (companies or [""]):
                if comp:
                    log.info("[备案] 备案主体名: %s", comp)
                add_fofa(beian.collect_by_beian(comp, icp_no, email, key),
                         "beian_fofa", icp_no=icp_no)
            # 证书 subject 组织名是全局维度, 只查一次, 不随公司名循环重复;
            # 即使公司名和备案号都为空, 这一路也能独立跑
            if cert_org:
                log.info("[备案] 证书 subject 组织名: %s", cert_org)
                add_fofa(beian.collect_by_beian("", "", email, key, cert_org),
                         "beian_fofa", icp_no=icp_no)
    elif st["beian"]:
        log.info("[备案] 未填公司名/备案号/证书组织名, 跳过")
    else:
        log.info("[备案] 阶段已关闭")

    # 回填: 备案查回来的域名, 提取主域名后并入 domains,
    # 让后面的「FOFA domain= 查询」和「子域名爆破」能顺着往下挖。
    # 关键: 只回填「已确认归属」的域名 —— add_fofa 已把不可信的域名从
    # 记录里剔掉, 这里的 domain 都是校验过的; *_unknown 来源(归属待确认
    # 的纯 IP 线索)不带域名, 自然也不会回填。
    if all_assets:
        roots: list[str] = []
        for a in all_assets:
            if str(a.get("source", "")).endswith("_unknown"):
                continue            # 归属待确认的, 不当扫描锚点
            rd = tgt.root_domain(a.get("domain") or "")
            if rd and rd not in domains and rd not in roots:
                roots.append(rd)
        if roots:
            domains.extend(sorted(roots))
            log.info("[目标] 从备案结果回填 %d 个主域名: %s",
                     len(roots), ", ".join(sorted(roots)))

    # ---------- 阶段 2: FOFA 已知域名资产 ----------
    if st["fofa"] and domains:
        if can_fofa():
            log.info("[FOFA] 查询 %d 个主域名 (合并为 1 次请求)", len(domains))
            try:
                add_fofa(fofa.query_multi_domains(domains, email, key),
                         "fofa_domain")
            except RuntimeError as e:
                log.warning("    %s", e)

            # FOFA 查回的域名回填成主域, 让紧随其后的子域名阶段能继续挖。
            # 只认归属已确认的(_unknown 是待确认的 C 段线索, 不能当锚点)。
            # 另外回填的新主域还必须确实落在已知客户域内或其自身是客户域,
            # 防止共享 IP 把别人的域名带成新一轮扫描锚点。
            roots: list[str] = []
            for a in all_assets:
                src = str(a.get("source", ""))
                if not src.startswith("fofa") or src.endswith("_unknown"):
                    continue
                rd = tgt.root_domain(a.get("domain") or "")
                if not rd or rd in domains or rd in roots:
                    continue
                if not _is_owned_domain(rd, domains):
                    continue            # 不属于任何已知客户域, 不回填
                roots.append(rd)
            if roots:
                domains.extend(sorted(roots))
                log.info("[FOFA] 回填 %d 个主域名供子域阶段: %s",
                         len(roots), ", ".join(sorted(roots)))
    else:
        log.info("[FOFA] 跳过(未开启或无主域名)")

    ck()
    # ---------- 阶段 3: 子域名收集 ----------
    if st["subdomain"] and domains:
        log.info("[子域] 收集 %d 个主域名的子域名...", len(domains))
        sub_ip_map = subdomain.collect_subdomains(
            domains, email, key, p.get("sub_wordlist") or None,
            level=p.get("sub_level") or "standard")
        alive_subs = {s: ip for s, ip in sub_ip_map.items() if ip}
        log.info("    子域名 %d 个, 可解析 %d 个", len(sub_ip_map), len(alive_subs))

        # CDN 判定: 同一 IP 只查一次(拿该 IP 下的第一个域名查 CNAME)。
        # 命中就说明这是边缘节点/第三方托管, 扫它等于扫别人家的机器。
        ip2sub: dict[str, list[str]] = {}
        for s, ip in alive_subs.items():
            if ip:
                ip2sub.setdefault(ip, []).append(s)
        for ip, subs in ip2sub.items():
            hit, vendor, why = cdn.detect(subs[0])
            if hit:
                cdn_ips[ip] = vendor
                log.info("    [CDN] %s -> %s (%s)", ip, vendor, why)
        if cdn_ips:
            log.info("[CDN] %d 个 IP 是 CDN/第三方托管, 不纳入端口扫描", len(cdn_ips))

        for s, ip in alive_subs.items():
            vendor = cdn_ips.get(ip, "")
            all_assets.append({
                "source": "subdomain", "ip": ip, "port": 0,
                "service": "", "banner": "", "domain": s,
                "title": ("[CDN:%s]" % vendor) if vendor else "",
                "server": "",
            })
    else:
        log.info("[子域] 跳过(未开启或无主域名)")

    ck()
    ck()
    # ---------- 阶段 4: C 段 (可单独关闭) ----------
    if st["auto_cidr"]:
        derived = set()
        for ip in list({a.get("ip") or "" for a in all_assets}
                       | set(alive_subs.values()) | set(explicit_ips)):
            if tgt.is_ip(ip):
                derived.add(".".join(ip.split(".")[:3]) + ".0/24")
        for c in sorted(derived):
            if c not in cidrs:
                cidrs.append(c)
        log.info("[C段] 自动推导 %d 个 /24: %s",
                 len(derived), ", ".join(sorted(derived)))
    if st["cidr"] and cidrs:
        if can_fofa():
            log.info("[C段] FOFA 查询 %d 个网段 (合并为 1 次请求)", len(cidrs))
            try:
                rows = fofa.query_multi_cidrs(cidrs, email, key)

                # ---- 归属判定 ----
                # 主证据: 该 IP 上有没有客户的域名(domain 字段) —— 域名归属明确
                # 弱证据: org/as_organization 含客户名 —— 但那通常是 IP 运营商
                #         (阿里云/IDC), 客户租用云主机时 org 根本不是客户名
                owned_ips: set[str] = set()
                other_ips: set[str] = set()
                for r in rows:
                    ip = (r.get("ip") or "").strip()
                    if not ip:
                        continue
                    doms = [d.strip().lower()
                            for d in (r.get("domain") or "").split(",") if d.strip()]
                    by_domain = any(_is_owned_domain(d, domains) for d in doms)
                    org = ((r.get("org") or "") + " "
                           + (r.get("as_organization") or "")).strip().lower()
                    by_org = bool(companies) and any(
                        c.lower() in org for c in companies if c)
                    r["_owned"] = by_domain or by_org
                    r["_origin"] = "c_segment"
                    r["_ownership"] = "confirmed" if r["_owned"] else "pending"
                    if r["_owned"]:
                        owned_ips.add(ip)
                    else:
                        other_ips.add(ip)

                total_ips = len(owned_ips | other_ips)
                log.info("[C段] 段内 %d 个 IP: 确认归属客户 %d 个, 未确认 %d 个",
                         total_ips, len(owned_ips), len(other_ips - owned_ips))
                if owned_ips:
                    log.info("[C段] 只对确认归属的 %d 个 IP 扫端口; 未确认的进台账"
                             "但标注「归属待确认」, 不扫描", len(owned_ips))
                elif total_ips:
                    log.warning("[C段] 没有任何 IP 能确认属于客户 —— 这些 IP 只入库"
                                "不扫描。若要扫整段, 请把网段直接写进目标清单")

                add_fofa(rows, "fofa_cidr")
            except RuntimeError as e:
                log.warning("    %s", e)
    elif cidrs:
        log.info("[C段] 阶段已关闭, 跳过 %d 个网段: %s",
                 len(cidrs), ", ".join(cidrs))
    else:
        log.info("[C段] 无目标网段, 跳过")

    ck()
    # ---------- 阶段 5: 本地端口扫描 ----------
    open_ports: list[dict] = []
    if st["portscan"]:
        ips = {a["ip"] for a in all_assets
               if a.get("ip") and not str(a.get("source", "")).endswith("_unknown")}
        ips |= set(alive_subs.values())
        ips |= set(explicit_ips)
        ips.discard("")
        if cdn_ips:
            before = len(ips)
            ips -= set(cdn_ips)
            if len(ips) < before:
                log.info("[端口] 排除 %d 个 CDN/托管 IP, 实际扫描 %d 个",
                         before - len(ips), len(ips))
        ports = portscan.parse_ports(p.get("ports") or "top1000")
        if extra_ports:
            ports = sorted(set(ports) | set(extra_ports))
        log.info("[端口] %d 个 IP x %d 个端口 (并发 %s, 超时 %ss)",
                 len(ips), len(ports), p.get("concurrency"), p.get("timeout"))
        if ips:
            # sink 实时收下每个开放端口: 用户中途点停止时, 已扫到的不丢
            sink: list[dict] = []
            pstats: dict = {}
            try:
                open_ports = portscan.scan_targets(
                    sorted(ips), ports,
                    concurrency=int(p.get("concurrency") or 1000),
                    timeout=int(p.get("timeout") or 2),
                    control=ctl, sink=sink, stats=pstats)
                log.info("[端口] 开放 %d / 明确关闭 %d / 无响应 %d"
                         " (二次探测补回 %d)",
                         pstats.get("open", 0), pstats.get("closed", 0),
                         pstats.get("filtered", 0),
                         pstats.get("saved_by_retry", 0))
                if holder is not None:
                    holder["port_stats"] = pstats
            except control.ScanStopped:
                for op in sink:
                    all_assets.append({
                        "source": "portscan", "ip": op["ip"], "port": op["port"],
                        "service": op["service"],
                        "banner": op["banner"] or (
                            "TCP可达·应用层无响应(疑似防火墙SYN代理)"
                            if op.get("silent") else ""),
                        "domain": "", "title": "", "server": "",
                    })
                log.info("[端口] 已停止, 保留中断前扫到的 %d 个开放端口", len(sink))
                raise
        for op in open_ports:
            info = servicecat.classify(op["service"], op["port"], op["banner"])
            os_name = info.get("os") or ""
            all_assets.append({
                "source": "portscan", "ip": op["ip"], "port": op["port"],
                "service": op["service"],
                "banner": op["banner"] or (
                    "TCP可达·应用层无响应(疑似防火墙SYN代理)"
                    if op.get("silent") else ""),
                "domain": "", "title": "",
                "server": "", "tech": ("OS:" + os_name) if os_name else "",
            })
        silent_n = sum(1 for op in open_ports if op.get("silent"))
        log.info("    端口可达 %d 个(其中确认有服务响应 %d 个, 仅TCP可达 %d 个)",
                 len(open_ports), len(open_ports) - silent_n, silent_n)
    else:
        log.info("[端口] 阶段已关闭, 本轮只做资产收集")

    ck()
    # ---------- 阶段 6: Web 服务识别 + 存储桶提取 ----------
    if st["web"] and open_ports:
        ip2domain: dict[str, str] = {}
        for a in all_assets:
            if not a.get("port") and a.get("domain") and a.get("ip"):
                ip2domain.setdefault(a["ip"], a["domain"])
        cands = [{"ip": op["ip"], "port": op["port"],
                  "host": ip2domain.get(op["ip"], "")}
                 for op in open_ports
                 if servicecat.is_web_candidate(op["port"], op["service"],
                                                op["banner"])]
        log.info("[Web] 探测 %d/%d 个端口...", len(cands), len(open_ports))
        web_hits = webprobe.probe_web(cands, timeout=6, concurrency=30)
        log.info("    识别到 %d 个 Web 服务", len(web_hits))
        body_texts = []
        for w in web_hits:
            tech = list(w.get("tech") or [])
            if w.get("waf"):
                tech.append("WAF:" + w["waf"])
            if w.get("os"):
                tech.append("OS:" + w["os"])
            if w.get("blocked"):
                tech.append("被拦截")
            title = w["title"]
            if w.get("blocked"):
                title = (title + " · WAF拦截") if title else "WAF拦截页"
            all_assets.append({
                "source": "webprobe", "ip": w["ip"], "port": w["port"],
                "service": w["scheme"], "banner": w["server"],
                "domain": "", "title": title, "server": w["server"],
                "category": "web", "url": w["url"],
                "tech": ",".join(tech),
                "favicon": str(w["favicon"]) if w["favicon"] else "",
            })
            body_texts.append(w.get("body") or "")

        # 存储桶: 从页面/JS 里提取 OSS/COS/OBS/S3/七牛, 再探公开状态
        buckets: dict[str, str] = {}
        for txt in body_texts:
            for dom, vendor in webprobe.extract_buckets(txt).items():
                buckets.setdefault(dom, vendor)
        if buckets:
            log.info("[存储桶] 发现 %d 个, 探测公开状态...", len(buckets))
            for r in webprobe.probe_buckets(sorted(buckets), timeout=6,
                                            concurrency=10):
                vendor = buckets.get(r["domain"], "")
                all_assets.append({
                    "source": "bucket", "ip": "", "port": 0, "service": "",
                    "banner": "%s | %s" % (vendor, r["mode"]),
                    "domain": r["domain"],
                    "title": "%s %s" % (vendor, r["mode"]),
                    "server": "", "category": "storage",
                    "atype": "存储桶", "asset": r["domain"],
                })
    else:
        log.info("[Web] 跳过(未开启或无开放端口)")

    ck()
    # ---------- 阶段 7: Shodan 补盲 (可选) ----------
    skey = store.get_setting("shodan_key")
    if st["shodan"] and skey and open_ports:
        log.info("[Shodan] 补查 %d 个开放端口...", len(open_ports))
        for op in open_ports:
            info = shodan_api.shodan_lookup(op["ip"], skey)
            if info and op["port"] in info["banners"]:
                all_assets.append({
                    "source": "shodan", "ip": op["ip"], "port": op["port"],
                    "service": "", "banner": info["banners"][op["port"]],
                    "domain": "", "title": "", "server": "",
                })
    else:
        log.info("[Shodan] 跳过")

    # ---------- 入库 ----------
    store.save_assets(pid, run_id, all_assets)
    # 并入资产台账(累计视图), 本轮没出现的老资产会被标记 offline
    ledger_entries = _build_ledger_entries(all_assets, domains)
    store.upsert_ledger(pid, ledger_entries)

    # ---------- diff + 通知 ----------
    prev_run, cur_run = store.latest_two_finished_runs(pid)
    report = ""
    if prev_run and cur_run and cur_run["run_id"] == run_id:
        d = differ.diff_runs(store.get_run_assets(pid, prev_run["run_id"]),
                             store.get_run_assets(pid, run_id))
        report = differ.format_report(d, prev_run["run_id"], run_id)
        notify.notify_all({
            "dingtalk_webhook": p.get("dingtalk_webhook", ""),
            "wecom_webhook": p.get("wecom_webhook", ""),
        }, f"【{p['name']}】\n{report}")

    return len(all_assets), report
