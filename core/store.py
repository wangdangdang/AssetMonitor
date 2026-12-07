# -*- coding: utf-8 -*-
"""SQLite 存储层: 项目 / 扫描任务 / 资产快照 / 全局设置

- projects: 监控项目(一个公司/目标一个项目), 存扫描参数和通知配置
- scan_runs: 每次扫描任务一条记录(状态/起止时间/资产数/diff报告)
- results:   资产快照, 按 project_id + run_id 归组
- settings:  全局设置(FOFA 账号等账号级凭据)
"""
from __future__ import annotations
import logging
import os
import sqlite3
import time

log = logging.getLogger("asset_monitor")

# 数据库路径: 默认在项目目录下, 可用环境变量 AM_DB 覆盖(测试/多实例部署用)
DB_PATH = os.environ.get("AM_DB") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets.db")

# ---- 台账分类口径 ----
# 服务分类沿用 servicecat.CATS 作为单一数据源, 避免两处硬编码不一致
from .servicecat import CATS as SERVICE_LABELS
SERVICES = tuple(SERVICE_LABELS.keys())
# 资产分类(atype): 域名 / 端口 / C段
ATYPES = ("域名", "端口", "C段")
# 状态(status): alive 存活 / unverified 待验证 / offline 下线
# 注: 'new 新上线' 是按 first_seen 计算的时间维度, 可与上述状态交叉筛选, 不是独立状态值
STATUSES = ("alive", "unverified", "offline")

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0,
    disabled INTEGER DEFAULT 0,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT DEFAULT '',              -- 所属用户(项目隔离)
    name TEXT NOT NULL,                 -- 项目名称
    company TEXT DEFAULT '',            -- 公司名(ICP反查用)
    icp_number TEXT DEFAULT '',         -- 备案号(可空, 空则自动反查)
    cert_org TEXT DEFAULT '',           -- SSL 证书 subject 组织名(cert.subject.org= 精确查询)
    domains TEXT DEFAULT '',            -- 主域名, 逗号分隔
    targets TEXT DEFAULT '',            -- 混合目标清单(IP/域名/公司名/C段, 换行或逗号分隔)
    cidrs TEXT DEFAULT '',              -- C段, 逗号分隔
    ports TEXT DEFAULT 'top1000',       -- 端口范围: top1000 / 1-65535 / 80,443
    concurrency INTEGER DEFAULT 1000,
    timeout INTEGER DEFAULT 2,
    sub_wordlist TEXT DEFAULT '',       -- 子域名字典路径(可空)
    sub_level TEXT DEFAULT 'standard',  -- 子域爆破等级: fast/standard/deep
    stages TEXT DEFAULT '',             -- 收集阶段开关, 逗号分隔; 空=全部默认开启
    dingtalk_webhook TEXT DEFAULT '',
    wecom_webhook TEXT DEFAULT '',
    interval_hours INTEGER DEFAULT 0,   -- 自动监测间隔(小时), 0=仅手动
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    run_id TEXT NOT NULL,
    status TEXT DEFAULT 'running',      -- running / done / error
    started_at TEXT,
    finished_at TEXT,
    total_assets INTEGER DEFAULT 0,
    summary TEXT DEFAULT '',            -- 一句话结果
    report TEXT DEFAULT ''              -- diff 报告全文
);
CREATE INDEX IF NOT EXISTS idx_runs_proj ON scan_runs(project_id);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    run_id TEXT NOT NULL,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    source TEXT NOT NULL,               -- beian_fofa / fofa_domain / fofa_cidr / shodan / portscan / subdomain
    ip TEXT DEFAULT '',
    port INTEGER DEFAULT 0,             -- 0 = 只有域名没有端口信息
    service TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    domain TEXT DEFAULT '',
    title TEXT DEFAULT '',
    server TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_res_proj_run ON results(project_id, run_id);

CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    atype TEXT DEFAULT '域名',        -- 域名 / 端口 / 其他
    asset TEXT NOT NULL,              -- 域名 或 ip:port (唯一键)
    domain TEXT DEFAULT '',           -- 归属主域名
    source TEXT DEFAULT '',           -- 最近一次来源
    title TEXT DEFAULT '',            -- 标题 / 备注
    ip TEXT DEFAULT '',
    port INTEGER DEFAULT 0,
    service TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    category TEXT DEFAULT '',           -- 服务类别: web/database/storage/remote/middleware/mail/file/other
    url TEXT DEFAULT '',                -- Web 服务的访问地址
    tech TEXT DEFAULT '',               -- 指纹标签, 逗号分隔
    favicon TEXT DEFAULT '',            -- favicon mmh3 hash(可拿去 FOFA icon_hash 反查)
    origin TEXT DEFAULT '',             -- 来源分组: c_segment(C段捞的) / ''(常规)
    ownership TEXT DEFAULT '',          -- 归属: ''未涉及 / confirmed已确认 / pending待确认 / excluded已排除
    verified INTEGER DEFAULT 0,         -- 证据强度: 1=本地验证过(探活/Web/DNS) 0=仅第三方(FOFA/备案)未验证
    status TEXT DEFAULT 'alive',        -- alive 存活 / unverified 待验证 / offline 下线
    first_seen TEXT,                    -- 首次发现时间(新上线可据此识别)
    last_seen TEXT,                     -- 最近一次扫描到的时间
    offline_at TEXT DEFAULT '',         -- 下线时间(本轮没出现时记录)
    manual INTEGER DEFAULT 0,           -- 1=手工添加/编辑, 扫描时保留人工设定的分类与状态
    UNIQUE(project_id, asset)
);
CREATE INDEX IF NOT EXISTS idx_ledger_proj ON ledger(project_id);

-- 待人工确认的变更: 扫描发现"和已确认台账不一样"的资产先落这里,
-- 人工点确认才写入 ledger。这样没人管的新资产不会每天重复报,
-- 对比基线也永远是"人确认过的台账", 不是昨天那轮扫描。
CREATE TABLE IF NOT EXISTS ledger_pending (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    change_type TEXT DEFAULT 'new',   -- new 新发现 / back 恢复上线 / gone 疑似下线
    asset TEXT NOT NULL,              -- 与 ledger.asset 同一套键
    atype TEXT DEFAULT '域名',
    domain TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    port INTEGER DEFAULT 0,
    service TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    title TEXT DEFAULT '',
    category TEXT DEFAULT '',
    url TEXT DEFAULT '',
    tech TEXT DEFAULT '',
    favicon TEXT DEFAULT '',
    source TEXT DEFAULT '',
    verified INTEGER DEFAULT 0,
    status TEXT DEFAULT 'pending',    -- pending 待确认 / confirmed 已纳入 / ignored 已忽略
    hit_count INTEGER DEFAULT 1,      -- 连续几轮都检测到(用于"每天都在"的提示)
    first_seen TEXT,                  -- 首次检测到这次变更的时间
    last_seen TEXT,                   -- 最近一次检测到的时间
    run_id TEXT DEFAULT '',
    decided_at TEXT DEFAULT '',
    decided_by TEXT DEFAULT '',
    UNIQUE(project_id, change_type, asset)
);
CREATE INDEX IF NOT EXISTS idx_pending_proj ON ledger_pending(project_id, status);

-- 基础资产种子池: 备案/FOFA/手工导入捞到的域名和 IP, 是后续所有分析的起点.
-- 与 ledger(分析结果)分开存, 避免"结果被当成起点反复扫".
CREATE TABLE IF NOT EXISTS seeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    asset TEXT NOT NULL,              -- 域名 或 裸 IP
    atype TEXT DEFAULT '域名',        -- 域名 / ip
    source TEXT DEFAULT '',           -- 工信部备案 / 导入 / fofa_domain / beian_fofa ...
    title TEXT DEFAULT '',
    first_seen TEXT,
    UNIQUE(project_id, asset)
);
CREATE INDEX IF NOT EXISTS idx_seeds_proj ON seeds(project_id);

-- 域名解析记录快照: 每轮扫描存一份, 供日更对比"解析增减/换 IP"
-- 一条 = (域名, 类型, 值); 同一轮内重复的用 UNIQUE 顶掉
CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    run_id TEXT NOT NULL,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    domain TEXT NOT NULL,
    rtype TEXT NOT NULL,
    value TEXT NOT NULL,
    ttl INTEGER DEFAULT 0,
    UNIQUE(project_id, run_id, domain, rtype, value)
);
CREATE INDEX IF NOT EXISTS idx_dns_proj_run ON dns_records(project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_dns_proj_dom ON dns_records(project_id, domain);
"""


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)
    log.info("数据库初始化完成: %s", DB_PATH)


def _migrate(conn):
    """给老库补新字段(CREATE TABLE IF NOT EXISTS 不会改已有表结构)."""
    migrations = [
        ("projects", "owner", "TEXT DEFAULT ''"),
        ("projects", "stages", "TEXT DEFAULT ''"),
        ("projects", "targets", "TEXT DEFAULT ''"),
        ("projects", "sub_level", "TEXT DEFAULT 'standard'"),
        ("projects", "cert_org", "TEXT DEFAULT ''"),
        ("ledger", "category", "TEXT DEFAULT ''"),
        ("ledger", "url", "TEXT DEFAULT ''"),
        ("ledger", "tech", "TEXT DEFAULT ''"),
        ("ledger", "favicon", "TEXT DEFAULT ''"),
        ("ledger", "origin", "TEXT DEFAULT ''"),
        ("ledger", "ownership", "TEXT DEFAULT ''"),
        ("ledger", "verified", "INTEGER DEFAULT 0"),
        ("ledger", "offline_at", "TEXT DEFAULT ''"),
        ("ledger", "manual", "INTEGER DEFAULT 0"),
    ]
    for table, col, ddl in migrations:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(%s)" % table)}
        if not cols:
            continue  # 表还不存在, 建表时已含该字段
        if col not in cols:
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, ddl))
            log.info("迁移: %s 表新增字段 %s", table, col)

    # verified 列刚加时, 按来源回填老数据的验证状态:
    #   本地验证过(portscan/webprobe/bucket/shodan/subdomain) -> verified=1, alive
    #   纯第三方(FOFA/备案)                                  -> verified=0, unverified
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(ledger)")}
    if cols and "verified" in cols:
        flag = conn.execute(
            "SELECT value FROM settings WHERE key='verified_backfill'").fetchone()
        if not flag:
            verified_src = ("portscan", "webprobe", "bucket", "shodan", "subdomain")
            ph = ",".join("?" * len(verified_src))
            n1 = conn.execute(
                "UPDATE ledger SET verified=1, status='alive' "
                "WHERE source IN (%s)" % ph, verified_src).rowcount
            n2 = conn.execute(
                "UPDATE ledger SET verified=0, status='unverified' "
                "WHERE status='alive' AND source NOT IN (%s)" % ph,
                verified_src).rowcount
            conn.execute(
                "INSERT INTO settings(key,value) VALUES('verified_backfill','1')")
            log.info("迁移: 台账验证状态回填 %d 条已验证 / %d 条未验证", n1, n2)

    # 存量项目里旧的默认全端口降到 top1000 —— 只动这个精确值,
    # 用户显式填的自定义端口(80,443 / 1-1000 等)一律不碰
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(projects)")}
    if cols and "ports" in cols:
        n = conn.execute("SELECT COUNT(*) c FROM projects WHERE ports='1-65535'").fetchone()["c"]
        if n:
            conn.execute("UPDATE projects SET ports='top1000' WHERE ports='1-65535'")
            log.info("迁移: %d 个存量项目的端口 1-65535 -> top1000", n)


# ============ 全局设置 ============
def get_setting(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key=?",
                           (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str):
    with get_conn() as conn:
        conn.execute("""INSERT INTO settings(key, value) VALUES(?, ?)
                        ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                     (key, value))


def all_settings() -> dict:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


# ============ 用户 ============
def add_user(username: str, pw_hash: str, is_admin: bool = False) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO users(username, pw_hash, is_admin, created_at)
               VALUES(?, ?, ?, ?)""",
            (username, pw_hash, 1 if is_admin else 0,
             time.strftime("%Y-%m-%d %H:%M:%S")))
    return cur.lastrowid


def get_user(username: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?",
                           (username,)).fetchone()
    return dict(row) if row else None


def list_users() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id,username,is_admin,disabled,created_at FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def update_user_password(username: str, pw_hash: str):
    with get_conn() as conn:
        conn.execute("UPDATE users SET pw_hash=? WHERE username=?",
                     (pw_hash, username))


def set_user_status(username: str, disabled: bool):
    with get_conn() as conn:
        conn.execute("UPDATE users SET disabled=? WHERE username=?",
                     (1 if disabled else 0, username))


def set_user_admin(username: str, is_admin: bool):
    with get_conn() as conn:
        conn.execute("UPDATE users SET is_admin=? WHERE username=?",
                     (1 if is_admin else 0, username))


def delete_user(username: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM users WHERE username=?", (username,))


def reassign_projects(from_user: str, to_user: str):
    with get_conn() as conn:
        conn.execute("UPDATE projects SET owner=? WHERE owner=?",
                     (to_user, from_user))


# ============ 项目 CRUD ============
def add_project(data: dict) -> int:
    data = {**data, "created_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    cols = ",".join(data.keys())
    marks = ",".join(["?"] * len(data))
    with get_conn() as conn:
        cur = conn.execute(f"INSERT INTO projects({cols}) VALUES({marks})",
                           list(data.values()))
        return cur.lastrowid


def update_project(pid: int, data: dict):
    sets = ",".join(f"{k}=?" for k in data)
    with get_conn() as conn:
        conn.execute(f"UPDATE projects SET {sets} WHERE id=?",
                     list(data.values()) + [pid])


def delete_project(pid: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM projects WHERE id=?", (pid,))
        conn.execute("DELETE FROM results WHERE project_id=?", (pid,))
        conn.execute("DELETE FROM scan_runs WHERE project_id=?", (pid,))
        conn.execute("DELETE FROM ledger WHERE project_id=?", (pid,))
        conn.execute("DELETE FROM ledger_pending WHERE project_id=?", (pid,))


def get_project(pid: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
    return dict(row) if row else None


def list_projects(owner: str | None = None) -> list[dict]:
    """列出项目. owner 指定则只返回该用户的; None=全部(调度器/管理员用)."""
    with get_conn() as conn:
        if owner is None:
            rows = conn.execute("SELECT * FROM projects ORDER BY id").fetchall()
        else:
            rows = conn.execute("SELECT * FROM projects WHERE owner=? ORDER BY id",
                                (owner,)).fetchall()
    return [dict(r) for r in rows]


# ============ 扫描任务 ============
def create_run(project_id: int, run_id: str) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO scan_runs(project_id, run_id, status, started_at)
               VALUES(?, ?, 'running', ?)""",
            (project_id, run_id, time.strftime("%Y-%m-%d %H:%M:%S")))
        return cur.lastrowid


def finish_run(project_id: int, run_id: str, status: str,
               total_assets: int, summary: str, report: str = ""):
    with get_conn() as conn:
        conn.execute(
            """UPDATE scan_runs SET status=?, finished_at=?, total_assets=?,
               summary=?, report=? WHERE project_id=? AND run_id=?""",
            (status, time.strftime("%Y-%m-%d %H:%M:%S"),
             total_assets, summary, report, project_id, run_id))


def list_runs(project_id: int, limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT * FROM scan_runs WHERE project_id=?
               ORDER BY id DESC LIMIT ?""",
            (project_id, limit)).fetchall()
    return [dict(r) for r in rows]


def latest_run(project_id: int) -> dict | None:
    runs = list_runs(project_id, 1)
    return runs[0] if runs else None


def find_run(run_id: str) -> dict | None:
    """按 run_id 查任务(不限定项目)."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scan_runs WHERE run_id=?",
                           (run_id,)).fetchone()
    return dict(row) if row else None


def set_run_status(run_id: str, status: str) -> bool:
    """只更新还在跑(或暂停)的任务状态, 已终态的不动."""
    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE scan_runs SET status=?
               WHERE run_id=? AND status IN ('running','paused')""",
            (status, run_id))
        return cur.rowcount > 0


def delete_run(run_id: str) -> bool:
    """删除任务记录 + 该轮快照. 台账是累计视图, 不受影响."""
    with get_conn() as conn:
        row = conn.execute("SELECT project_id FROM scan_runs WHERE run_id=?",
                           (run_id,)).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM results WHERE run_id=?", (run_id,))
        conn.execute("DELETE FROM scan_runs WHERE run_id=?", (run_id,))
    log.info("已删除任务 %s", run_id)
    return True


def get_run_assets(project_id: int, run_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT * FROM results WHERE project_id=? AND run_id=?
               ORDER BY ip, port""",
            (project_id, run_id)).fetchall()
    return [dict(r) for r in rows]


def mark_stale_runs(note: str = "服务重启, 任务中断") -> int:
    """启动时把残留的 running/stopping 任务标记为 stopped.

    进程一重启, 内存里的运行状态就没了, 但数据库里还挂着 running ——
    调度器看到最近一轮是 running 就会一直跳过该项目, 自动日更从此不再触发
    (2026-12-01 部署时踩过: 重启打断了正在跑的任务, 日更卡死)。
    """
    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE scan_runs SET status='stopped', finished_at=?,
                      summary=CASE WHEN IFNULL(summary,'')='' THEN ? ELSE summary END
               WHERE status IN ('running','stopping')""",
            (_now(), note))
        n = cur.rowcount
    if n:
        log.warning("启动清理: %d 个残留任务标记为已停止(%s)", n, note)
    return n


def latest_two_finished_runs(project_id: int) -> tuple[dict | None, dict | None]:
    """取最近两轮已完成的扫描, 供 diff"""
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT * FROM scan_runs WHERE project_id=? AND status='done'
               ORDER BY id DESC LIMIT 2""",
            (project_id,)).fetchall()
    if len(rows) == 2:
        return dict(rows[1]), dict(rows[0])   # (上一轮, 本轮)
    return None, None


# ============ 资产快照 ============
def new_run_id() -> str:
    return time.strftime("%Y%m%d_%H%M%S")


def save_assets(project_id: int, run_id: str, assets: list[dict]):
    if not assets:
        return
    with get_conn() as conn:
        conn.executemany(
            """INSERT OR IGNORE INTO results
               (project_id, run_id, source, ip, port, service, banner,
                domain, title, server)
               VALUES(:project_id, :run_id, :source, :ip, :port, :service,
                      :banner, :domain, :title, :server)""",
            [{**a, "project_id": project_id, "run_id": run_id} for a in assets])
    log.info("项目 %s 本轮 [%s] 入库 %d 条资产", project_id, run_id, len(assets))


# ============ 域名解析记录快照 ============
def save_dns_records(project_id: int, run_id: str, records: list[dict]):
    """保存一轮的解析记录快照(同一轮重复记录由 UNIQUE 顶掉)."""
    if not records:
        return
    with get_conn() as conn:
        conn.executemany(
            """INSERT OR IGNORE INTO dns_records
               (project_id, run_id, domain, rtype, value, ttl)
               VALUES(:project_id, :run_id, :domain, :rtype, :value, :ttl)""",
            [{**r, "project_id": project_id, "run_id": run_id,
              "ttl": int(r.get("ttl") or 0)} for r in records])
    log.info("项目 %s 本轮 [%s] 入库 %d 条解析记录", project_id, run_id, len(records))


def get_run_dns(project_id: int, run_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT domain, rtype, value, ttl FROM dns_records
               WHERE project_id=? AND run_id=? ORDER BY domain, rtype""",
            (project_id, run_id)).fetchall()
    return [dict(r) for r in rows]


def list_dns_view(project_id: int, q: str = "") -> dict:
    """解析记录视图: 取最近一轮采集到记录的快照, 与再上一轮比对.

    这里不要求轮次已完成 —— 解析阶段排在端口扫描之前, 一轮扫描要跑几小时,
    等它整体 done 再显示等于"刚采完也看不见"。
    """
    with get_conn() as conn:
        runs = conn.execute(
            """SELECT run_id, started_at, status FROM scan_runs
               WHERE project_id=? ORDER BY id DESC LIMIT 30""",
            (project_id,)).fetchall()
        picked: list[dict] = []
        for r in runs:
            n = conn.execute(
                "SELECT COUNT(*) FROM dns_records WHERE project_id=? AND run_id=?",
                (project_id, r["run_id"])).fetchone()[0]
            if n:
                picked.append(dict(r))
            if len(picked) == 2:
                break
    empty = {"rows": [], "stats": {"all": 0, "new": 0, "changed": 0,
                                   "gone": 0, "domains": 0, "records": 0},
             "run_id": "", "prev_run_id": "", "run_at": "", "prev_at": "",
             "running": False}
    if not picked:
        return empty

    cur_run = picked[0]
    prev_run = picked[1] if len(picked) > 1 else None
    cur = get_run_dns(project_id, cur_run["run_id"])
    prev = get_run_dns(project_id, prev_run["run_id"]) if prev_run else []
    if not cur and not prev:
        return {**empty, "run_id": cur_run["run_id"],
                "prev_run_id": (prev_run or {}).get("run_id", ""),
                "run_at": cur_run["started_at"],
                "prev_at": (prev_run or {}).get("started_at", "")}

    prev_keys = {(r["domain"], r["rtype"], r["value"]) for r in prev}
    cur_keys = {(r["domain"], r["rtype"], r["value"]) for r in cur}
    prev_pairs: dict[tuple, set] = {}
    for r in prev:
        prev_pairs.setdefault((r["domain"], r["rtype"]), set()).add(r["value"])
    cur_pairs: dict[tuple, set] = {}
    for r in cur:
        cur_pairs.setdefault((r["domain"], r["rtype"]), set()).add(r["value"])

    out: list[dict] = []
    for r in cur:
        k = (r["domain"], r["rtype"], r["value"])
        pair = (r["domain"], r["rtype"])
        if not prev_run:
            st = "new"                      # 只有一轮, 谈不上对比
        elif k in prev_keys:
            st = "same"
        elif pair in prev_pairs:
            st = "changed"                  # 同域名同类型, 值变了
        else:
            st = "new"
        out.append({**r, "status": st,
                    "prev_value": "" if st != "changed" else
                    ", ".join(sorted(prev_pairs.get(pair, set()) - {r["value"]}))})
    if prev_run:
        for r in prev:
            k = (r["domain"], r["rtype"], r["value"])
            if k in cur_keys:
                continue
            if (r["domain"], r["rtype"]) in cur_pairs:
                continue                    # 同类型还有别的值 -> 已计入 changed
            out.append({**r, "status": "gone", "prev_value": ""})

    if q:
        ql = q.lower()
        out = [r for r in out
               if ql in r["domain"].lower() or ql in r["value"].lower()]
    out.sort(key=lambda r: (r["domain"], r["rtype"], r["value"]))
    stats = {
        "all": len(out),
        "new": sum(1 for r in out if r["status"] == "new"),
        "changed": sum(1 for r in out if r["status"] == "changed"),
        "gone": sum(1 for r in out if r["status"] == "gone"),
        "domains": len({r["domain"] for r in out}),
        "records": len({(r["domain"], r["rtype"]) for r in out}),
    }
    return {"rows": out, "stats": stats, "run_id": cur_run["run_id"],
            "prev_run_id": (prev_run or {}).get("run_id", ""),
            "run_at": cur_run["started_at"],
            "prev_at": (prev_run or {}).get("started_at", ""),
            "running": cur_run.get("status") in ("running", "paused", "stopping")}


# ============ 资产台账 (累计, 每轮扫描后 upsert) ============
def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def upsert_ledger(project_id: int, entries: list[dict],
                  only_existing: bool = False,
                  mark_offline: bool = True) -> dict:
    """把本轮资产并入台账, 做存活/未验证/下线三态维护 + 时间留痕.

    口径:
    - verified=1(本地探活/Web/DNS 验证过) -> alive, 清空下线时间
    - verified=0(仅 FOFA/备案 第三方)      -> unverified, 不计存活
    - 历史验证过、本轮只被第三方提到        -> 仍 alive(无证据说明它死了, 不误杀)
    - 曾 alive、本轮完全没出现              -> offline, 记录 offline_at
    - unverified 且一直没出现               -> 保持 unverified(从未证实存活, 谈不上下线)

    first_seen 只在首次写入; last_seen 每轮刷新; 新上线可据 first_seen 识别.

    only_existing=True 时只刷新台账里已有的资产, 新资产一律不插入 ——
    新资产要走"待人工确认"(ledger_pending), 确认后才落台账.
    mark_offline=False 时不再自动把本轮没出现的资产标下线 ——
    消失也要人工确认, 见 sync_ledger().
    """
    now = _now()
    current = {e["asset"] for e in entries}
    with get_conn() as conn:
        if only_existing:
            have = {r["asset"] for r in conn.execute(
                "SELECT asset FROM ledger WHERE project_id=?", (project_id,))}
            entries = [e for e in entries if e["asset"] in have]
        # 1. 本轮没出现的存活资产 -> 下线, 记下线时间(已是 offline 的保留原时间)
        if mark_offline:
            for r in conn.execute(
                    "SELECT id, asset FROM ledger "
                    "WHERE project_id=? AND status='alive' AND COALESCE(manual,0)=0",
                    (project_id,)).fetchall():
                if r["asset"] not in current:
                    conn.execute(
                        "UPDATE ledger SET status='offline', offline_at=? WHERE id=?",
                        (now, r["id"]))
        # 2. 本轮出现的资产 upsert
        conn.executemany(
            """INSERT INTO ledger
               (project_id, atype, asset, domain, source, title, ip, port,
                service, banner, category, url, tech, favicon, origin,
                verified, ownership, status, first_seen, last_seen, offline_at, manual)
               VALUES(:project_id, :atype, :asset, :domain, :source, :title,
                      :ip, :port, :service, :banner, :category, :url, :tech,
                      :favicon, :origin, :verified, :ownership,
                      CASE WHEN :verified=1 THEN 'alive' ELSE 'unverified' END,
                      :now, :now, '', 0)
               ON CONFLICT(project_id, asset) DO UPDATE SET
                 -- manual=1 的资产由人工维护分类/状态, 扫描只刷新 source 和 last_seen
                 atype=CASE WHEN ledger.manual=1 THEN ledger.atype ELSE excluded.atype END,
                 domain=CASE WHEN ledger.manual=1 THEN ledger.domain
                             WHEN excluded.domain!='' THEN excluded.domain ELSE ledger.domain END,
                 source=excluded.source,
                 title=CASE WHEN ledger.manual=1 THEN ledger.title
                            WHEN excluded.title!='' THEN excluded.title ELSE ledger.title END,
                 ip=CASE WHEN ledger.manual=1 THEN ledger.ip ELSE excluded.ip END,
                 port=CASE WHEN ledger.manual=1 THEN ledger.port ELSE excluded.port END,
                 service=CASE WHEN ledger.manual=1 THEN ledger.service
                              WHEN excluded.service!='' THEN excluded.service ELSE ledger.service END,
                 banner=CASE WHEN ledger.manual=1 THEN ledger.banner
                             WHEN excluded.banner!='' THEN excluded.banner ELSE ledger.banner END,
                 category=CASE WHEN ledger.manual=1 THEN ledger.category
                               WHEN excluded.category!='' THEN excluded.category ELSE ledger.category END,
                 url=CASE WHEN ledger.manual=1 THEN ledger.url
                          WHEN excluded.url!='' THEN excluded.url ELSE ledger.url END,
                 tech=CASE WHEN ledger.manual=1 THEN ledger.tech
                           WHEN excluded.tech!='' THEN excluded.tech ELSE ledger.tech END,
                 favicon=CASE WHEN ledger.manual=1 THEN ledger.favicon
                              WHEN excluded.favicon!='' THEN excluded.favicon ELSE ledger.favicon END,
                 origin=CASE WHEN ledger.manual=1 THEN ledger.origin
                             WHEN excluded.origin!='' THEN excluded.origin ELSE ledger.origin END,
                 ownership=CASE WHEN ledger.manual=1 THEN ledger.ownership
                                WHEN ledger.ownership IN ('confirmed','excluded') THEN ledger.ownership
                                WHEN excluded.ownership!='' THEN excluded.ownership
                                ELSE ledger.ownership END,
                 verified=CASE WHEN ledger.manual=1 THEN ledger.verified
                               WHEN ledger.verified=1 OR excluded.verified=1 THEN 1 ELSE 0 END,
                 status=CASE WHEN ledger.manual=1 THEN ledger.status
                             WHEN excluded.verified=1 THEN 'alive'
                             WHEN ledger.verified=1 THEN 'alive'
                             ELSE 'unverified' END,
                 offline_at=CASE WHEN ledger.manual=1 THEN ledger.offline_at
                                 WHEN excluded.verified=1 OR ledger.verified=1 THEN ''
                                 ELSE ledger.offline_at END,
                 first_seen=COALESCE(ledger.first_seen, :now),
                 last_seen=:now""",
            [{**e, "project_id": project_id, "now": now,
              "verified": int(e.get("verified") or 0),
              "category": e.get("category") or "", "url": e.get("url") or "",
              "tech": e.get("tech") or "", "favicon": e.get("favicon") or "",
              "origin": e.get("origin") or "", "ownership": e.get("ownership") or ""}
             for e in entries])
        def cnt(cond, *a):
            return conn.execute(
                "SELECT COUNT(*) c FROM ledger WHERE project_id=?" + cond,
                (project_id,) + a).fetchone()["c"]
        alive = cnt(" AND status='alive'")
        unverified = cnt(" AND status='unverified'")
        offline = cnt(" AND status='offline'")
    log.info("台账更新: 存活 %d, 未验证 %d, 下线 %d", alive, unverified, offline)
    return {"alive": alive, "unverified": unverified, "offline": offline}


def _pending_row(project_id: int, e: dict, change_type: str,
                 run_id: str, now: str) -> dict:
    """把一条资产(或一行台账)转成 ledger_pending 的插入参数。"""
    return {
        "project_id": project_id, "change_type": change_type,
        "asset": str(e.get("asset") or ""),
        "atype": str(e.get("atype") or "域名"),
        "domain": str(e.get("domain") or ""),
        "ip": str(e.get("ip") or ""),
        "port": _norm_port(e.get("port")),
        "service": str(e.get("service") or ""),
        "banner": str(e.get("banner") or ""),
        "title": str(e.get("title") or ""),
        "category": str(e.get("category") or ""),
        "url": str(e.get("url") or ""),
        "tech": str(e.get("tech") or ""),
        "favicon": str(e.get("favicon") or ""),
        "source": str(e.get("source") or ""),
        "verified": int(e.get("verified") or 0),
        "status": "pending", "hit_count": 1,
        "first_seen": now, "last_seen": now, "run_id": run_id,
        "decided_at": "", "decided_by": "",
    }


_PENDING_INSERT = """INSERT INTO ledger_pending
    (project_id, change_type, asset, atype, domain, ip, port, service, banner,
     title, category, url, tech, favicon, source, verified, status, hit_count,
     first_seen, last_seen, run_id, decided_at, decided_by)
    VALUES(:project_id, :change_type, :asset, :atype, :domain, :ip, :port,
           :service, :banner, :title, :category, :url, :tech, :favicon,
           :source, :verified, :status, :hit_count, :first_seen, :last_seen,
           :run_id, :decided_at, :decided_by)
    ON CONFLICT(project_id, change_type, asset) DO UPDATE SET
      hit_count=ledger_pending.hit_count+1,
      last_seen=excluded.last_seen, run_id=excluded.run_id"""


def sync_ledger(project_id: int, run_id: str, entries: list[dict]) -> dict:
    """把本轮扫描结果和「已确认台账」对比, 变化进待确认, 不直接改台账.

    对比基线是 ledger(人工确认过的台账), 不是昨天那轮扫描 ——
    所以同一批没确认的资产不会因为又被扫到就变成"新增", 但**每轮都会重报**,
    直到人工确认或忽略为止, 避免变化被后面的轮次淹没。

    返回:
    - fresh_new / fresh_back / fresh_gone: 本轮第一次出现的变更(用于文案里的"本轮"数字)
    - items: 当前所有 status='pending' 的变更(每轮全量, 推送用它逐条列出)
    - pending: 待确认总数
    """
    now = _now()
    entries = list(entries or [])
    present = {str(e.get("asset") or ""): e for e in entries if e.get("asset")}

    # 台账里已有的资产: 刷新字段/最近扫描时间; 新资产这里不插(走待确认)
    upsert_ledger(project_id, entries, only_existing=True, mark_offline=False)

    fresh_new: list[dict] = []
    fresh_back: list[dict] = []
    fresh_gone: list[dict] = []
    with get_conn() as conn:
        led = {r["asset"]: dict(r) for r in conn.execute(
            "SELECT asset, atype, domain, ip, port, service, banner, title,"
            " category, url, tech, favicon, source, verified, status"
            " FROM ledger WHERE project_id=?", (project_id,))}
        pend = {(r["change_type"], r["asset"]): dict(r) for r in conn.execute(
            "SELECT id, change_type, asset, status FROM ledger_pending"
            " WHERE project_id=?", (project_id,))}

        def add(e: dict, ctype: str):
            conn.execute(_PENDING_INSERT, _pending_row(
                project_id, e, ctype, run_id, now))

        # 1) 本轮出现、台账里没有 -> 新资产待确认
        for asset, e in present.items():
            row = led.get(asset)
            if row is None:
                key = ("new", asset)
                if key in pend:
                    if pend[key]["status"] == "pending":
                        conn.execute(
                            "UPDATE ledger_pending SET hit_count=hit_count+1,"
                            " last_seen=?, run_id=? WHERE id=?",
                            (now, run_id, pend[key]["id"]))
                else:
                    add(e, "new")
                    fresh_new.append(e)
                continue
            # 2) 台账里标了下线、这次又出现 -> 恢复上线待确认
            if row["status"] == "offline":
                conn.execute(
                    "UPDATE ledger SET status=?, offline_at=''"
                    " WHERE project_id=? AND asset=?",
                    ("alive" if int(row.get("verified") or 0) else "unverified",
                     project_id, asset))
                conn.execute(
                    "DELETE FROM ledger_pending WHERE project_id=?"
                    " AND change_type='gone' AND asset=? AND status='pending'",
                    (project_id, asset))
                key = ("back", asset)
                if key in pend:
                    if pend[key]["status"] == "pending":
                        conn.execute(
                            "UPDATE ledger_pending SET hit_count=hit_count+1,"
                            " last_seen=?, run_id=? WHERE id=?",
                            (now, run_id, pend[key]["id"]))
                else:
                    add(e, "back")
                    fresh_back.append(e)

        # 3) 台账里存活、本轮完全没出现 -> 疑似下线待确认(不自动标下线)
        for asset, row in led.items():
            if asset in present or row["status"] != "alive":
                continue
            key = ("gone", asset)
            if key in pend:
                if pend[key]["status"] == "pending":
                    conn.execute(
                        "UPDATE ledger_pending SET hit_count=hit_count+1,"
                        " last_seen=?, run_id=? WHERE id=?",
                        (now, run_id, pend[key]["id"]))
            else:
                add(row, "gone")
                fresh_gone.append(row)

        n_pending = conn.execute(
            "SELECT COUNT(*) c FROM ledger_pending"
            " WHERE project_id=? AND status='pending'",
            (project_id,)).fetchone()["c"]
        # 全量待确认清单: 不确认的每轮都重报, 所以文案要拿完整列表
        items = [dict(r) for r in conn.execute(
            "SELECT change_type, asset, atype, domain, ip, port, service,"
            " banner, title, source, verified, hit_count, first_seen"
            " FROM ledger_pending WHERE project_id=? AND status='pending'"
            " ORDER BY CASE change_type WHEN 'gone' THEN 1 ELSE 0 END, id",
            (project_id,)).fetchall()]

    log.info("台账同步: 新资产 %d, 恢复上线 %d, 疑似下线 %d; 待确认累计 %d",
             len(fresh_new), len(fresh_back), len(fresh_gone), n_pending)
    return {"fresh_new": fresh_new, "fresh_back": fresh_back,
            "fresh_gone": fresh_gone, "pending": n_pending, "items": items,
            "changed": bool(fresh_new or fresh_back or fresh_gone)}


def pending_stats(project_id: int) -> dict:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT change_type, status, COUNT(*) c FROM ledger_pending"
            " WHERE project_id=? GROUP BY change_type, status",
            (project_id,)).fetchall()
    out = {"pending": 0, "new": 0, "gone": 0, "back": 0,
           "confirmed": 0, "ignored": 0}
    for r in rows:
        out[r["status"]] = out.get(r["status"], 0) + r["c"]
        if r["status"] == "pending":
            out[r["change_type"]] = out.get(r["change_type"], 0) + r["c"]
    return out


def list_pending(project_id: int, status: str = "pending",
                 change_type: str = "", limit: int = 1000) -> dict:
    """待确认变更列表. status='' 表示不限(已确认/已忽略也看)."""
    where = ["project_id=?"]
    args: list = [project_id]
    if status:
        where.append("status=?")
        args.append(status)
    if change_type:
        where.append("change_type=?")
        args.append(change_type)
    cond = " AND ".join(where)
    with get_conn() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM ledger_pending WHERE %s"
            " ORDER BY CASE change_type WHEN 'new' THEN 0 WHEN 'back' THEN 1"
            " ELSE 2 END, id DESC LIMIT ?" % cond, args + [limit])]
    return {"rows": rows, "total": len(rows), "stats": pending_stats(project_id)}


def decide_pending(project_id: int, ids: list, action: str,
                   user: str = "") -> dict:
    """人工确认 / 忽略待确认变更.

    confirm: new/back -> 写入台账; gone -> 台账标下线
    ignore : 只标记忽略(下次扫到不再重复报)
    ids 为空表示处理当前所有 pending.
    """
    if action not in ("confirm", "ignore"):
        return {"error": "action 只能是 confirm / ignore"}
    ids = [int(x) for x in (ids or []) if str(x).strip().isdigit()]
    now = _now()
    n = 0
    with get_conn() as conn:
        q = "SELECT * FROM ledger_pending WHERE project_id=? AND status='pending'"
        args: list = [project_id]
        if ids:
            q += " AND id IN (%s)" % ",".join("?" * len(ids))
            args += ids
        rows = [dict(r) for r in conn.execute(q, args)]
        for r in rows:
            if action == "confirm":
                if r["change_type"] == "gone":
                    conn.execute(
                        "UPDATE ledger SET status='offline', offline_at=?"
                        " WHERE project_id=? AND asset=?",
                        (now, project_id, r["asset"]))
                else:
                    row = dict(r)
                    row.update({
                        "now": now,
                        "status": "alive" if int(r.get("verified") or 0) else "unverified",
                        "offline_at": "",
                        "manual": 0,
                    })
                    conn.execute(
                        """INSERT INTO ledger
                           (project_id, atype, asset, domain, source, title, ip,
                            port, service, banner, category, url, tech, favicon,
                            verified, ownership, status, first_seen, last_seen,
                            offline_at, manual)
                           VALUES(:project_id, :atype, :asset, :domain, :source,
                                  :title, :ip, :port, :service, :banner,
                                  :category, :url, :tech, :favicon, :verified,
                                  'confirmed', :status, :first_seen, :now,
                                  :offline_at, 0)
                           ON CONFLICT(project_id, asset) DO UPDATE SET
                             status=excluded.status, verified=excluded.verified,
                             ownership='confirmed',
                             last_seen=excluded.last_seen,
                             offline_at=CASE WHEN excluded.status='alive'
                                             THEN '' ELSE ledger.offline_at END""",
                        row)
            conn.execute(
                "UPDATE ledger_pending SET status=?, decided_at=?, decided_by=?"
                " WHERE id=?",
                ("confirmed" if action == "confirm" else "ignored",
                 now, user, r["id"]))
            n += 1
    log.info("待确认变更: %s %d 条(项目 %d, 操作人 %s)",
             "确认纳入" if action == "confirm" else "忽略", n, project_id, user or "-")
    return {"ok": True, "n": n, "stats": pending_stats(project_id)}


def list_ledger(project_id: int, q: str = "", source: str = "",
                status: str = "", atype: str = "", category: str = "",
                origin: str = "", ownership: str = "",
                limit: int = 2000) -> dict:
    """带筛选的台账查询. 返回 {rows, total}

    origin    : c_segment -> 只看 C 段捞回来的资产
    ownership : confirmed / pending / excluded; 不传时默认隐藏已排除的
    """
    where = ["project_id=?"]
    args: list = [project_id]
    if q:
        where.append("(asset LIKE ? OR domain LIKE ? OR title LIKE ? OR ip LIKE ?"
                     " OR banner LIKE ? OR service LIKE ? OR url LIKE ?"
                     " OR tech LIKE ?)")
        kw = f"%{q}%"
        args += [kw, kw, kw, kw, kw, kw, kw, kw]
    if source:
        where.append("source=?")
        args.append(source)
    # 状态多选: status 支持逗号分隔多值, 如 'alive,offline'
    #   - 具体状态(alive/unverified/offline) -> status IN (...)
    #   - 'new' 新上线(时间维度)             -> first_seen >= 最近一轮开始时间
    #   - 'all' / 空                          -> 不限状态
    #   - new 与具体状态同时给出时取交集(AND): "这轮新增的存活资产"
    statuses = [s.strip() for s in str(status or "").split(",") if s.strip()]
    if statuses and "all" not in statuses:
        if "new" in statuses:
            where.append("""first_seen IS NOT NULL AND first_seen >= COALESCE(
                (SELECT started_at FROM scan_runs
                 WHERE project_id=? AND status IN ('done','stopped')
                 ORDER BY started_at DESC LIMIT 1), '9999')""")
            args.append(project_id)
            statuses = [s for s in statuses if s != "new"]
        if statuses:
            where.append("status IN (%s)" % ",".join("?" * len(statuses)))
            args.extend(statuses)
    if category:
        if category == "other":
            where.append("(category='' OR category='other')")
        else:
            where.append("category=?")
            args.append(category)
    if origin:
        where.append("origin=?")
        args.append(origin)
    if ownership:
        where.append("ownership=?")
        args.append(ownership)
    else:
        # 默认不显示用户已明确排除的资产
        where.append("(ownership IS NULL OR ownership!='excluded')")
    if atype:
        if atype == "子域名":
            where.append("atype='域名' AND asset!=domain")
        elif atype == "C段":
            # 兼容老数据: 旧版用 origin='c_segment' 标记 C 段资产
            where.append("(atype='C段' OR origin='c_segment')")
        else:
            where.append("atype=?")
            args.append(atype)
    cond = " AND ".join(where)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) c FROM ledger WHERE {cond}",
                             args).fetchone()["c"]
        rows = conn.execute(
            f"""SELECT * FROM ledger WHERE {cond}
                ORDER BY status='alive' DESC, last_seen DESC, id DESC LIMIT ?""",
            args + [limit]).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total}


def ledger_stats(project_id: int) -> dict:
    """统计卡片: 全部/域名/端口/存活/下线/独立IP/子域名 + 按服务类别"""
    with get_conn() as conn:
        def one(sql, *a):
            return conn.execute(sql, (project_id,) + a).fetchone()["c"]
        return {
            "all": one("SELECT COUNT(*) c FROM ledger WHERE project_id=?"),
            "domain": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND atype='域名'"),
            "port": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND atype='端口'"),
            "alive": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND status='alive'"),
            "unverified": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND status='unverified'"),
            "offline": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND status='offline'"),
            # 新上线: 最近一轮扫描才首次发现的(first_seen >= 最近一轮开始时间)
            "new": one("""SELECT COUNT(*) c FROM ledger
                          WHERE project_id=? AND first_seen IS NOT NULL
                            AND first_seen >= COALESCE(
                              (SELECT started_at FROM scan_runs
                               WHERE project_id=? AND status IN ('done','stopped')
                               ORDER BY started_at DESC LIMIT 1), '9999')""",
                       project_id),
            "ip": one("SELECT COUNT(DISTINCT ip) c FROM ledger WHERE project_id=? AND ip!=''"),
            "sub": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND atype='域名' AND asset!=domain"),
            "web": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='web'"),
            "database": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='database'"),
            "storage": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='storage'"),
            "app": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='app'"),
            "miniapp": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='miniapp'"),
            "official": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='official'"),
            "remote": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND category='remote'"),
            "c_asset": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND atype='C段'"),
            "other": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND (category='' OR category='other')"),
            "c_segment": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND origin='c_segment' AND (ownership IS NULL OR ownership!='excluded')"),
            "confirmed": one("SELECT COUNT(*) c FROM ledger WHERE project_id=? AND ownership='confirmed'"),
            # 待人工确认的变更(新发现 / 疑似下线 / 恢复上线), 不计入台账总数
            "pending": one("SELECT COUNT(*) c FROM ledger_pending WHERE project_id=? AND status='pending'"),
            "pending_new": one("SELECT COUNT(*) c FROM ledger_pending WHERE project_id=? AND status='pending' AND change_type='new'"),
            "pending_gone": one("SELECT COUNT(*) c FROM ledger_pending WHERE project_id=? AND status='pending' AND change_type='gone'"),
        }


def ledger_daily_index(project_id: int, days: int = 120) -> list[dict]:
    """按天列出「台账快照」, 新的在前.

    日报口径(容易混, 先说清):
      total  当天**在册**的资产数 —— 那天还有效的, 不是那天扫出来的条数
      new    当天首次发现的(first_seen 落在当天)
      gone   当天最后一次出现的(之后被标下线), 按 last_seen 落在当天算
      runs   当天跑了几轮扫描

    在册判定: first_seen <= 当天 AND (未下线 OR last_seen >= 当天)。
    这样 11-19 发现、12-07 还在的资产, 中间每一天的快照都会算它,
    才是「每天的台账」该有的样子; 只按 last_seen==当天 算会把当天
    没被扫到的老资产漏掉, 快照就残缺了。
    """
    from datetime import date, timedelta

    with get_conn() as conn:
        led = conn.execute(
            "SELECT first_seen, last_seen, status, offline_at FROM ledger"
            " WHERE project_id=?", (project_id,)).fetchall()
        runs = conn.execute(
            "SELECT started_at FROM scan_runs WHERE project_id=?"
            " AND COALESCE(started_at,'')!=''", (project_id,)).fetchall()

    def d10(s):
        return (s or "")[:10]

    run_days: dict[str, int] = {}
    for r in runs:
        d = d10(r["started_at"])
        if d:
            run_days[d] = run_days.get(d, 0) + 1
    marks = set(run_days) | {d10(x["first_seen"]) for x in led if d10(x["first_seen"])}
    if not marks:
        return []
    last = date.fromisoformat(max(marks))
    first = date.fromisoformat(min(marks))
    floor = last - timedelta(days=max(1, days) - 1)
    if first < floor:
        first = floor
    out: list[dict] = []
    cur = last
    while cur >= first:
        one = cur.isoformat()
        total = new = gone = 0
        for x in led:
            f, l = d10(x["first_seen"]), d10(x["last_seen"])
            if f == one:
                new += 1
            offline = (x["status"] == "offline")
            if f and f <= one and (not offline or (l and l >= one)):
                total += 1
            if offline and (d10(x["offline_at"]) == one or
                            (not d10(x["offline_at"]) and l == one)):
                gone += 1
        out.append({"date": one, "total": total, "new": new,
                    "gone": gone, "runs": run_days.get(one, 0)})
        cur -= timedelta(days=1)
    return out


def ledger_snapshot(project_id: int, date: str, only_new: bool = False,
                    limit: int = 3000) -> dict:
    """某一天的台账快照(那天在册的资产). only_new=True 时只看当天新增."""
    where = ["project_id=?"]
    args: list = [project_id]
    where.append("substr(first_seen,1,10)<=?")
    args.append(date)
    if only_new:
        where.append("substr(first_seen,1,10)=?")
        args.append(date)
    else:
        where.append("(status!='offline' OR substr(last_seen,1,10)>=?)")
        args.append(date)
    where.append("(ownership IS NULL OR ownership!='excluded')")
    cond = " AND ".join(where)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) c FROM ledger WHERE {cond}",
                             args).fetchone()["c"]
        rows = conn.execute(
            f"""SELECT * FROM ledger WHERE {cond}
                ORDER BY (substr(first_seen,1,10)=?) DESC,
                         status='alive' DESC, category, asset LIMIT ?""",
            args + [date, limit]).fetchall()
    out = []
    for r in rows:
        e = dict(r)
        f, l = (e.get("first_seen") or "")[:10], (e.get("last_seen") or "")[:10]
        e["day_new"] = (f == date)
        # 当天视角: 那天还在(未下线或最后出现>=当天) -> 当天有效
        e["day_alive"] = (e.get("status") != "offline") or (bool(l) and l >= date)
        e["day_gone"] = (e.get("status") == "offline") and (l == date)
        out.append(e)
    return {"rows": out, "total": total, "date": date}


def ledger_sources(project_id: int) -> list[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT DISTINCT source FROM ledger WHERE project_id=? AND source!=''",
            (project_id,)).fetchall()
    return [r["source"] for r in rows]


def set_ledger_ownership(project_id: int, row_id: int, value: str) -> bool:
    """人工标记归属: confirmed(是我们的) / pending(待确认) / excluded(排除)."""
    if value not in ("confirmed", "pending", "excluded"):
        return False
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE ledger SET ownership=? WHERE id=? AND project_id=?",
            (value, row_id, project_id))
        return cur.rowcount > 0


def delete_ledger_row(project_id: int, row_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM ledger WHERE id=? AND project_id=?",
                           (row_id, project_id))
        return cur.rowcount > 0


# ============ 存活复检 ============
def recheck_targets(project_id: int, scope: str = "all") -> list[dict]:
    """复检候选资产。scope: all / alive / unverified / offline。

    只返回能探活的字段, 由调用方按 atype 分流(端口做 TCP 探活, 域名做 DNS)。
    用户已明确排除(excluded)的资产不参与, 避免反复探测别人的资产。
    """
    where = ["project_id=?"]
    args: list = [project_id]
    if scope in ("alive", "unverified", "offline"):
        where.append("status=?")
        args.append(scope)
    where.append("(ownership IS NULL OR ownership!='excluded')")
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, atype, asset, ip, port, status, verified, offline_at "
            "FROM ledger WHERE " + " AND ".join(where), args).fetchall()
    return [dict(r) for r in rows]


def recheck_apply(project_id: int, changes: list[dict]) -> int:
    """批量写回复检结果。changes: [{id,status,verified,offline_at,last_seen}]"""
    if not changes:
        return 0
    with get_conn() as conn:
        conn.executemany(
            "UPDATE ledger SET status=:status, verified=:verified,"
            " offline_at=:offline_at,"
            " last_seen=COALESCE(:last_seen, last_seen)"
            " WHERE id=:id AND project_id=:pid",
            [{**c, "pid": project_id} for c in changes])
    log.info("复检写回 %d 条 (项目 %d)", len(changes), project_id)
    return len(changes)


# ============ 台账手工维护(添加 / 改标签) ============
def _infer_atype(asset: str, given: str = "") -> str:
    """推断资产分类: 端口 / C段 / 域名。显式给定优先。"""
    import ipaddress
    if given in ATYPES:
        return given
    a = str(asset or "").strip()
    if "/" in a:
        try:
            ipaddress.ip_network(a, strict=False)
            return "C段"
        except ValueError:
            pass
    host = a
    if a.count(":") == 1 and a.rsplit(":", 1)[1].isdigit():
        host = a.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return "端口"
    except ValueError:
        return "域名"


def _norm_port(v) -> int:
    try:
        return int(v) if v not in (None, "") else 0
    except (TypeError, ValueError):
        return 0


def add_ledger_asset(project_id: int, d: dict) -> dict:
    """手工新增资产。已存在则转为人工接管(manual=1)并更新填写的字段。

    返回 {"ok":True,"id":..,"asset":..} 或 {"error":..}
    """
    asset = str(d.get("asset") or "").strip()
    if not asset:
        return {"error": "资产标识不能为空"}
    status = str(d.get("status") or "unverified").strip()
    if status not in STATUSES:
        return {"error": "状态不合法: %s" % status}
    category = str(d.get("category") or "").strip()
    if category and category not in SERVICES:
        return {"error": "服务分类不合法: %s" % category}
    atype = _infer_atype(asset, str(d.get("atype") or ""))
    port = _norm_port(d.get("port")) or (
        int(asset.rsplit(":", 1)[1]) if asset.count(":") == 1
        and asset.rsplit(":", 1)[1].isdigit() else 0)
    ip = str(d.get("ip") or "").strip()
    if not ip:
        ip = asset.split(":", 1)[0] if atype in ("端口", "C段") else ""
    now = _now()
    row = {
        "project_id": project_id, "asset": asset, "atype": atype,
        "domain": str(d.get("domain") or "").strip(),
        "source": "手工添加", "title": str(d.get("title") or "").strip(),
        "ip": ip, "port": port,
        "service": str(d.get("service") or "").strip(),
        "category": category,
        "url": str(d.get("url") or "").strip(),
        "tech": str(d.get("tech") or "").strip(),
        "verified": 1 if status == "alive" else 0,
        "status": status, "now": now,
    }
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO ledger
               (project_id, atype, asset, domain, source, title, ip, port,
                service, category, url, tech, verified, status,
                first_seen, last_seen, offline_at, manual)
               VALUES(:project_id, :atype, :asset, :domain, :source, :title,
                      :ip, :port, :service, :category, :url, :tech,
                      :verified, :status, :now, :now, '', 1)
               ON CONFLICT(project_id, asset) DO UPDATE SET
                 atype=excluded.atype, title=excluded.title,
                 domain=CASE WHEN excluded.domain!='' THEN excluded.domain ELSE ledger.domain END,
                 ip=excluded.ip, port=excluded.port,
                 service=excluded.service, category=excluded.category,
                 url=excluded.url, tech=excluded.tech,
                 verified=excluded.verified, status=excluded.status,
                 offline_at=CASE WHEN excluded.status='alive' THEN '' ELSE ledger.offline_at END,
                 source=excluded.source, last_seen=:now, manual=1""", row)
        rid = cur.lastrowid
        if not rid:
            rid = conn.execute(
                "SELECT id FROM ledger WHERE project_id=? AND asset=?",
                (project_id, asset)).fetchone()["id"]
    log.info("台账手工添加: %s (项目 %d, %s)", asset, project_id, status)
    return {"ok": True, "id": rid, "asset": asset, "atype": atype}


def update_ledger_asset(project_id: int, row_id: int, d: dict) -> dict:
    """改单条资产的标签: 状态 / 服务分类 / 资产分类 / 基本信息。
    只允许白名单字段, 全部写回后 manual=1, 防止下一轮扫描覆盖。"""
    fields, args = [], []
    if "status" in d:
        st = str(d["status"]).strip()
        if st not in STATUSES:
            return {"error": "状态不合法: %s" % st}
        fields += ["status=?", "verified=?",
                   "offline_at=CASE WHEN ?='alive' THEN '' ELSE offline_at END"]
        args += [st, 1 if st == "alive" else 0, st]
    if "category" in d:
        cat = str(d["category"] or "").strip()
        if cat and cat not in SERVICES:
            return {"error": "服务分类不合法: %s" % cat}
        fields.append("category=?"); args.append(cat)
    if "atype" in d:
        at = str(d["atype"] or "").strip()
        if at not in ATYPES:
            return {"error": "资产分类不合法: %s" % at}
        fields.append("atype=?"); args.append(at)
    for k in ("title", "domain", "ip", "service", "url", "tech"):
        if k in d:
            fields.append("%s=?" % k); args.append(str(d[k] or "").strip())
    if "port" in d:
        fields.append("port=?"); args.append(_norm_port(d["port"]))
    if not fields:
        return {"error": "没有可更新的字段"}
    fields.append("manual=1")
    args += [row_id, project_id]
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE ledger SET %s WHERE id=? AND project_id=?" % ",".join(fields),
            args)
        if cur.rowcount == 0:
            return {"error": "资产不存在"}
    return {"ok": True, "id": row_id}


# ============ 基础资产种子池 ============
def add_seeds(project_id: int, items: list[dict]) -> int:
    """写入基础资产种子(去重). items: [{asset, atype, source, title}]."""
    if not items:
        return 0
    now = _now()
    rows = []
    seen = set()
    for it in items:
        a = str(it.get("asset") or "").strip()
        if not a or a in seen:
            continue
        seen.add(a)
        rows.append({
            "project_id": project_id, "asset": a,
            "atype": it.get("atype") or ("ip" if _is_ip(a) else "域名"),
            "source": it.get("source") or "", "title": it.get("title") or "",
            "now": now,
        })
    if not rows:
        return 0
    with get_conn() as conn:
        before = conn.execute(
            "SELECT COUNT(*) c FROM seeds WHERE project_id=?", (project_id,)).fetchone()["c"]
        conn.executemany(
            """INSERT INTO seeds(project_id, asset, atype, source, title, first_seen)
               VALUES(:project_id, :asset, :atype, :source, :title, :now)
               ON CONFLICT(project_id, asset) DO UPDATE SET
                 title=excluded.title""", rows)
        after = conn.execute(
            "SELECT COUNT(*) c FROM seeds WHERE project_id=?", (project_id,)).fetchone()["c"]
    log.info("种子池新增 %d 条 (累计 %d)", after - before, after)
    return after - before


def count_seeds(project_id: int) -> int:
    """种子池条数(概览页只显示数量, 不必把整池拉出来)."""
    with get_conn() as conn:
        try:
            row = conn.execute("SELECT COUNT(*) AS c FROM seeds WHERE project_id=?",
                               (project_id,)).fetchone()
            return int(row["c"]) if row else 0
        except Exception:
            return 0


def list_seeds(project_id: int) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM seeds WHERE project_id=? ORDER BY atype, asset",
            (project_id,)).fetchall()
    return [dict(r) for r in rows]


def clear_seeds(project_id: int) -> int:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM seeds WHERE project_id=?", (project_id,))
    return cur.rowcount


def _is_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def import_assets(project_id: int, text: str) -> dict:
    """导入基础资产: 自动识别工信部备案响应包, 否则按每行一个域名/ip 导入.

    导入的资产只进「种子池」, 不写台账 —— 种子是分析的起点(驱动子域名/
    端口), 台账只放扫描真正发现的结果。两者分层, 不混在一起。

    返回 {"imported": n, "kind": "beian"/"text", "meta": {...}}
    """
    from . import beian_import

    # 先试备案响应包
    b_entries, meta = beian_import.parse_icp_response(text)
    if b_entries:
        # 备案资产直接进种子池, 作为后续子域名/端口分析的起点
        add_seeds(project_id, [
            {"asset": e["asset"], "atype": "ip" if e.get("ip") else "域名",
             "source": "工信部备案", "title": e.get("title") or ""}
            for e in b_entries])
        log.info("备案响应导入 %d 条资产到种子池", len(b_entries))
        return {"imported": len(b_entries), "kind": "beian", "meta": meta}

    # 回退: 普通文本, 每行一个。严格校验, 别把 HTTP 头/JSON 片段当域名收进来。
    from . import targets as _tgt
    entries = []
    skipped = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # 剥掉 URL 的协议和路径, 只留 host[:port]
        if s.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            s = urlparse(s).hostname or ""
        # 明显的非资产行: 含空格 / JSON 开头符号 -> 跳过
        # (HTTP 头如 "Content-Type: application/json" 含空格, 这里就被挡掉)
        if not s or any(ch.isspace() for ch in s) or s[0] in "{[\"'<":
            skipped += 1
            continue
        if ":" in s and s.rsplit(":", 1)[1].isdigit():
            ip, port = s.rsplit(":", 1)
            if not (_tgt.is_ip(ip) or _tgt.DOMAIN.fullmatch(ip)):
                skipped += 1
                continue
            entries.append({"atype": "端口", "asset": f"{ip}:{port}",
                            "domain": "", "source": "导入", "title": "",
                            "ip": ip, "port": int(port), "service": "",
                            "banner": ""})
        elif _tgt.is_ip(s):
            entries.append({"atype": "其他", "asset": s, "domain": "",
                            "source": "导入", "title": "", "ip": s,
                            "port": 0, "service": "", "banner": ""})
        elif _tgt.DOMAIN.fullmatch(s):
            entries.append({"atype": "域名", "asset": s, "domain": s,
                            "source": "导入", "title": "", "ip": "",
                            "port": 0, "service": "", "banner": ""})
        else:
            skipped += 1
    if skipped:
        log.info("导入跳过 %d 行非法资产(HTTP头/JSON片段等)", skipped)
    if not entries:
        return {"imported": 0, "kind": "text", "meta": {}}
    # 只写种子池, 不写台账(见函数头说明)
    add_seeds(project_id, [
        {"asset": e["asset"], "atype": "ip" if e.get("ip") else "域名",
         "source": "导入", "title": ""}
        for e in entries])
    log.info("导入 %d 条资产到种子池", len(entries))
    return {"imported": len(entries), "kind": "text", "meta": {}}
