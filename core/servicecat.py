# -*- coding: utf-8 -*-
"""服务归类: 把 ip:port + banner 归到「服务类别」

资产测绘真正关心的是「有什么服务」，端口只是入口:
  Web 服务 / 数据库 / 存储桶 / 远程访问 / 中间件 / 邮件 / 文件传输
台账按类别组织, 端口作为留存属性。
"""
from __future__ import annotations
import re

from . import osfprint

# 类别键 -> 中文名(前端 chip 用)
CATS = {
    "web": "Web 服务",
    "database": "数据库",
    "storage": "存储桶",
    "app": "App",
    "miniapp": "小程序",
    "official": "公众号",
    "remote": "远程访问",
    "middleware": "中间件",
    "mail": "邮件服务",
    "file": "文件传输",
    "other": "其他服务",
}
# app/miniapp/official 只能人工标注(小程序/公众号/App 没有可自动识别的端口特征),
# 因此刻意不加入下面的 SERVICE_CAT / PORT_CAT / BANNER_CAT 自动归类规则。
CAT_ORDER = ["web", "database", "storage", "app", "miniapp", "official",
             "remote", "middleware", "mail", "file", "other"]

# 服务名 -> 类别(优先于端口判断)
SERVICE_CAT = {
    "http": "web", "https": "web", "http-proxy": "web", "web": "web",
    "ssh": "remote", "telnet": "remote", "rdp": "remote", "vnc": "remote",
    "ftp": "file", "sftp": "file", "smb": "file", "nfs": "file", "rsync": "file",
    "mysql": "database", "mariadb": "database", "postgresql": "database",
    "mssql": "database", "oracle": "database", "redis": "database",
    "mongodb": "database", "elasticsearch": "database", "memcached": "database",
    "couchdb": "database", "cassandra": "database", "clickhouse": "database",
    "zookeeper": "middleware", "kafka": "middleware", "rabbitmq": "middleware",
    "activemq": "middleware", "docker": "middleware", "k8s-api": "middleware",
    "etcd": "middleware", "consul": "middleware", "jenkins": "middleware",
    "minio": "storage", "oss": "storage", "s3": "storage",
    "smtp": "mail", "pop3": "mail", "imap": "mail",
}

# 端口 -> 类别(服务识别不出来时兜底)
PORT_CAT = {}
for _p in (80, 81, 82, 83, 84, 85, 88, 443, 444, 800, 808, 880, 888, 3000, 5000,
           7001, 8000, 8001, 8008, 8009, 8010, 8020, 8042, 8060, 8069, 8080,
           8081, 8083, 8086, 8088, 8090, 8091, 8180, 8181, 8443, 8500, 8888,
           8899, 9000, 9001, 9002, 9043, 9080, 9090, 9091, 9443, 9999, 10000,
           18080, 28017):
    PORT_CAT[_p] = "web"
for _p in (1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 9300, 11211,
           27017, 27018, 33060):
    PORT_CAT[_p] = "database"
for _p in (22, 23, 3389, 5900, 5901, 5985, 5986, 2222):
    PORT_CAT[_p] = "remote"
for _p in (2181, 2375, 2376, 2379, 5672, 9092, 15672, 61616, 6443, 10250, 5601):
    PORT_CAT[_p] = "middleware"
for _p in (25, 110, 143, 465, 587, 993, 995):
    PORT_CAT[_p] = "mail"
for _p in (20, 21, 69, 445, 873, 2049):
    PORT_CAT[_p] = "file"
# MinIO 默认 9000/9001 两个端口都开, 但 9000 也常是 php-fpm, 交给 banner 判断

# 产品名/版本: "nginx/1.24.0" "OpenSSH_8.9p1" "5.7.42-log"
PRODUCT_RE = re.compile(r"([A-Za-z][A-Za-z0-9._+-]{1,24})[/ _]v?(\d+\.\d+[0-9A-Za-z._+-]*)")
VERSION_ONLY_RE = re.compile(r"^v?(\d+\.\d+[0-9A-Za-z._+-]*)$")

# banner 里出现这些词, 直接把类别钉死(比端口更可信)
BANNER_CAT = [
    ("minio", "storage"), ("oss", "storage"), ("s3", "storage"),
    ("elasticsearch", "database"), ("mongodb", "database"),
    ("mysql", "database"), ("mariadb", "database"), ("postgres", "database"),
    ("redis", "database"), ("clickhouse", "database"),
    ("ssh-", "remote"), ("rdp", "remote"),
    ("smtp", "mail"), ("ftp", "file"),
]


# 常见产品名(banner 里出现即优先采用, 比正则猜得准)
KNOWN_PRODUCTS = [
    "OpenSSH", "nginx", "Tengine", "Apache-Coyote", "Microsoft-IIS",
    "MySQL", "MariaDB", "Redis", "PostgreSQL", "MongoDB", "Elasticsearch",
    "memcached", "ClickHouse", "MinIO", "ProFTPD", "vsFTPd", "Pure-FTPd",
    "Exim", "Postfix", "Sendmail", "lighttpd", "Caddy", "Tomcat",
    "WebLogic", "JBoss", "Jetty", "ZooKeeper", "RabbitMQ", "Docker",
]


def parse_product(service: str, banner: str) -> tuple[str, str]:
    """从 banner 里抽产品名和版本, 抽不到就用服务名兜底."""
    b = banner or ""
    m = PRODUCT_RE.search(b)
    version = m.group(2) if m else ""
    if not version:
        mv = VERSION_ONLY_RE.match(b.strip())
        if mv:
            version = mv.group(1)
    low = b.lower()
    for p in KNOWN_PRODUCTS:
        if p.lower() in low:
            return p, version
    if m:
        return m.group(1), version
    return (service or ""), version


def classify(service: str, port: int, banner: str = "") -> dict:
    """返回 {cat, cat_label, product, version, label}

    label 是给人看的一行, 例如 "nginx 1.24.0" / "MySQL 5.7.42"。
    注意: 这里只按端口/banner 粗判, Web 详细指纹由 webprobe 补。
    """
    svc = (service or "").strip().lower()
    b = (banner or "").lower()

    cat = SERVICE_CAT.get(svc)
    if not cat:
        for kw, c in BANNER_CAT:
            if kw in b:
                cat = c
                break
    if not cat:
        cat = PORT_CAT.get(int(port or 0), "other")

    product, version = parse_product(service, banner)
    if product and version:
        label = "%s %s" % (product, version)
    else:
        label = product or service or "未知服务"

    os_name, os_conf = osfprint.guess(service, banner)
    return {"cat": cat, "cat_label": CATS.get(cat, "其他服务"),
            "product": product, "version": version, "label": label,
            "os": os_name, "os_conf": os_conf}


def is_web_candidate(port: int, service: str, banner: str) -> bool:
    """这个端口值不值得发 HTTP 探测.

    除明显非 HTTP 的服务(ssh/mysql/redis...)外都试一下——
    非标端口跑 Web 是常态, 宁可多花几百毫秒也别漏。
    """
    svc = (service or "").lower()
    if svc in ("ssh", "mysql", "mariadb", "redis", "mongodb", "ftp",
               "smtp", "pop3", "imap", "telnet", "smb", "vnc", "rdp",
               "postgresql", "mssql", "oracle", "elasticsearch", "memcached"):
        return False
    if svc in ("http", "https"):
        return True
    return PORT_CAT.get(int(port or 0)) == "web" or not svc
