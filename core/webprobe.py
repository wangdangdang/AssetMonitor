# -*- coding: utf-8 -*-
"""Web 服务识别 + 存储桶提取 (纯标准库)

能力:
  1. HTTP/HTTPS 探测: 状态码、标题、Server、最终 URL、长度
  2. favicon mmh3 hash —— 可直接拿去 FOFA 用 icon_hash="xxx" 反查同源资产
  3. 指纹识别: 国内常见系统(Shiro/若依/帆软/致远/Nacos/宝塔...)
  4. 存储桶: 从页面/JS 里提取 OSS/COS/OBS/S3/七牛 域名, 并探测是否公开可列举
"""
from __future__ import annotations
import base64
import concurrent.futures as futures
import re
import ssl
import urllib.error
import urllib.request

from . import osfprint

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE
_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=_SSL_CTX))


# ==================== favicon hash ====================
def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 —— 和 FOFA 的 icon_hash 算法一致(带符号)."""
    c1, c2 = 0xcc9e2d51, 0x1b873593
    length = len(data)
    h1 = seed & 0xffffffff
    rounded = length & 0xfffffffc
    for i in range(0, rounded, 4):
        k1 = ((data[i] & 0xff) | ((data[i + 1] & 0xff) << 8)
              | ((data[i + 2] & 0xff) << 16) | (data[i + 3] << 24))
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xffffffff
        h1 = (h1 * 5 + 0xe6546b64) & 0xffffffff
    k1 = 0
    tail = length & 0x03
    if tail == 3:
        k1 = (data[rounded + 2] & 0xff) << 16
    if tail >= 2:
        k1 |= (data[rounded + 1] & 0xff) << 8
    if tail >= 1:
        k1 |= data[rounded] & 0xff
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
    h1 ^= length
    h1 ^= (h1 >> 16)
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= (h1 >> 13)
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    h1 ^= (h1 >> 16)
    return h1 - 0x100000000 if h1 > 0x7fffffff else h1


# ==================== 指纹规则 ====================
# (展示名, 关键词列表) —— 命中任一即算.
# 关键词必须有特异性, 不用 "login"/"admin" 这种通用词, 否则满屏误报.
KW_RULES = [
    # ---- 常见框架 / 组件 ----
    ("Shiro", ["rememberme=deleteme"]),
    ("Spring Boot", ["whitelabel error page", "spring boot"]),
    ("Swagger", ["swagger-ui", "swagger-resources"]),
    ("Druid", ["druid stat", "druid monitor"]),
    ("ThinkPHP", ["thinkphp"]),
    ("Laravel", ["laravel_session"]),
    ("Django", ["csrfmiddlewaretoken", "django"]),
    ("Flask", ["werkzeug"]),
    ("FastAPI", ["fastapi"]),
    ("Next.js", ["__next_data__"]),
    ("Nuxt", ["__nuxt"]),
    ("Vue", ["__vue__", "data-v-"]),
    ("jQuery", ["jquery"]),
    ("Bootstrap", ["bootstrap.min.css"]),
    ("Element UI", ["element-ui", "el-button"]),
    ("Ant Design", ["ant-design"]),
    ("ASP.NET", ["asp.net", "x-aspnet-version", "x-powered-by: asp.net"]),
    ("JSP", ["jsessionid"]),
    ("PHP", ["x-powered-by: php"]),

    # ---- 国内 OA / 协同 ----
    ("若依 RuoYi", ["ruoyi", "/prod-api/"]),
    ("泛微 e-cology", ["/wui/index.html", "ecology", "weaver"]),
    ("泛微 e-office", ["eoffice", "/eoffice10/"]),
    ("致远OA", ["/seeyon/", "seeyon"]),
    ("蓝凌 OA", ["landray", "蓝凌"]),
    ("通达 OA", ["/general/", "tdoa", "通达oa"]),
    ("金和 OA", ["jinher"]),
    ("华天动力 OA", ["htoa"]),
    ("禅道", ["zentao", "禅道"]),
    ("明道", ["mingdao"]),

    # ---- ERP / 财务 ----
    ("用友", ["/yyoa/", "yonyou", "nccloud"]),
    ("金蝶", ["apusic", "kingdee"]),
    ("浪潮", ["inspur"]),

    # ---- CMS / 建站 ----
    ("DedeCMS 织梦", ["dedecms", "/dede/", "power by dedecms"]),
    ("帝国 CMS", ["empirecms", "帝国cms"]),
    ("PHPCMS", ["phpcms"]),
    ("Discuz", ["discuz"]),
    ("SiteServer", ["siteserver"]),
    ("WordPress", ["wp-content", "wordpress"]),
    ("Drupal", ["drupal"]),
    ("Joomla", ["joomla"]),
    ("齐博 CMS", ["qibocms"]),

    # ---- 中间件 / 应用服务器 ----
    ("Tomcat", ["apache tomcat", "tomcat"]),
    ("WebLogic", ["weblogic"]),
    ("JBoss / WildFly", ["jboss", "wildfly"]),
    ("Jetty", ["jetty"]),
    ("Resin", ["resin"]),
    ("Nacos", ["nacos"]),
    ("Apollo 配置中心", ["apollo-portal", "apollo config"]),
    ("Consul", ["consul"]),
    ("Eureka", ["eureka"]),
    ("Dubbo Admin", ["dubbo-admin", "dubbo admin"]),

    # ---- 消息队列 ----
    ("RabbitMQ", ["rabbitmq"]),
    ("Kafka Manager", ["kafka manager", "kafka-manager", "cmak"]),
    ("RocketMQ Console", ["rocketmq-console", "rocketmq console"]),
    ("ActiveMQ", ["activemq"]),
    ("ZooKeeper", ["zookeeper"]),

    # ---- 监控 / 运维 ----
    ("Zabbix", ["zabbix"]),
    ("Grafana", ["grafana"]),
    ("Kibana", ["kibana"]),
    ("Prometheus", ["prometheus"]),
    ("SkyWalking", ["skywalking"]),
    ("Nightingale 夜莺", ["n9e", "nightingale"]),
    ("Nagios", ["nagios"]),
    ("Cacti", ["cacti"]),
    ("Open-Falcon", ["open-falcon"]),

    # ---- CI/CD / 代码托管 ----
    ("Jenkins", ["jenkins"]),
    ("GitLab", ["gitlab"]),
    ("Gitea", ["gitea"]),
    ("Gogs", ["gogs"]),
    ("Drone CI", ["drone ci", "drone-ci"]),
    ("ArgoCD", ["argocd"]),
    ("SonarQube", ["sonarqube"]),
    ("Nexus", ["nexus repository", "nexus3"]),
    ("Harbor", ["harbor"]),
    ("TeamCity", ["teamcity"]),

    # ---- 容器 / 编排 ----
    ("Rancher", ["rancher"]),
    ("K8s Dashboard", ["kubernetes dashboard"]),
    ("Portainer", ["portainer"]),
    ("Docker Registry", ["docker registry", "registry v2"]),

    # ---- 数据库管理台 ----
    ("phpMyAdmin", ["phpmyadmin"]),
    ("Adminer", ["adminer"]),
    ("Navicat", ["navicat"]),
    ("Redis Commander", ["redis commander"]),
    ("Elasticsearch", ["elasticsearch", "you know, for search"]),

    # ---- 存储 / 网盘 ----
    ("MinIO", ["minio"]),
    ("Nextcloud", ["nextcloud"]),
    ("OwnCloud", ["owncloud"]),
    ("Seafile", ["seafile"]),
    ("群晖 Synology", ["synology", "diskstation"]),
    ("TrueNAS", ["truenas", "freenas"]),

    # ---- 办公协作 ----
    ("Confluence", ["confluence"]),
    ("Jira", ["jira"]),
    ("OnlyOffice", ["onlyoffice"]),
    ("Wiki.js", ["wiki.js"]),

    # ---- 面板 / 主机管理 ----
    ("宝塔面板", ["bt-panel", "宝塔", "安全入口"]),
    ("1Panel", ["1panel"]),
    ("aaPanel", ["aapanel"]),
    ("cPanel", ["cpanel"]),
    ("Plesk", ["plesk"]),
    ("Webmin", ["webmin"]),
    ("Vesta 面板", ["vesta"]),

    # ---- 安全设备 / 网络设备 ----
    ("深信服", ["sangfor", "深信服"]),
    ("天融信", ["topsec"]),
    ("绿盟", ["nsfocus"]),
    ("奇安信", ["qianxin"]),
    ("Fortinet", ["fortinet", "fortigate"]),
    ("Palo Alto", ["palo alto", "panos"]),
    ("Cisco", ["cisco systems"]),
    ("H3C", ["h3c"]),
    ("华为设备", ["huawei technologies"]),
    ("MikroTik", ["mikrotik", "routeros"]),
    ("pfSense", ["pfsense"]),
    ("OpenVPN", ["openvpn"]),

    # ---- 物联网 / 摄像头 ----
    ("海康威视", ["hikvision", "dvrdvs", "/doc/page/login.asp"]),
    ("大华", ["dahua"]),

    # ---- 建站/托管标识 ----
    ("帆软", ["finereport", "/webreport/"]),
]


# ==================== WAF 规则 ====================
# (WAF 名称, 关键词) —— 出现在响应头 / 页面里即命中.
# 用途: 区分"真不存在"和"被 WAF 拦截", 报告里不能把拦截写成无此服务.
WAF_RULES = [
    ("阿里云盾", ["aliyundun", "errors.aliyun.com", "ali_waf", "waf.aliyun"]),
    ("腾讯云 WAF", ["tencentwaf", "waf.tencent", "tsec-waf"]),
    ("Cloudflare", ["cloudflare", "cf-ray"]),
    ("安全狗", ["safedog", "安全狗"]),
    ("云锁", ["yunsuo", "云锁"]),
    ("长亭雷池", ["safeline", "chaitin", "雷池"]),
    ("创宇盾", ["yunaq", "knownsec", "创宇"]),
    ("360 网站卫士", ["360wzws", "wangzhan.360", "360网站卫士"]),
    ("ModSecurity", ["mod_security", "modsecurity"]),
    ("F5 BIG-IP", ["bigip", "f5 networks", "tsws"]),
    ("Imperva", ["imperva", "incap_ses", "visid_incap"]),
    ("AWS WAF", ["awswaf", "aws-waf"]),
    ("Fortinet FortiWeb", ["fortiweb"]),
    ("宝塔 WAF", ["bt_waf", "btwaf"]),
    ("安恒", ["dbappsecurity", "安恒"]),
]

# 命中 WAF 且状态码是这些 -> 判定为"被拦截"
BLOCK_STATUS = (403, 406, 412, 418, 503)


def _decode(body: bytes) -> str:
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return body.decode(enc, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
    return body.decode("utf-8", errors="ignore")


TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _fingerprint(headers: dict, text: str) -> list[str]:
    blob = (text[:60000] + "\n" + "\n".join(
        "%s: %s" % (k, v) for k, v in headers.items())).lower()
    hit = []
    for name, kws in KW_RULES:
        for kw in kws:
            if kw in blob:
                hit.append(name)
                break
    return hit


def _detect_waf(headers: dict, text: str, status: int) -> tuple[str, bool]:
    """识别 WAF, 并判断这次是不是被拦了.

    报告里必须区分"真不存在"和"被 WAF 拦了" —— 后者说明防护生效,
    而不是没有这个服务, 两者结论完全相反。
    """
    blob = " ".join("%s %s" % (k, v) for k, v in headers.items()).lower()
    body = (text or "")[:8000].lower()
    for name, kws in WAF_RULES:
        for kw in kws:
            if kw in blob or kw in body:
                return name, int(status) in BLOCK_STATUS
    return "", False


def _fetch(url: str, timeout: int, max_bytes: int = 131072,
           host: str = "") -> dict | None:
    """GET 一个 URL(跟随跳转, 忽略证书). 返回 dict 或 None."""
    headers = {"User-Agent": UA, "Accept": "*/*"}
    if host:
        headers["Host"] = host
    req = urllib.request.Request(url, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes)
            return {"status": resp.status, "url": resp.geturl(),
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": body}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:
            body = b""
        return {"status": e.code, "url": url,
                "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                "body": body}
    except Exception:
        return None


def _favicon_hash(base: str, timeout: int) -> int | None:
    r = _fetch(base.rstrip("/") + "/favicon.ico", timeout, 65536)
    if r and r.get("body"):
        return mmh3_32(base64.b64encode(r["body"]))
    return None


def probe_one(ip: str, port: int, host: str = "",
              timeout: int = 6) -> dict | None:
    """探测一个端口的 Web 服务.

    连接默认走 IP、把域名放进 Host 头 —— 这样不依赖 DNS 解析,
    又能命中虚拟主机(同 IP 多站点). IP 完全不通时才回退成域名直连。

    400 协议回退: 服务器只收 HTTPS 时, 明文 HTTP 请求常被回 400(Bad Request,
    因为收到的是 TLS 握手字节). 这种情况不能就此认定"这是个 400 页面",
    要调转协议(http<->https)再试一次, 以能正常响应的那个协议为准.
    """
    first = "https" if int(port) in (443, 8443, 9443, 4433) else "http"
    schemes = [first] + [s for s in ("http", "https") if s != first]
    attempts = [(ip, host)]
    if host and host != ip:
        attempts.append((host, host))

    def build(conn_host: str, scheme: str, base: str, r: dict) -> dict:
        text = _decode(r["body"])
        title = ""
        m = TITLE_RE.search(text)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        waf, blocked = _detect_waf(r["headers"], text, r["status"])
        os_name, os_conf = osfprint.guess(
            "", "", r["headers"].get("server", ""), text)
        return {
            "ip": ip, "port": int(port), "host": host or ip,
            "url": r["url"] or base + "/", "scheme": scheme,
            "status": r["status"],
            "title": title,
            "server": r["headers"].get("server", ""),
            "ctype": r["headers"].get("content-type", ""),
            "length": len(r["body"]),
            "tech": _fingerprint(r["headers"], text),
            "favicon": _favicon_hash(base + "/", timeout),
            "waf": waf, "blocked": blocked,
            "os": os_name, "os_conf": os_conf,
            "body": text,
        }

    fallback = None      # 400 的结果: 两个协议都 400 时才退回它
    for conn_host, hdr in attempts:
        for scheme in schemes:
            base = "%s://%s:%s" % (scheme, conn_host, port)
            r = _fetch(base + "/", timeout, host=hdr)
            if not r:
                continue
            if r["status"] == 400:
                # 疑似协议用错: 先记下, 继续试另一个协议
                if fallback is None:
                    fallback = (conn_host, scheme, base, r)
                continue
            return build(conn_host, scheme, base, r)
    if fallback is not None:
        conn_host, scheme, base, r = fallback
        return build(conn_host, scheme, base, r)
    return None


def probe_web(targets: list[dict], timeout: int = 6,
              concurrency: int = 40) -> list[dict]:
    """批量探测. targets: [{ip, port, host?}] -> 有 Web 服务的结果列表."""
    results = []
    if not targets:
        return results

    def work(t):
        try:
            return probe_one(t["ip"], t["port"], t.get("host") or "", timeout)
        except Exception:
            return None

    with futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        for r in ex.map(work, targets):
            if r:
                results.append(r)
    return results


# ==================== 存储桶 ====================
BUCKET_RULES = [
    ("阿里云 OSS", re.compile(
        r"\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.oss-([a-z0-9-]+)\.aliyuncs\.com",
        re.I)),
    ("腾讯云 COS", re.compile(
        r"\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.cos\.([a-z0-9-]+)\.myqcloud\.com",
        re.I)),
    ("华为云 OBS", re.compile(
        r"\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.obs\.[a-z0-9-]+\.myhuaweicloud\.com",
        re.I)),
    ("AWS S3", re.compile(
        r"\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com",
        re.I)),
    ("七牛云", re.compile(
        r"\b([a-z0-9-]{2,63})\.(?:clouddn|qiniucdn|qnssl)\.com", re.I)),
]


def extract_buckets(text: str) -> dict:
    """从页面内容里提取存储桶域名 -> {域名: 厂商}."""
    found = {}
    if not text:
        return found
    for vendor, rx in BUCKET_RULES:
        for m in rx.finditer(text):
            found[m.group(0).lower()] = vendor
    return found


def probe_bucket(domain: str, timeout: int = 6) -> dict:
    """探测桶是否公开可列举(GET / 看返回 ListBucketResult)."""
    for scheme in ("https", "http"):
        r = _fetch("%s://%s/" % (scheme, domain), timeout, 4096)
        if not r:
            continue
        body = r["body"]
        status = r["status"]
        if b"<ListBucketResult" in body or b"<Contents>" in body:
            mode = "公开可列举"
            public = True
        elif status in (401, 403):
            mode = "存在但需授权"
            public = False
        elif status == 404:
            mode = "桶不存在"
            public = False
        elif status == 200:
            mode = "可直接访问"
            public = True
        else:
            mode = "HTTP %s" % status
            public = False
        return {"domain": domain, "status": status, "mode": mode,
                "public": public}
    return {"domain": domain, "status": 0, "mode": "不可达", "public": False}


def probe_buckets(domains, timeout: int = 6, concurrency: int = 20) -> list[dict]:
    domains = list(domains)
    if not domains:
        return []
    with futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        return [r for r in ex.map(lambda d: probe_bucket(d, timeout), domains) if r]
