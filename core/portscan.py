# -*- coding: utf-8 -*-
"""端口扫描 + 服务/版本识别模块 (纯 Python asyncio, 不依赖 nmap)

原理:
  1. TCP connect 探测端口是否开放
  2. 开放的端口先读一段 banner (ssh/ftp/smtp 这类服务会主动打招呼)
  3. 没动静的端口发一个 HTTP 探测包, 从响应头里抠 Server 字段
  4. 综合端口号 + banner 给出服务名和版本猜测
"""
from __future__ import annotations
import asyncio
import logging
import re
import ssl
import sys

from . import asyncutil, resources

log = logging.getLogger("asset_monitor")

# 隐式 TLS 端口: 必须先做 TLS 握手, 服务端才会发 banner
# (smtps/imaps/pop3s/ldaps/lotus) —— 发现明文探针没用, 必须包一层 SSL
_TLS_CTX = ssl._create_unverified_context()
IMPLICIT_TLS_PORTS = {465, 636, 990, 993, 995}

# Windows 上一个探测至少占一个 socket 句柄, 并发设太高容易把进程句柄吃光
MAX_WIN_CONCURRENCY = 2000

# ---- 单次扫描的硬上限(防止误触"全端口 × 大网段"把机器跑死) ----
MAX_TARGETS = 256          # 单次最多扫多少个 IP
MAX_PROBES = 500_000       # 单次最多多少次探测

# 二次探测最多重试多少个无响应端口(避免全端口都被 DROP 时时间失控)
MAX_RETRY = 3000

# 端口 -> 主动探针(服务端不发 banner 时用它问出来)
SERVICE_PROBES = {
    6379: b"PING\r\n",                    # Redis        -> +PONG
    11211: b"stats\r\n",                  # Memcached    -> STAT ...
    25: b"EHLO probe.local\r\n",          # SMTP         -> 250-
    110: b"CAPA\r\n",                     # POP3         -> +OK / -ERR
    143: b"a1 CAPABILITY\r\n",            # IMAP         -> * CAPABILITY
    21: b"FEAT\r\n",                      # FTP          -> 211-
    3306: None,                           # MySQL 服务端主动发握手包, 无需探针
    5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",  # PostgreSQL SSLRequest
    27017: b"\x3a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
           b"\xd4\x07\x00\x00\x00\x00\x00\x00"  # MongoDB isMaster(简化)
           b"admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"
           b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00",
}

# 端口 -> 服务名(仅用于"没 banner 时的兜底猜测", 不代表精准识别)
PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 81: "http", 110: "pop3", 135: "msrpc", 139: "netbios",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 514: "syslog", 587: "smtp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana",
    5672: "rabbitmq", 5900: "vnc", 5984: "couchdb", 6379: "redis",
    7001: "weblogic", 8000: "http", 8009: "ajp", 8080: "http", 8081: "http",
    8443: "https", 8888: "http", 9000: "http", 9042: "cassandra",
    9090: "http", 9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch",
    11211: "memcached", 15672: "rabbitmq", 27017: "mongodb", 27018: "mongodb",
    50000: "sap", 50070: "hadoop",
}

# 常用端口表 (nmap top1000 里实际最常开放的端口, 共 1465 个, 覆盖 web/中间件/数据库/运维服务)
TOP1000_PORTS = [
    7, 9, 13, 19, 20, 21, 22, 23, 25, 26, 37, 49, 53, 67, 69, 70, 79, 80, 81,
    88, 102, 106, 109, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143, 144,
    161, 177, 199, 252, 280, 306, 311, 340, 366, 389, 416, 427, 443, 444, 445,
    458, 464, 465, 500, 512, 513, 514, 515, 524, 541, 543, 544, 548, 554, 563,
    587, 593, 616, 625, 631, 636, 646, 666, 687, 691, 700, 705, 711, 714, 720,
    722, 726, 749, 751, 754, 760, 774, 777, 780, 783, 787, 788, 790, 791, 792,
    793, 795, 799, 800, 801, 808, 809, 810, 814, 843, 873, 880, 888, 898, 900,
    901, 902, 903, 911, 912, 981, 987, 990, 992, 993, 995, 999, 1000, 1001,
    1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026, 1027,
    1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039,
    1040, 1041, 1042, 1043, 1044, 1045, 1048, 1049, 1050, 1053, 1054, 1056,
    1058, 1059, 1064, 1065, 1066, 1067, 1068, 1071, 1073, 1074, 1075, 1080,
    1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1090, 1093, 1094, 1096,
    1098, 1099, 1100, 1102, 1104, 1105, 1106, 1107, 1108, 1110, 1111, 1112,
    1113, 1114, 1117, 1119, 1121, 1122, 1123, 1124, 1126, 1130, 1131, 1137,
    1138, 1141, 1145, 1147, 1148, 1149, 1152, 1154, 1163, 1164, 1165, 1166,
    1169, 1174, 1175, 1183, 1185, 1186, 1187, 1192, 1194, 1198, 1199, 1201,
    1213, 1216, 1217, 1218, 1233, 1236, 1244, 1247, 1248, 1259, 1271, 1272,
    1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334, 1352,
    1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501, 1503, 1521, 1524,
    1533, 1556, 1580, 1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700,
    1717, 1718, 1719, 1720, 1721, 1723, 1755, 1761, 1782, 1783, 1801, 1805,
    1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947, 1971,
    1972, 1973, 1974, 1984, 1985, 1998, 1999, 2000, 2001, 2002, 2003, 2004,
    2005, 2006, 2007, 2008, 2009, 2010, 2012, 2013, 2020, 2021, 2022, 2030,
    2033, 2034, 2035, 2038, 2040, 2041, 2043, 2045, 2046, 2047, 2048, 2049,
    2065, 2068, 2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126,
    2135, 2144, 2160, 2161, 2170, 2179, 2190, 2191, 2196, 2200, 2222, 2251,
    2260, 2288, 2301, 2323, 2366, 2381, 2382, 2383, 2393, 2394, 2399, 2401,
    2492, 2500, 2501, 2522, 2525, 2557, 2601, 2602, 2604, 2605, 2607, 2608,
    2638, 2701, 2702, 2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875,
    2909, 2910, 2967, 2968, 2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011,
    3013, 3017, 3030, 3031, 3052, 3071, 3077, 3128, 3168, 3211, 3221, 3260,
    3261, 3268, 3269, 3283, 3300, 3301, 3306, 3322, 3323, 3324, 3325, 3333,
    3351, 3367, 3369, 3370, 3371, 3372, 3389, 3390, 3391, 3392, 3404, 3407,
    3410, 3411, 3412, 3413, 3423, 3424, 3425, 3456, 3460, 3462, 3500, 3531,
    3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801,
    3809, 3814, 3826, 3827, 3828, 3851, 3869, 3871, 3878, 3889, 3905, 3914,
    3918, 3920, 3945, 3971, 3986, 3995, 3998, 4000, 4001, 4002, 4003, 4004,
    4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242, 4279, 4321, 4343,
    4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998,
    5000, 5001, 5002, 5003, 5004, 5006, 5009, 5010, 5030, 5033, 5050, 5051,
    5054, 5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120, 5147, 5190, 5200,
    5214, 5221, 5222, 5225, 5226, 5269, 5280, 5298, 5353, 5405, 5414, 5432,
    5440, 5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5632, 5666, 5672,
    5678, 5679, 5718, 5730, 5800, 5801, 5802, 5810, 5811, 5815, 5822, 5825,
    5850, 5859, 5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906, 5907, 5910,
    5911, 5915, 5922, 5925, 5950, 5952, 5959, 5960, 5961, 5962, 5963, 5984,
    5985, 5986, 5987, 5988, 5989, 6000, 6001, 6002, 6003, 6004, 6005, 6006,
    6007, 6009, 6025, 6100, 6101, 6106, 6112, 6123, 6129, 6156, 6251, 6321,
    6346, 6389, 6502, 6510, 6543, 6544, 6558, 6566, 6580, 6646, 6666, 6667,
    6668, 6669, 6697, 6699, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000,
    7001, 7002, 7004, 7007, 7019, 7025, 7070, 7071, 7077, 7080, 7100, 7103,
    7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512, 7625, 7627, 7676, 7741,
    7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002,
    8007, 8008, 8009, 8010, 8011, 8014, 8015, 8016, 8018, 8020, 8022, 8023,
    8025, 8028, 8030, 8031, 8032, 8033, 8040, 8042, 8045, 8046, 8050, 8051,
    8052, 8053, 8054, 8055, 8056, 8057, 8058, 8059, 8060, 8061, 8062, 8063,
    8064, 8065, 8066, 8067, 8068, 8069, 8070, 8071, 8072, 8073, 8074, 8075,
    8076, 8077, 8078, 8079, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087,
    8088, 8089, 8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099,
    8100, 8101, 8102, 8103, 8104, 8105, 8106, 8107, 8108, 8109, 8110, 8111,
    8112, 8113, 8114, 8115, 8116, 8117, 8118, 8119, 8120, 8121, 8122, 8123,
    8124, 8125, 8126, 8127, 8128, 8129, 8130, 8131, 8132, 8133, 8134, 8135,
    8136, 8137, 8138, 8139, 8140, 8141, 8142, 8143, 8144, 8145, 8146, 8147,
    8148, 8149, 8150, 8151, 8152, 8153, 8154, 8155, 8156, 8157, 8158, 8159,
    8160, 8161, 8162, 8163, 8164, 8165, 8166, 8167, 8168, 8169, 8170, 8171,
    8172, 8173, 8174, 8175, 8176, 8177, 8178, 8179, 8180, 8181, 8182, 8183,
    8184, 8185, 8186, 8187, 8188, 8189, 8190, 8191, 8192, 8193, 8194, 8195,
    8196, 8197, 8198, 8199, 8200, 8222, 8254, 8280, 8281, 8300, 8333, 8383,
    8400, 8402, 8443, 8444, 8473, 8500, 8501, 8530, 8531, 8600, 8649, 8651,
    8652, 8654, 8701, 8800, 8812, 8873, 8888, 8899, 8990, 8991, 9000, 9001,
    9002, 9003, 9004, 9005, 9006, 9007, 9009, 9010, 9011, 9012, 9013, 9014,
    9015, 9016, 9017, 9018, 9019, 9020, 9021, 9022, 9023, 9024, 9025, 9026,
    9027, 9028, 9029, 9030, 9031, 9032, 9033, 9034, 9035, 9036, 9037, 9038,
    9039, 9040, 9041, 9042, 9043, 9044, 9045, 9046, 9047, 9048, 9049, 9050,
    9051, 9052, 9053, 9054, 9055, 9056, 9057, 9058, 9059, 9060, 9061, 9062,
    9063, 9064, 9065, 9066, 9067, 9068, 9069, 9070, 9071, 9072, 9073, 9074,
    9075, 9076, 9077, 9078, 9079, 9080, 9081, 9082, 9083, 9084, 9085, 9086,
    9087, 9088, 9089, 9090, 9091, 9092, 9093, 9094, 9095, 9096, 9097, 9098,
    9099, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 9108, 9109, 9110,
    9111, 9200, 9207, 9220, 9255, 9290, 9312, 9318, 9333, 9389, 9390, 9418,
    9443, 9444, 9485, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618,
    9666, 9877, 9878, 9898, 9900, 9917, 9929, 9943, 9944, 9968, 9998, 9999,
    10000, 10001, 10002, 10003, 10004, 10005, 10008, 10009, 10010, 10012,
    10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616, 10617, 10621,
    10626, 10628, 10778, 11110, 11111, 11211, 11460, 11615, 11967, 12000,
    12174, 12221, 12223, 12345, 12760, 13160, 13223, 13782, 13783, 14000,
    14238, 14441, 14442, 14534, 15000, 15002, 15003, 15004, 15660, 15742,
    16000, 16001, 16012, 16016, 16018, 16113, 16993, 16995, 17011, 17219,
    17220, 17221, 17459, 17500, 17600, 17700, 17877, 18040, 18101, 18102,
    18264, 18444, 18769, 18881, 19101, 19283, 19315, 19350, 19780, 19801,
    19842, 19846, 19888, 20000, 20005, 20031, 20221, 20222, 20655, 21000,
    21007, 21111, 21351, 21571, 21621, 21700, 21745, 21800, 21845, 21898,
    21900, 22000, 22222, 22305, 22335, 22490, 22555, 22699, 22800, 23023,
    23232, 23330, 23400, 23424, 23456, 23502, 23600, 23700, 23800, 23889,
    23943, 24007, 24008, 24009, 24444, 24800, 24816, 25000, 25003, 25280,
    25734, 25735, 26125, 26214, 27000, 27010, 27017, 27018, 27019, 27020,
    27353, 27355, 27356, 27715, 28201, 28240, 28784, 28889, 29000, 29664,
    29668, 30000, 30001, 30100, 30162, 30464, 30718, 30951, 31038, 31337,
    32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775, 32776, 32777,
    32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 32803, 32913,
    32931, 33000, 33281, 33354, 33899, 34170, 34249, 34443, 34952, 34962,
    35513, 36358, 36540, 36890, 36925, 37364, 37998, 38037, 38292, 38412,
    38757, 38800, 38945, 39056, 39263, 39384, 39413, 39534, 39686, 39714,
    39726, 40000, 40211, 40333, 40443, 40622, 40750, 40993, 41000, 41025,
    41230, 41414, 41441, 41443, 41523, 41870, 41967, 42002, 42042, 42188,
    42346, 42424, 42510, 42750, 42873, 43002, 43188, 43418, 43549, 43776,
    44000, 44334, 44442, 44443, 44445, 44501, 44600, 44713, 44818, 44867,
    44868, 45000, 45054, 45600, 45966, 46550, 46560, 46562, 47000, 47624,
    47630, 47808, 48000, 48080, 48123, 48480, 48556, 48619, 48780, 49152,
    49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49162,
    49163, 49164, 49165, 49166, 49167, 49168, 49169, 49170, 49171, 49172,
    49173, 49174, 49175, 49176, 49177, 49178, 49179, 49180, 49181, 49182,
    49183, 49184, 49185, 49186, 49187, 49188, 49189, 49190, 49191, 49192,
    49193, 49194, 49195, 49196, 49197, 49198, 49199, 49200, 49204, 49206,
    49208, 49210, 49212, 49215, 49216, 49218, 49220, 49221, 49224, 49232,
    49340, 49353, 49400, 49498, 49588, 49600, 49665, 50000, 50001, 50006,
    50010, 50013, 50020, 50030, 50050, 50060, 50065, 50090, 50100, 50123,
    50300, 50389, 50500, 50505, 50636, 50661, 50800, 51103, 51106, 51191,
    51493, 52673, 52822, 52848, 52869, 54045, 54321, 54328, 54423, 55000,
    55055, 55125, 55555, 55600, 56737, 56738, 57160, 57344, 57500, 57688,
    57797, 58080, 58176, 58446, 58522, 58770, 59207, 59410, 59545, 59596,
    60000, 60001, 60004, 60020, 60030, 60443, 60600, 60719, 60860, 61000,
    61001, 61099, 61532, 61613, 61616, 61800, 62287, 62400, 62475, 62677,
    62944, 63000, 63064, 63132, 63555, 63809, 63868, 63900, 63968, 64080,
    64275, 64310, 64349, 64513, 64577, 65000, 65001, 65024, 65129, 65389,
]


# 常见端口预设(比 top1000 小得多, 只想快速摸一遍用)
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 443, 445,
    465, 500, 513, 514, 587, 631, 636, 873, 993, 995, 1025, 1080, 1433,
    1521, 2049, 3306, 3389, 5432, 5900, 6379, 7001, 8080, 8081, 8443,
    8888, 9000, 9001, 9090, 9200, 9300, 11211, 27017,
]

# 预设名 -> 端口列表。full/all 为全端口(在 parse_ports 里按需生成, 避免常驻内存)
PORT_PRESETS = {
    "top1000": TOP1000_PORTS,
    "common": COMMON_PORTS,
}


def parse_ports(spec: str) -> list[int]:
    """解析端口配置, 支持预设与自定义混写(取并集):

      'top1000'              -> 预设 1465 个
      'common'               -> 常见端口 48 个
      '1-65535' / 'full'     -> 全端口
      '80,443,8080'          -> 自定义
      'top1000,8080,9000-9100'  -> top1000 ∪ 自定义(预设 + 额外指定)
      'common,3389,5900'     -> 常见端口 ∪ 自定义

    预设 token 不区分大小写; 空串/无法识别的 token 忽略。
    """
    spec = (spec or "").strip().lower()
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        # 预设 token
        if part in ("full", "all"):
            ports.update(range(1, 65536))
            continue
        if part in PORT_PRESETS:
            ports.update(PORT_PRESETS[part])
            continue
        # 端口范围 a-b
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                lo, hi = int(a), int(b)
                if 1 <= lo <= hi <= 65535:
                    ports.update(range(lo, hi + 1))
            except ValueError:
                pass
            continue
        # 单个端口
        try:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
        except ValueError:
            pass
    if not ports:
        # 空配置或全无效: 退回安全默认 top1000, 避免误扫全端口
        ports.update(TOP1000_PORTS)
    return sorted(ports)


async def _grab_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       ip: str, port: int, timeout: int) -> str:
    """在已建立的连接上做服务识别(主动+被动结合).

    顺序:
      1. 先被动读: ssh/smtp/pop3/imap/ftp/mysql 连接后服务端会先发 banner
      2. 没数据就按端口发**服务专属探针**(Redis PING / Memcached stats / SMTP EHLO ...)
      3. 再没数据就发 HTTP HEAD(非标端口跑 Web 是常态)
    """
    async def _read(wait: float) -> str:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=wait)
            return data.decode("utf-8", errors="ignore").strip()
        except Exception:
            return ""

    # 第一步: 被动等 banner
    banner = await _read(min(2.0, max(1.0, timeout)))
    if banner:
        return banner

    # 第二步: 服务专属探针
    probe = SERVICE_PROBES.get(port)
    if probe:
        try:
            writer.write(probe)
            await writer.drain()
            banner = await _read(min(2.0, max(1.0, timeout)))
            if banner:
                return banner
        except Exception:
            pass

    # 第三步: HTTP 探测
    try:
        writer.write(f"HEAD / HTTP/1.1\r\nHost: {ip}\r\n"
                     f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        return await _read(min(3.0, max(1.5, timeout)))
    except Exception:
        return ""


def _parse_http_server(raw: str) -> str:
    """从 HTTP 响应里抠 Server / X-Powered-By."""
    server, powered = "", ""
    for line in raw.splitlines():
        low = line.lower()
        if low.startswith("server:"):
            server = line.split(":", 1)[1].strip()
        elif low.startswith("x-powered-by:"):
            powered = line.split(":", 1)[1].strip()
    return " | ".join(x for x in (server, powered) if x)


def identify_service(port: int, banner: str) -> tuple[str, str]:
    """根据端口 + banner 猜 (服务名, 版本描述)."""
    b = (banner or "").strip()
    first_line = b.splitlines()[0].strip() if b else ""

    # banner 特征优先
    if first_line.startswith("SSH-"):
        return "ssh", first_line                      # 如 SSH-2.0-OpenSSH_8.9p1
    if b.startswith("HTTP/"):
        srv = _parse_http_server(b)
        proto = "https" if port == 443 or port == 8443 else "http"
        return proto, srv or first_line               # 如 nginx/1.24.0
    if first_line.startswith(("220 ",)) and "smtp" in b.lower() or port == 25:
        return "smtp", first_line
    if first_line.startswith("220 ") and port == 21:
        return "ftp", first_line                      # 如 220 vsftpd 3.0.3
    if first_line.startswith("+OK"):
        return "pop3", first_line
    if first_line.startswith(("-ERR ",)) or port == 6379:
        return "redis", first_line
    if "mysql" in b.lower() or b.startswith(("G\x00",)):
        return "mysql", first_line or "mysql"
    if first_line.startswith("MongoDB"):
        return "mongodb", first_line

    # 没有 banner 就按端口猜
    if b:
        return PORT_SERVICES.get(port, "unknown"), first_line[:100]
    return PORT_SERVICES.get(port, "unknown"), ""


async def probe_port(ip: str, port: int, sem: asyncio.Semaphore,
                     timeout: int) -> dict:
    """探测单个 IP:PORT, 返回带 state 的结果.

    state 三态(这是"精准"的关键):
      open     —— TCP 三次握手成功, 服务真实可达
      closed   —— 收到 RST(ConnectionRefused), 端口明确关闭
      filtered —— 超时/无响应, 可能被防火墙 DROP 或在链路中间被丢
    把 closed 和 filtered 混为一谈, 是多数扫描器"看着准其实糊"的根源。
    """
    async with sem:
        tls = int(port) in IMPLICIT_TLS_PORTS
        try:
            kw = {"ssl": _TLS_CTX} if tls else {}
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, **kw), timeout=timeout)
        except asyncio.TimeoutError:
            return {"ip": ip, "port": port, "state": "filtered"}
        except ConnectionRefusedError:
            return {"ip": ip, "port": port, "state": "closed"}
        except ssl.SSLError:
            # 端口通但 TLS 握手被拒: 服务不可确认, 按 filtered 记
            return {"ip": ip, "port": port, "state": "filtered"}
        except OSError as e:
            code = getattr(e, "winerror", None) or getattr(e, "errno", None)
            if code in (10061, 111, 61):        # ECONNREFUSED
                return {"ip": ip, "port": port, "state": "closed"}
            return {"ip": ip, "port": port, "state": "filtered"}
        except Exception:
            return {"ip": ip, "port": port, "state": "filtered"}

        try:
            banner = await _grab_banner(reader, writer, ip, port, timeout)
        except Exception:
            banner = ""
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        service, desc = identify_service(port, banner)
        silent = not banner
        log.debug("开放: %s:%d -> %s (%s)%s", ip, port, service, desc,
                  " [无应用层响应]" if silent else "")
        return {"ip": ip, "port": port, "state": "open", "silent": silent,
                "tls": tls, "service": service,
                "banner": desc or banner[:200]}


def scan_targets(targets: list[str], ports: list[int],
                 concurrency: int = 500, timeout: int = 3,
                 control=None, sink: list | None = None,
                 deep: bool = True, stats: dict | None = None) -> list[dict]:
    """主入口: 并发扫描目标列表 (IP 或可解析的域名).

    control: control.RunControl, 每批探测之间检查一次暂停/停止.
             暂停时原地等待, 恢复后从当前批次继续 —— 不会重扫已扫过的端口。
    sink   : 可选的外部列表, 每发现一个开放端口就实时追加进去, 停止时不丢数据。
    deep   : 对 filtered(无响应)的端口做二次探测(超时加倍), 排除偶发丢包。
    stats  : 可选字典, 回填 {"open":n, "closed":n, "filtered":n, "retried":n,
             "saved_by_retry":n} 供上层展示精准度。

    返回所有开放端口的资产列表.
    注意: Semaphore 必须在协程内部创建 —— Py3.8 在事件循环外创建会去拿
    get_event_loop(), 工作线程里没有 loop 会直接抛 RuntimeError。
    """
    # 并发/超时兜底: 前端允许填 0, 但 Semaphore(0) 会让所有协程永远等不到信号,
    # 扫描会静默卡死(没有任何报错, 只是不动了)。这里统一纠正成默认值。
    try:
        concurrency = int(concurrency or 0)
    except (TypeError, ValueError):
        concurrency = 0
    if concurrency < 1:
        log.warning("并发数为 %r, 已按默认 200 处理", concurrency)
        concurrency = 200
    try:
        timeout = int(timeout or 0)
    except (TypeError, ValueError):
        timeout = 0
    if timeout < 1:
        log.warning("超时时间为 %r 秒, 已按默认 3 秒处理", timeout)
        timeout = 3

    if sys.platform == "win32" and concurrency > MAX_WIN_CONCURRENCY:
        log.warning("Windows 上并发 %d 偏高, 自动降到 %d(避免句柄耗尽)",
                    concurrency, MAX_WIN_CONCURRENCY)
        concurrency = MAX_WIN_CONCURRENCY

    # ---- 上限保护: 必须先生成笛卡尔积之前做 ----
    # 曾经踩过的坑: 先 `pairs = [(t,p) for t in targets for p in ports]` 再判断上限,
    # 结果 1137 个 IP x 65535 端口 = 7451 万个 tuple(约 5 GB), 在 1 GB 的机器上
    # 直接 OOM 被内核杀掉, 上限判断根本没机会执行。现在改成先按乘法估算再截断。
    #
    # 上限不再是写死的常量, 而是按服务器当前内存/CPU 动态算(见 core/resources.py):
    # 探测预算 = 总内存的 50% - 固定开销, 保证平台不会把机器吃爆。
    targets = list(targets)
    n_ports = max(1, len(ports))
    max_targets, max_probes, detail = resources.probe_limits(n_ports, timeout)
    log.info("[规模] %s", resources.describe(detail))

    if len(targets) > max_targets:
        log.warning("目标 %d 个超过本次上限 %d, 只扫前 %d 个 "
                    "(收窄目标范围、改用 top1000 端口, 或分批跑)",
                    len(targets), max_targets, max_targets)
        targets = targets[:max_targets]

    if len(targets) * n_ports > max_probes:
        keep = max(1, max_probes // n_ports)
        log.warning("探测总量 %d 超上限 %d, 目标数从 %d 收到 %d "
                    "(建议改用 top1000 端口或分批)", len(targets) * n_ports,
                    max_probes, len(targets), keep)
        targets = targets[:keep]

    pairs = [(t, p) for t in targets for p in ports]

    async def run() -> list[dict]:
        sem = asyncio.Semaphore(concurrency)
        found: list[dict] = []
        filtered: list[tuple[str, int]] = []
        done = 0
        batch = 2000   # 分批 gather: 既省内存, 又让暂停响应控制在几秒内
        for i in range(0, len(pairs), batch):
            if control is not None:
                await control.acheckpoint()
            chunk = pairs[i:i + batch]
            for r in await asyncio.gather(
                    *[probe_port(t, p, sem, timeout) for t, p in chunk]):
                if r["state"] == "open":
                    found.append(r)
                    if sink is not None:
                        sink.append(r)
                elif r["state"] == "filtered":
                    filtered.append((r["ip"], r["port"]))
            done = min(i + batch, len(pairs))
            log.info("扫描进度: %d/%d, 开放 %d, 无响应 %d",
                     done, len(pairs), len(found), len(filtered))

        # ---- 二次探测: 排除偶发丢包/超时过短造成的假阴性/假 filtered ----
        saved = 0
        reclassified = 0      # 二次探测发现其实是"明确关闭", 从 filtered 里摘出来
        retried_n = 0
        if deep and filtered:
            retry = filtered[:MAX_RETRY]
            retried_n = len(retry)
            log.info("二次探测: %d 个端口无响应, 用 %.0f 秒超时重试",
                     len(retry), timeout * 2)
            rsem = asyncio.Semaphore(min(200, concurrency))
            got = await asyncio.gather(
                *[probe_port(ip, p, rsem, timeout * 2) for ip, p in retry])
            for r in got:
                if r["state"] == "open":
                    found.append(r)
                    saved += 1
                    if sink is not None:
                        sink.append(r)
                elif r["state"] == "closed":
                    reclassified += 1
            log.info("二次探测: 补回 %d 个开放端口, %d 个改判为明确关闭",
                     saved, reclassified)

        if stats is not None:
            still_filtered = len(filtered) - reclassified - saved
            silent_n = sum(1 for r in found if r.get("silent"))
            stats.update({
                "open": len(found) - silent_n,     # 握手+应用层都有响应: 确认服务
                "open_silent": silent_n,           # 只有 TCP 通, 应用层不说话
                "open_total": len(found),
                "filtered": max(0, still_filtered),
                "closed": len(pairs) - len(found) - max(0, still_filtered),
                "retried": retried_n,
                "saved_by_retry": saved,
                "reclassified": reclassified,
            })
        return found

    log.info("开始扫描 %d 个目标 x %d 个端口 = %d 次探测 (并发 %d)",
             len(targets), len(ports), len(pairs), concurrency)
    return asyncutil.run(run())
