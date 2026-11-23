#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ICP 备案批量查询客户端（网站 / APP / 小程序）

说明：
  beian.miit.gov.cn 官方查询有滑块/点选验证码 + 签名 + 频率限制，裸 requests 基本查不动。
  本脚本不自己破解验证码，而是调用本地部署的 ICP_Query 服务（开源项目，内置验证码识别）：
      docker run -d -p 16181:16181 --name ymicp yiminger/ymicp
  或 Windows 下载 Release 里的 icpApi-rs.exe 直接运行。
  启动后访问 http://127.0.0.1:16181 确认服务活着，再用本脚本。

用法：
  python icp_client.py -f targets.txt                    # 默认查 web/app/mapp 三类
  python icp_client.py "某某科技有限公司" -t all
  python icp_client.py -f domains.txt -t web -o 备案结果.csv --delay 2

参数：
  -t/--type   web app mapp all（可多选，默认三类全查）
  -f/--file   每行一个查询词（域名 / 公司名 / App 名 / 小程序名）
  -o/--output 结果 CSV（默认 icp_result.csv）
  --json      同时导出完整原始 JSON
  --delay     每次请求间隔秒数（默认 1.5，别调太小）
  --pages     每个查询词最多翻几页（默认 10）
  --no-cache  忽略缓存重新查
"""

import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime

try:
    from urllib.request import Request, urlopen
    from urllib.parse import urlencode
    from urllib.error import URLError, HTTPError
except ImportError:
    # Python 2 兼容（不推荐）
    from urllib2 import Request, urlopen, URLError, HTTPError
    from urllib import urlencode

API_BASE = "http://127.0.0.1:16181"
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icp_cache.json")

TYPE_LABELS = {
    "web": "网站",
    "app": "APP",
    "mapp": "小程序",
}

# 统一输出列
FIELDS = [
    "查询词", "类型", "名称", "备案号/许可证号", "主办单位", "单位性质",
    "审核通过日期", "主体地址", "前置审批", "版本", "数据来源",
]

_retry_delays = [1, 2, 4, 8]


def log(msg):
    print("[%s] %s" % (datetime.now().strftime("%H:%M:%S"), msg))
    sys.stdout.flush()


def check_service():
    """先确认本地 ICP_Query 活着，避免白跑"""
    try:
        r = urlopen(Request(API_BASE + "/"), timeout=3)
        r.read(100)
        return True
    except Exception:
        return False


def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_cache(cache):
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=1)


def query_one(qtype, keyword, page_num, page_size, timeout):
    """调用本地 ICP_Query API，返回 dict；失败抛异常"""
    url = "%s/query/%s?%s" % (
        API_BASE, qtype,
        urlencode({"search": keyword, "pageNum": page_num, "pageSize": page_size}),
    )
    req = Request(url, headers={"User-Agent": "icp-client/1.0"})
    with urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
    data = json.loads(body)
    # 有些版本包了一层 {"code":0,"data":{...}}
    if isinstance(data, dict) and "data" in data and isinstance(data["data"], dict):
        data = data["data"]
    return data


def query_with_retry(qtype, keyword, page_num, page_size, timeout):
    last = None
    for attempt, wait in enumerate(_retry_delays):
        try:
            return query_one(qtype, keyword, page_num, page_size, timeout)
        except Exception as e:
            last = e
            if attempt < len(_retry_delays) - 1:
                log("  请求失败(%s)，%s 秒后重试 %d/3" % (e, wait, attempt + 1))
                time.sleep(wait)
    raise last


def normalize(keyword, qtype, item):
    """把三种类型返回的字段拍平成统一结构"""
    is_web = (qtype == "web")
    name = item.get("domain", "") if is_web else item.get("serviceName", "")
    # 备案号：网站的在 serviceLicence，主体的在 mainLicence
    licence = item.get("serviceLicence") or item.get("mainLicence") or ""
    return {
        "查询词": keyword,
        "类型": TYPE_LABELS.get(qtype, qtype),
        "名称": name,
        "备案号/许可证号": licence,
        "主办单位": item.get("unitName", ""),
        "单位性质": item.get("natureName", ""),
        "审核通过日期": item.get("updateRecordTime", ""),
        "主体地址": item.get("mainUnitAddress", ""),
        "前置审批": item.get("contentTypeName", ""),
        "版本": item.get("version", ""),
        "数据来源": "工信部备案系统(经 ICP_Query)",
    }


def extract_list(data):
    """兼容不同版本的返回结构"""
    if isinstance(data, list):
        return data, 1, 1
    if not isinstance(data, dict):
        return [], 1, 1
    for key in ("list", "records", "rows", "data", "result"):
        v = data.get(key)
        if isinstance(v, list):
            pages = data.get("pages") or data.get("lastPage") or 1
            try:
                pages = int(pages)
            except Exception:
                pages = 1
            return v, pages, int(data.get("total") or 0)
    return [], 1, 0


def main():
    ap = argparse.ArgumentParser(description="ICP 备案批量查询（网站/APP/小程序）")
    ap.add_argument("keyword", nargs="?", help="单个查询词")
    ap.add_argument("-f", "--file", help="查询词文件，每行一个")
    ap.add_argument("-t", "--type", nargs="+", default=["web", "app", "mapp"],
                    choices=["web", "app", "mapp", "all"])
    ap.add_argument("-o", "--output", default="icp_result.csv")
    ap.add_argument("--json", action="store_true", help="同时导出完整 JSON")
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("--pages", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()

    types = ["web", "app", "mapp"] if "all" in args.type else args.type

    # 读取查询词
    keywords = []
    if args.keyword:
        keywords.append(args.keyword.strip())
    if args.file:
        with open(args.file, "r", encoding="utf-8-sig") as f:
            keywords += [ln.strip() for ln in f if ln.strip()]
    if not keywords:
        ap.error("请给查询词：位置参数 或 -f 文件")

    if not check_service():
        log("错误：本地 16181 端口没有 ICP_Query 服务，请先启动：")
        log("  docker run -d -p 16181:16181 --name ymicp yiminger/ymicp")
        log("  或运行 icpApi-rs.exe")
        sys.exit(1)

    cache = {} if args.no_cache else load_cache()
    rows, raw_results = [], []
    errors = []
    for kw in keywords:
        for qtype in types:
            ckey = "%s|%s" % (qtype, kw)
            if ckey in cache:
                log("命中缓存 %s %s" % (qtype, kw))
                items = cache[ckey]
            else:
                log("查询 %s / %s ..." % (qtype, kw))
                items, first = [], True
                try:
                    data = query_with_retry(qtype, kw, 1, 20, args.timeout)
                    lst, pages, total = extract_list(data)
                    items.extend(lst)
                    pages = min(max(pages, 1), args.pages)
                    for p in range(2, pages + 1):
                        time.sleep(args.delay)
                        d = query_with_retry(qtype, kw, p, 20, args.timeout)
                        more, _, _ = extract_list(d)
                        if not more:
                            break
                        items.extend(more)
                    log("  -> %d 条" % len(items))
                    cache[ckey] = items
                    save_cache(cache)
                except Exception as e:
                    log("  !! 失败：%s" % e)
                    errors.append((qtype, kw, str(e)))
                    continue
                finally:
                    time.sleep(args.delay)

            for it in items:
                rows.append(normalize(kw, qtype, it))
                raw_results.append({"query": kw, "type": qtype, "raw": it})

    # 写出 CSV
    outdir = os.path.dirname(os.path.abspath(args.output))
    if outdir and not os.path.exists(outdir):
        os.makedirs(outdir)
    with open(args.output, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    log("已写入 %s（%d 行）" % (args.output, len(rows)))

    if args.json:
        jp = os.path.splitext(args.output)[0] + ".json"
        with open(jp, "w", encoding="utf-8") as f:
            json.dump(raw_results, f, ensure_ascii=False, indent=1)
        log("已写入 %s" % jp)

    if errors:
        log("失败 %d 项：" % len(errors))
        for qtype, kw, err in errors:
            log("  %s %s -> %s" % (qtype, kw, err))


if __name__ == "__main__":
    main()
