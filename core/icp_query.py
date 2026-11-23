# -*- coding: utf-8 -*-
"""工信部 ICP 备案查询(自包含, 不依赖 Docker / 外部服务 / 大模型)

直接请求工信部政务服务平台的查询接口, 自己过滑块验证码:
  auth(form) -> token(缓存5分钟) -> getCheckImagePoint -> 算缺口偏移
  -> checkImage -> sign -> queryByCondition(带斜杠 + token/uuid/sign)

依赖: requests + Pillow (必需); numpy 可选, 没装会自动走纯 Pillow 降级算法。
不用 Docker / 不用 ONNX / 不用任何外部服务, 964MB 内存的小机器可直接跑。
服务器部署: pip install requests Pillow   (numpy 装了更快, 不装也能用)

滑块识别是纯像素算法(下采样+高频色+连通块), 不用 ONNX / ddddocr。

对外主接口:
  query(keyword, qtype="web", kind="company", max_pages=20, progress=None) -> dict
    keyword  : 查询词(公司名 / 备案号 / 域名)
    qtype    : web=网站 app=APP mapp=小程序 kapp=快应用
    kind     : company=按主体名 bcno=按备案号 domain=按域名
    progress : 可选回调 cb(done, total, msg)

返回: {"ok":bool, "rows":[{...}], "total":int, "pages":int, "error":str}
"""
from __future__ import annotations
import base64
import hashlib
import io
import json
import logging
import random
import threading
import time
import uuid
import warnings

import requests

warnings.filterwarnings("ignore")
try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

log = logging.getLogger("asset_monitor")

try:
    from PIL import Image
    _HAS_PIL = True
except Exception as _e:  # pragma: no cover
    _HAS_PIL = False
    log.warning("ICP 滑块识别缺少 Pillow: %s", _e)
try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    np = None
    _HAS_NUMPY = False
    log.warning("未装 numpy, 滑块识别将走纯 Pillow 降级算法(稍慢但可用)")

BASE = "https://hlwicpfwc.miit.gov.cn/icpproject_query/api"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/101.0.4951.41 Safari/537.36 Edg/101.0.1210.32")

# serviceType: 网站=1 APP=6 小程序=7 快应用=8
QTYPE_SERVICE = {"web": 1, "app": 6, "mapp": 7, "kapp": 8}
QTYPE_LABEL = {"web": "网站", "app": "APP", "mapp": "小程序", "kapp": "快应用"}
KIND_LABEL = {"company": "公司名", "bcno": "备案号", "domain": "域名"}

# 查询接口: 必须带斜杠! 不带会被创宇盾 403
URL_QUERY = BASE + "/icpAbbreviateInfo/queryByCondition/"
URL_AUTH = BASE + "/auth"
URL_IMG = BASE + "/image/getCheckImagePoint"
URL_CHECK = BASE + "/image/checkImage"
URL_DETAIL = BASE + "/icpAbbreviateInfo/queryDetailByAppAndMiniId"

# token 缓存(进程内, 有效期 5 分钟, 提前 30 秒刷新)
_TOK_LOCK = threading.Lock()
_TOK = {"value": "", "expire": 0.0}


def _base_headers() -> dict:
    return {
        "User-Agent": UA,
        "Origin": "https://beian.miit.gov.cn",
        "Referer": "https://beian.miit.gov.cn/",
        "Accept": "application/json, text/plain, */*",
        "Cookie": "__jsluid_s=" + uuid.uuid4().hex,
    }


def _post(url, payload, headers, form=False, timeout=25, session=None):
    """统一 POST。form=True 时发表单(auth), 否则发 JSON body。"""
    s = session or requests
    h = dict(headers)
    if form:
        return s.post(url, data=payload, headers=h, verify=False, timeout=timeout)
    h["Content-Type"] = "application/json"
    if not isinstance(payload, str):
        payload = json.dumps(payload, ensure_ascii=False)
    return s.post(url, data=payload.encode("utf-8"), headers=h,
                  verify=False, timeout=timeout)


def get_token(force: bool = False) -> str:
    """获取/复用 token。authKey = md5('testtest' + 毫秒时间戳), form 提交。"""
    now = time.time()
    with _TOK_LOCK:
        if not force and _TOK["value"] and now < _TOK["expire"] - 30:
            return _TOK["value"]
    ts = round(time.time() * 1000)
    ak = hashlib.md5(("testtest" + str(ts)).encode("utf-8")).hexdigest()
    r = _post(URL_AUTH, {"authKey": ak, "timeStamp": ts},
              _base_headers(), form=True)
    j = r.json()
    if not j.get("success") or "params" not in j:
        raise RuntimeError("auth 失败: %s" % str(j.get("msg") or j)[:120])
    token = j["params"]["bussiness"]
    expire_ms = int(j["params"].get("expire") or 300000)
    with _TOK_LOCK:
        _TOK["value"] = token
        _TOK["expire"] = now + expire_ms / 1000.0
    return token


def _match_slider_pil_only(small_b64: str, big_b64: str) -> tuple[bool, object]:
    """无 numpy 时的降级实现: 纯 Pillow 找缺口。逻辑与 numpy 版一致, 只是慢一些。"""
    from collections import Counter
    sw, sh = Image.open(io.BytesIO(base64.b64decode(small_b64))).size
    big = Image.open(io.BytesIO(base64.b64decode(big_b64))).convert("RGB")
    big = big.resize((big.width // 2, big.height // 2))
    w, h = big.size
    min_side = max(1, int(min(sw, sh) * 0.25))
    skip_left = sw // 8  # 下采样后的坐标
    # 量化 + 统计高频色
    quant = {}
    px = big.load()
    counter = Counter()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            c = (r & ~3, g & ~3, b & ~3)
            quant[(x, y)] = c
            counter[c] += 1
    top = [c for c, _ in counter.most_common(3)]
    best_area, best_x = 0, 0
    for color in top:
        # 每列自下而上的连续同色高度
        col_run = [0] * w
        for y in range(h):
            for x in range(w):
                col_run[x] = col_run[x] + 1 if quant.get((x, y)) == color else 0
            if y < min_side:
                continue
            x = skip_left
            while x < w:
                if col_run[x] < min_side:
                    x += 1
                    continue
                start = x
                while x < w and col_run[x] >= min_side:
                    x += 1
                run_w = x - start
                run_h = col_run[start]
                if run_h > 0:
                    ratio = run_w / run_h
                    area = run_w * run_h
                    if 0.7 < ratio < 1.4 and area > best_area:
                        best_area, best_x = area, start
        if best_area >= (min_side * min_side * 3) // 2:
            break
    if best_area == 0:
        return False, "未找到缺口"
    return True, best_x * 2


def match_slider_offset(small_b64: str, big_b64: str) -> tuple[bool, object]:
    """在大图上定位滑块缺口, 返回 (是否找到, x偏移)。纯 numpy+PIL 像素算法。"""
    if not _HAS_PIL:
        return False, "缺少 Pillow (pip install Pillow)"
    if not _HAS_NUMPY:
        return _match_slider_pil_only(small_b64, big_b64)
    try:
        sw, sh = Image.open(io.BytesIO(base64.b64decode(small_b64))).size
        big = np.asarray(Image.open(io.BytesIO(base64.b64decode(big_b64))).convert("RGB"))
        resized = big[::2, ::2]              # 下采样 2x 提速
        h, w = resized.shape[:2]
        min_side = max(1, int(min(sw, sh) * 0.25))
        skip_left = sw // 4
        good_enough = (min_side * min_side * 3) // 2
        q = (resized.astype(np.int32) & ~3)   # 量化去噪
        color_id = q[:, :, 0] + q[:, :, 1] * 256 + q[:, :, 2] * 65536
        uniq, counts = np.unique(color_id.ravel(), return_counts=True)
        top = np.argpartition(counts, max(-3, -len(counts)))[-3:]
        best_area, best_x = 0, 0
        col_run = np.empty((h, w), dtype=np.int32)
        for idx in top:
            mask = color_id == uniq[idx]
            col_run[0] = mask[0]
            for y in range(1, h):
                col_run[y] = (col_run[y - 1] + 1) * mask[y]
            for y in range(min_side, h):
                row = col_run[y]
                x = skip_left
                while x < w:
                    if row[x] < min_side:
                        x += 1
                        continue
                    start = x
                    while x < w and row[x] >= min_side:
                        x += 1
                    run_w = x - start
                    run_h = int(row[start])
                    if run_h > 0:
                        ratio = run_w / run_h
                        area = run_w * run_h
                        if 0.7 < ratio < 1.4 and area > best_area:
                            best_area, best_x = area, start
                            if best_area >= good_enough:
                                return True, best_x * 2
        if best_area == 0:
            return False, "未找到缺口"
        return True, best_x * 2
    except Exception as e:
        return False, "滑块识别异常: %s" % e


def get_sign(session=None, retries: int = 4) -> tuple:
    """过一次滑块, 返回 (token, uuid, sign)。失败会重试并强制刷新 token。"""
    last = ""
    for attempt in range(retries):
        try:
            token = get_token(force=(attempt > 0))
            h = _base_headers()
            h["token"] = token
            cid = "point-" + str(uuid.uuid4())
            r = _post(URL_IMG, {"clientUid": cid}, h, session=session)
            params = (r.json() or {}).get("params") or {}
            puuid = params.get("uuid")
            if not puuid:
                last = "验证码响应无 uuid: %s" % r.text[:100]
                log.warning("    %s", last)
                time.sleep(0.6)
                continue
            ok, off = match_slider_offset(params.get("smallImage", ""),
                                          params.get("bigImage", ""))
            if not ok:
                last = "滑块识别失败: %s" % off
                time.sleep(0.4)
                continue
            h2 = dict(h)
            r2 = _post(URL_CHECK, {"key": puuid, "value": str(off)}, h2, session=session)
            cj = r2.json() or {}
            if not cj.get("success") or "params" not in cj:
                last = "checkImage 失败: %s" % str(cj.get("msg") or cj)[:100]
                time.sleep(0.5)
                continue
            return token, puuid, cj["params"]
        except Exception as e:
            last = "过验证码异常: %s" % e
            log.warning("    %s", last)
            time.sleep(0.6)
    raise RuntimeError(last or "无法获取验证码 sign")


def enrich_details(raw_rows: list, qtype: str, headers: dict,
                   session=None, delay: float = 0.25) -> list:
    """APP/小程序/快应用: 列表里 serviceName 常为空, 用 dataId 查详情补全名称。
    详情接口复用同一组 token/uuid/sign, 逐个查(限速), 失败则保留原始记录。"""
    if qtype == "web" or not raw_rows:
        return raw_rows
    out = []
    for r in raw_rows:
        if not isinstance(r, dict):
            out.append(r)
            continue
        # 列表里已经有名称就跳过详情请求, 省配额
        if str(r.get("serviceName") or "").strip():
            out.append(r)
            continue
        did = r.get("dataId")
        if not did:
            out.append(r)
            continue
        try:
            d = _post(URL_DETAIL, {"dataId": did, "serviceType": QTYPE_SERVICE[qtype]},
                      headers, session=session)
            j = d.json() or {}
            if j.get("success") and isinstance(j.get("params"), dict):
                merged = dict(r)
                for k, v in (j["params"] or {}).items():
                    if v not in (None, "", 0) or k == "serviceName":
                        merged[k] = v
                out.append(merged)
            else:
                out.append(r)
        except Exception:
            out.append(r)
        time.sleep(delay)
    return out


def normalize_rows(raw_rows: list, qtype: str) -> list:
    """把接口记录拍平成统一字段(兼容网站/APP/小程序差异)。"""
    out = []
    is_web = (qtype == "web")
    for r in raw_rows:
        if not isinstance(r, dict):
            continue
        name = str(r.get("domain") or "").strip() if is_web else str(r.get("serviceName") or "").strip()
        main_lic = str(r.get("mainLicence") or "").strip()
        svc_lic = str(r.get("serviceLicence") or "").strip()
        unit = str(r.get("unitName") or "").strip()
        out.append({
            "名称": name,
            "备案号": svc_lic or main_lic,
            "主体备案号": main_lic,
            "主办单位": unit,
            "单位性质": str(r.get("natureName") or "").strip(),
            "审核日期": str(r.get("updateRecordTime") or "").strip(),
            "主体地址": str(r.get("mainUnitAddress") or "").strip(),
            "前置审批": str(r.get("contentTypeName") or "").strip(),
            "版本": str(r.get("version") or "").strip(),
            "类型": QTYPE_LABEL.get(qtype, qtype),
        })
    return out


def query(keyword: str, qtype: str = "web", kind: str = "company",
          max_pages: int = 20, page_size: int = 26, delay: float = 1.2,
          progress=None) -> dict:
    """查询备案。keyword 按 kind 解释: 公司名 / 备案号 / 域名。

    qtype: web | app | mapp | kapp
    kind : company(unitName) | bcno(mainLicence) | domain(domain)
    """
    if not keyword or not keyword.strip():
        return {"ok": False, "rows": [], "total": 0, "pages": 0, "error": "查询词为空"}
    if qtype not in QTYPE_SERVICE:
        return {"ok": False, "rows": [], "total": 0, "pages": 0, "error": "资产类型不支持"}
    if kind not in KIND_LABEL:
        kind = "company"
    keyword = keyword.strip()
    # 实测: 工信部 queryByCondition 只认 unitName 一个查询字段,
    # 域名/备案号/公司名都是塞进 unitName 由服务端智能匹配,
    # 用 domainName/mainLicence 等字段会直接 success=false。
    field = "unitName"

    def emit(done, total, msg):
        if progress:
            try:
                progress(done, total, msg)
            except Exception:
                pass

    rows, total, pages = [], 0, 0
    page = 1
    s = requests.Session()  # 复用连接, 减少被 WAF 盯上的概率
    try:
        while page <= max_pages:
            emit(len(rows), total or 0, "正在过滑块验证码(第 %d 页)…" % page)
            token, puuid, sign = get_sign(session=s)
            h = _base_headers()
            h.update({"token": token, "uuid": puuid, "sign": sign})

            info = {
                "pageNum": page,
                "pageSize": page_size,
                "serviceType": QTYPE_SERVICE[qtype],
                field: keyword,   # 三种 kind 都走 unitName
            }

            r = _post(URL_QUERY, info, h, session=s)
            txt = r.text or ""
            if not txt.lstrip().startswith("{"):
                emit(len(rows), total, "接口返回非JSON(可能被拦截), 重试中…")
                time.sleep(1.5)
                # 强制换 token 再来一次本页
                continue
            j = json.loads(txt)
            params = j.get("params") or {}
            if not j.get("success"):
                emit(len(rows), total, "查询失败: %s" % str(j.get("msg"))[:80])
                break
            if page == 1:
                total = int(params.get("total") or 0)
                pages = min(int(params.get("pages") or 1), max_pages)
            batch = params.get("list") or []
            if qtype != "web" and batch:
                emit(len(rows), total, "补全 APP/小程序名称…")
                batch = enrich_details(batch, qtype, h, session=s)
            rows.extend(normalize_rows(batch, qtype))
            emit(len(rows), total, "已获取 %d / %d 条" % (len(rows), total))
            if page >= pages or not batch:
                break
            page += 1
            time.sleep(delay)
        return {"ok": True, "rows": rows, "total": total, "pages": pages, "error": ""}
    except Exception as e:
        log.exception("ICP 查询异常")
        return {"ok": False, "rows": rows, "total": total, "pages": pages, "error": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass


if __name__ == "__main__":
    import sys
    kw = sys.argv[1] if len(sys.argv) > 1 else "深圳市腾讯计算机系统有限公司"
    qt = sys.argv[2] if len(sys.argv) > 2 else "web"
    kd = sys.argv[3] if len(sys.argv) > 3 else "company"
    res = query(kw, qt, kd, max_pages=1,
                progress=lambda d, t, m: print("  [%d/%d] %s" % (d, t, m)))
    print("\nok=%s total=%s rows=%d error=%s" %
          (res["ok"], res["total"], len(res["rows"]), res["error"]))
    for row in res["rows"][:5]:
        print("  ", row)
