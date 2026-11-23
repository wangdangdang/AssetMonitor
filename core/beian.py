# -*- coding: utf-8 -*-
"""ICP 备案资产查询

备案号由用户手填(从 beian.miit.gov.cn 查一次即可), 不再做第三方自动反查 ——
beianx.cn 这类聚合站经常挂/改版, 还拖慢流程, 不如自己填一次省心。

四条 FOFA 查询合并去重, 语法各有盲区, 必须叠加:
  1. icp="备案号"[含 -1~-9 后缀]        —— 精确到某个备案号下的全部网站
  2. icp_name="公司全称"                —— 覆盖该公司名下的**所有**备案号
  3. cert="公司全称"                    —— 证书内容模糊匹配, 捞没显示备案号的站
  4. cert.subject.org="证书组织名"       —— 精确匹配证书 subject 的 O 字段(单独配置)

只有备案号没有公司名也能查(走第 1 条); 只有公司名没有备案号也能查(走 2、3 条);
第 4 条由项目里的「证书组织名」独立驱动, 即使公司名和备案号都为空也能查。

去重按 (ip, port) —— 同一个域名在 FOFA 里会有多条 IP/端口记录,
所以"资产条数"永远大于"域名个数", 日志里两个数都报。
"""
from __future__ import annotations
import logging

from . import fofa

log = logging.getLogger("asset_monitor")


def collect_by_beian(company: str, icp_number: str,
                     email: str, key: str, cert_org: str = "") -> list[dict]:
    """按备案号 / 备案主体名 / 证书(模糊+精确) 四路查资产, 合并去重."""
    company = (company or "").strip()
    icp_number = (icp_number or "").strip()
    cert_org = (cert_org or "").strip()

    if not company and not icp_number and not cert_org:
        log.info("    未填公司名/备案号/证书组织名, 跳过备案查询")
        return []

    results: list[dict] = []
    seen: set[tuple] = set()

    def merge(rows: list[dict], tag: str):
        added = 0
        for r in rows:
            k = (r.get("ip") or "", int(r.get("port") or 0))
            if k in seen:
                continue
            seen.add(k)
            results.append(r)
            added += 1
        log.info("    %-30s 返回 %4d 条, 新增 %4d 条 (累计 %d)",
                 tag, len(rows), added, len(results))

    # 1) 备案号(带 -1~-9 后缀展开)
    if icp_number:
        try:
            merge(fofa.query_by_icp(icp_number, email, key),
                  "备案号 %s" % icp_number)
        except RuntimeError as e:
            log.warning("    %s", e)
    else:
        log.info("    未填备案号, 跳过 icp= 查询")

    if company:
        # 2) 备案主体名称: 不受"只给了一个备案号"的限制
        try:
            merge(fofa.query_by_company(company, email, key),
                  "备案主体 [%s]" % company)
        except RuntimeError as e:
            log.warning("    %s", e)

        # 3) 证书内容模糊匹配: 覆盖页面没显示备案号的站点
        try:
            merge(fofa.query_by_cert(company, email, key),
                  "证书组织 [%s]" % company)
        except RuntimeError as e:
            log.warning("    %s", e)

    # 4) 证书 subject 组织名精确匹配: 由项目「证书组织名」独立驱动,
    #    与公司名解耦(组织名未必等于公司全称), 也避免随多个公司名重复消耗配额
    if cert_org:
        try:
            merge(fofa.query_by_cert_org(cert_org, email, key),
                  "证书subject组织 [%s]" % cert_org)
        except RuntimeError as e:
            log.warning("    %s", e)

    domains = set()
    for r in results:
        for d in (r.get("domain") or "").split(","):
            d = d.strip()
            if d:
                domains.add(d)
    log.info("备案查询合计 %d 条资产, 涉及 %d 个域名"
             " (FOFA 只收录它爬到的存活资产, 与备案记录数不是同一口径)",
             len(results), len(domains))
    return results
