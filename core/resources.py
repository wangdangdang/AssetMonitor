# -*- coding: utf-8 -*-
"""按服务器实际资源动态计算扫描规模上限

背景：早期上限是写死的常量(256 个 IP / 50 万次探测)。这在小机器上仍然可能
把内存吃爆——1137 个 IP × 65535 端口 = 7451 万次，仅生成任务列表就要 5 GB，
而服务器只有 1 GB，进程被内核直接杀死。

现在的策略：
  1. 探测任务可用的内存预算 = 总内存 × 50% − 固定开销(Python/SQLite/Web 服务)
  2. 按实测标定把预算换算成"可探测次数"（每万次约 1.2 MB，含协程与结果对象）
  3. 再用 CPU 核数给一个上限，避免小机器排队排到天荒地老
  4. 两个限制取较小值，最终换算成"本次最多扫多少个目标"

50% 这个比例是硬线：无论算出来多少，都不允许平台把机器吃掉一半以上。
systemd 那边还加了一层 MemoryMax 兜底（超了直接重启，不会拖垮整机）。
"""
from __future__ import annotations
import os
import sys

TOTAL_MEM_RATIO = 0.50      # 平台可用内存不超过总内存的 50%（硬线）
RESERVED_MB = 90            # 固定开销: Python 解释器 + SQLite + Web 线程 + 缓冲
MB_PER_10K_PROBES = 1.2     # 实测标定: 每 1 万次探测约 1.2 MB（猎聘 45 万次→约 45MB）

# 无 /proc/meminfo 时（Windows 开发机）的回退值
FALLBACK_TOTAL_MB = 1024
FALLBACK_MAX_TARGETS = 256
FALLBACK_MAX_PROBES = 500_000


def read_meminfo() -> tuple[int, int]:
    """返回 (总内存MB, 可用内存MB)。非 Linux 走回退值。"""
    if sys.platform != "linux":
        return FALLBACK_TOTAL_MB, FALLBACK_TOTAL_MB
    total = avail = 0
    try:
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1]) // 1024
                elif line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) // 1024
                if total and avail:
                    break
    except Exception:
        pass
    return total or FALLBACK_TOTAL_MB, avail or (total or FALLBACK_TOTAL_MB)


def cpu_count() -> int:
    try:
        return os.cpu_count() or 2
    except Exception:
        return 2


def probe_limits(n_ports: int, timeout: int = 3) -> tuple[int, int, dict]:
    """按当前内存/CPU 算本次扫描的上限。

    返回 (max_targets, max_probes, detail)
      max_targets: 本次最多扫多少个目标 IP
      max_probes : 本次最多多少次探测
      detail     : 计算依据，供日志展示
    """
    if sys.platform != "linux":
        return FALLBACK_MAX_TARGETS, FALLBACK_MAX_PROBES, {
            "mode": "fallback", "reason": "非 Linux，使用默认上限"}

    total, avail = read_meminfo()
    cpu = cpu_count()
    n_ports = max(1, int(n_ports))

    # 1) 内存维度：总内存的 50% 是硬线，再扣掉固定开销
    hard_cap_mb = total * TOTAL_MEM_RATIO
    budget_mb = max(80, hard_cap_mb - RESERVED_MB)
    probes_by_mem = int(budget_mb / MB_PER_10K_PROBES * 10_000)

    # 2) CPU 维度：按每核约 80 次/秒、最多跑 3 小时的吞吐估一个上限，
    #    防止 1 核机器算出"能扫 300 万次但要跑 10 小时"这种没意义的数字
    throughput = cpu * 80.0
    probes_by_cpu = int(throughput * 3 * 3600)

    max_probes = max(20_000, min(probes_by_mem, probes_by_cpu))
    max_targets = max(1, max_probes // n_ports)

    detail = {
        "mode": "auto",
        "total_mb": total, "avail_mb": avail,
        "cpu": cpu,
        "hard_cap_mb": int(hard_cap_mb),
        "budget_mb": int(budget_mb),
        "probes_by_mem": probes_by_mem,
        "probes_by_cpu": probes_by_cpu,
        "max_probes": max_probes,
        "max_targets": max_targets,
        "ports": n_ports,
    }
    return max_targets, max_probes, detail


def describe(detail: dict) -> str:
    if detail.get("mode") != "auto":
        return "上限: 默认值(非 Linux)"
    return ("内存 %dMB(可用 %d) → 预算 %dMB(总内存 %.0f%%) → 上限 %s 次探测"
            " / %d 个目标(× %d 端口); CPU %d 核" % (
                detail["total_mb"], detail["avail_mb"], detail["budget_mb"],
                TOTAL_MEM_RATIO * 100,
                format(detail["max_probes"], ","), detail["max_targets"],
                detail["ports"], detail["cpu"]))
