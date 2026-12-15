# -*- coding: utf-8 -*-
"""部门价值度量(设计文档 §4):三项指标,数据全部来自问题库留存记录。

口径:不把「扫了多少次/多少漏洞」当价值;支撑指标(完整率、自动修复占比、
一次通过率、误报率)为内部改进用,不对上汇报。
"""
from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# 标准工时表(部门制定,设计文档 §4;可按实际调整后传入)
DEFAULT_STANDARD_HOURS = {
    "dep_upgrade": 1.5,     # 依赖升级 + 验证(小时/项)
    "code_fix": 0.5,        # 规则化代码修复
    "false_positive": 0.3,  # 误报甄别
}

FMT = "%Y-%m-%dT%H:%M:%S"


def _ts(rec_history, target_state):
    for h in rec_history:
        if h.get("to") == target_state:
            return h.get("ts", "")
    return ""


def compute_metrics(issues: Dict[str, dict], standard_hours: Dict[str, float] = None,
                    actual_manual_hours: float = 0.0, intercepted: int = 0) -> Dict[str, object]:
    """从问题库计算三项度量。

    - 交付节省人工 = Σ(标准工时 × 处理项数) − 实际人工投入
    - 高危修复时长 = 高危问题 first_detected → 修复已验证 的耗时(分已验证/待合并)
    - 发版前拦截 = 交付检查中被推动修复或阻断的高危项数(外部传入)
    """
    hours = dict(DEFAULT_STANDARD_HOURS, **(standard_hours or {}))
    handled_dep = handled_code = 0
    verified_durations: List[float] = []
    pending_durations: List[float] = []
    for rec in issues.values():
        state = rec.get("state", "")
        sev = rec.get("severity", "")
        triage = rec.get("triage", "T0")
        fixed = state in ("verified_pending_merge", "closed")
        if fixed and triage == "T1":
            if (rec.get("source") or "").startswith(("CVE", "GHSA")):
                handled_dep += 1
            else:
                handled_code += 1
        first = rec.get("first_detected", "")
        if sev in ("CRITICAL", "HIGH") and first:
            if state == "closed":
                ts = _ts(rec.get("history", []), "verified_pending_merge") or _ts(rec.get("history", []), "closed")
                d = _dur(first, ts)
                if d is not None:
                    verified_durations.append(d)
            elif state == "verified_pending_merge":
                d = _dur(first, rec.get("verified_at", ""))
                if d is None:
                    ts = _ts(rec.get("history", []), "verified_pending_merge")
                    d = _dur(first, ts)
                if d is not None:
                    pending_durations.append(d)
    saved = handled_dep * hours["dep_upgrade"] + handled_code * hours["code_fix"] - actual_manual_hours
    return {
        "交付节省人工(小时)": round(max(saved, 0.0), 1),
        "标准工时折算项数": {"依赖升级": handled_dep, "规则化代码修复": handled_code},
        "高危修复时长·已验证(小时均值)": _avg(verified_durations),
        "高危修复时长·待合并(小时均值)": _avg(pending_durations),
        "发版前拦截(高危项)": intercepted,
    }


def _dur(a: str, b: str):
    try:
        return (datetime.strptime(b, FMT) - datetime.strptime(a, FMT)).total_seconds() / 3600.0
    except Exception:
        return None


def _avg(xs: List[float]):
    return round(sum(xs) / len(xs), 1) if xs else 0.0


def export_metrics(issues: Dict[str, dict], out_csv: str | Path, **kw) -> dict:
    """计算并导出 CSV(一行一指标,供看板/月报直接引用)。"""
    metrics = compute_metrics(issues, **kw)
    out = Path(out_csv)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["度量", "值"])
        for k, v in metrics.items():
            writer.writerow([k, v if not isinstance(v, dict) else ";".join("%s=%s" % i for i in v.items())])
    return metrics
