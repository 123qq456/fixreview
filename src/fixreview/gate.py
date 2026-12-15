# -*- coding: utf-8 -*-
"""交付门禁(设计文档 §1.2 G5/§3.3):只对「新增」从严;PARTIAL/FAILED 不放行。

用法:fixreview gate --archive run.json   → 退出码 0 放行 / 2 阻断(CI 卡点)。
"""
from __future__ import annotations

from typing import List, Tuple

from .models import Completeness, Finding, RunContext


def gate(ctx: RunContext, findings: List[Finding]) -> Tuple[bool, List[str]]:
    """交付门禁判定。

    规则(固定,不可配置绕过):
    - 完整度 FAILED → 阻断;
    - PARTIAL → 阻断(先修复扫描范围,不以受限结果放行);
    - 新增 CRITICAL/HIGH 未闭环(T1 未出修复分支 / T2 无负责人决策记录)→ 阻断;
    - 存量高危 → 放行但列出治理提示。
    """
    reasons: List[str] = []
    if ctx.completeness != Completeness.FULL:
        reasons.append("扫描完整度 %s(%s)——先补齐扫描范围,不以受限结果放行"
                       % (ctx.completeness.value, ";".join(ctx.missing_scopes) or "-"))
        return False, reasons
    new_high = [f for f in findings if f.is_new and f.severity.is_high_risk]
    if new_high:
        reasons.append("新增高危未闭环:%s" % ", ".join(
            "%s(%s)" % (f.finding_id or f.source, f.triage.value) for f in new_high))
    old_high = [f for f in findings if not f.is_new and f.severity.is_high_risk]
    if old_high:
        reasons.append("提示:存量高危 %d 项,按治理节奏推进(不阻断本次交付)" % len(old_high))
    return not new_high, reasons
