# -*- coding: utf-8 -*-
"""复扫验证与报告二判据(设计文档 §3.5)。

判据固定、不可配置绕过:
  修复已验证       = 目标问题消失 ∧ 构建/测试通过 ∧ 无新增高风险
  修复已验证·待合并 = 同上,但修复 PR 未合入主分支
  未通过           = 任一判据不成立(保留失败原因,不粉饰)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Sequence

from .models import Finding, Verdict


@dataclass
class VerifyInput:
    target_keys: List[str]                      # 目标问题 dedup_key 列表
    before: Sequence[Finding]                   # 基线扫描结果
    after: Sequence[Finding]                    # 同口径复扫结果
    build_ok: bool
    tests_ok: bool
    merged: bool = False                        # 修复 PR 是否已合入


@dataclass
class VerifyResult:
    verdict: Verdict
    reasons: List[str] = field(default_factory=list)
    remaining: List[Finding] = field(default_factory=list)
    new_high: List[Finding] = field(default_factory=list)


def evaluate(v: VerifyInput) -> VerifyResult:
    after_keys = {f.dedup_key for f in v.after}
    before_keys = {f.dedup_key for f in v.before}
    target_set = set(v.target_keys)

    remaining = [f for f in v.after if f.dedup_key in target_set]
    new_findings = [f for f in v.after if f.dedup_key not in before_keys]
    new_high = [f for f in new_findings if f.severity.is_high_risk]

    reasons: List[str] = []
    if remaining:
        reasons.append("目标问题仍在:%s" % ", ".join(f.finding_id or f.source for f in remaining))
    if not v.build_ok:
        reasons.append("构建失败")
    if not v.tests_ok:
        reasons.append("测试未通过")
    if new_high:
        reasons.append(
            "新增高风险:%s" % ", ".join(f.finding_id or f.source for f in new_high)
        )

    passed = not remaining and v.build_ok and v.tests_ok and not new_high
    if passed:
        verdict = Verdict.VERIFIED if v.merged else Verdict.PENDING_MERGE
    else:
        verdict = Verdict.FAILED
    return VerifyResult(verdict=verdict, reasons=reasons, remaining=remaining, new_high=new_high)
