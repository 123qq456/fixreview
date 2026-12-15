# -*- coding: utf-8 -*-
"""汇聚、去重、基线差分与分级(设计文档 §2.1 ⑤⑥、§3.3、§3.4)。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List, Set, Tuple

from .config import RepoConfig
from .models import Finding, Severity, Triage

# 规则可安全处理的代码问题(有对应确定性 recipe/脚本);按仓逐步扩充
SAFE_RULES = {
    "PY.YAML_LOAD",    # 内置规则:yaml.load → yaml.safe_load(recipe 见 recipes.py)
    "java:S2076",      # 外接 Sonar 规则(预留)
    "python:B506",
}


def assign_ids(findings: List[Finding], start: int = 1) -> None:
    """按严重度降序编号 R-0001…(报告一明细表 ID)。"""
    for i, f in enumerate(sorted(findings, key=lambda x: -x.severity.rank), start):
        f.finding_id = "R-%04d" % i


def dedupe(findings: Iterable[Finding]) -> List[Finding]:
    """以 仓库+规则/CVE+位置/依赖坐标 为键去重,同键保留严重度最高者。"""
    best: Dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.dedup_key)
        if cur is None or f.severity.rank > cur.severity.rank:
            best[f.dedup_key] = f
    return list(best.values())


def diff_baseline(findings: List[Finding], baseline_keys: Set[str]) -> None:
    """与上一交付基线差分:新增从严,存量另列;首次运行全部记存量(首测基线)。"""
    for f in findings:
        f.is_new = f.dedup_key not in baseline_keys


def severity_counts(findings: List[Finding]) -> Dict[str, Tuple[int, int]]:
    """返回 {严重度:(总数, 新增数)},固定含四个等级。"""
    out = {s.value: [0, 0] for s in Severity}
    for f in findings:
        out[f.severity.value][0] += 1
        if f.is_new:
            out[f.severity.value][1] += 1
    return {k: tuple(v) for k, v in out.items()}


def _major(version: str) -> str:
    m = __import__("re").match(r"\s*v?(\d+)", version or "")
    return m.group(1) if m else ""


def classify(finding: Finding, repo_cfg: RepoConfig) -> None:
    """问题分级(设计文档 §3.4):T1 自动修 / T2 方案修 / T0 记录。"""
    if finding.source_type == "trivy":
        if not finding.fixed_version:
            finding.triage, finding.triage_reason = Triage.T0, "无官方声明的修复版本"
            return
        if _major(finding.fixed_version) != _major(finding.dep_version):
            finding.triage, finding.triage_reason = Triage.T2, "修复版本跨 major,属大版本升级,出方案由负责人决策"
            return
        if not repo_cfg.testable:
            finding.triage, finding.triage_reason = Triage.T2, "仓库无测试,不自动修,仅出方案"
            return
        finding.triage, finding.triage_reason = Triage.T1, "同 major 补丁升级,走自动修复"
        return
    # 代码类问题(Sonar)
    if finding.source in SAFE_RULES and repo_cfg.testable:
        finding.triage, finding.triage_reason = Triage.T1, "规则可安全处理(确定性 recipe)"
        return
    finding.triage, finding.triage_reason = Triage.T0, "无对应确定性修复脚本,进存量治理"


# ── 基线存档(上一交付基线 = 上次锁定 commit 的归档报告) ─────────────────
class BaselineStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, repo_id: str) -> Path:
        return self.root / ("%s_keys.json" % repo_id)

    def load_keys(self, repo_id: str) -> Set[str]:
        p = self._path(repo_id)
        if not p.exists():
            return set()
        return set(json.loads(p.read_text(encoding="utf-8")))

    def save_keys(self, repo_id: str, findings: List[Finding]) -> None:
        self._path(repo_id).write_text(
            json.dumps(sorted(f.dedup_key for f in findings), ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
