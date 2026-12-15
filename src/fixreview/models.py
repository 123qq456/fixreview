# -*- coding: utf-8 -*-
"""核心数据模型:严重度、扫描完整度、分级、结论与问题(Finding)。"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @classmethod
    def parse(cls, value: str) -> "Severity":
        value = (value or "").strip().upper()
        if value in ("BLOCKER",):
            return cls.CRITICAL
        if value in ("CRITICAL",):
            return cls.HIGH  # SonarQube CRITICAL 对齐报告口径 HIGH
        if value in ("MAJOR", "MODERATE"):
            return cls.MEDIUM
        return {"HIGH": cls.HIGH, "MEDIUM": cls.MEDIUM, "LOW": cls.LOW}.get(value, cls.LOW)

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]

    @property
    def is_high_risk(self) -> bool:
        return self in (Severity.CRITICAL, Severity.HIGH)


class Completeness(str, Enum):
    """扫描完整度三态(设计文档 §3.2):PARTIAL/FAILED 绝不呈现为零风险。"""

    FULL = "FULL"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class Triage(str, Enum):
    T1 = "T1"  # 自动修
    T2 = "T2"  # 方案修
    T0 = "T0"  # 记录


class Verdict(str, Enum):
    VERIFIED = "修复已验证"
    PENDING_MERGE = "修复已验证 · 待合并"
    FAILED = "未通过"


class State(str, Enum):
    """问题库生命周期状态机(设计文档 §3.7)。"""

    OPEN = "open"
    CLASSIFIED = "classified"
    FIX_PR = "fix_pr"
    VERIFIED_PENDING_MERGE = "verified_pending_merge"
    CLOSED = "closed"
    FIX_FAILED = "fix_failed"
    OWNER_ACTION = "owner_action"


@dataclass
class Finding:
    """一条扫描问题:代码问题(Sonar)或组件漏洞(Trivy)。"""

    source: str                 # 规则 ID(如 java:S2076)或 CVE 编号
    source_type: str            # sonar | trivy
    severity: Severity
    repo_id: str = ""
    location: str = ""          # 文件:行,或依赖坐标(组件名 版本)
    dep_name: str = ""          # 依赖类问题的组件名
    dep_version: str = ""
    fixed_version: str = ""     # 官方声明的修复版本(可为空)
    direct: Optional[bool] = None   # 直接依赖 True / 传递依赖 False
    dep_path: tuple = ()        # 依赖路径(根 → 问题组件)
    description: str = ""
    reference: str = ""         # PrimaryURL / 规则链接
    # 汇聚与分级阶段回填
    finding_id: str = ""
    is_new: Optional[bool] = None
    triage: Triage = Triage.T0
    triage_reason: str = ""

    @property
    def dedup_key(self) -> str:
        # 设计文档 §3.7:仓库 + 规则/CVE + 位置/依赖坐标
        loc = self.location or ("%s %s" % (self.dep_name, self.dep_version)).strip()
        return "%s|%s|%s" % (self.repo_id, self.source, loc)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["triage"] = self.triage.value
        d["dep_path"] = list(self.dep_path)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d["severity"] = Severity(d["severity"])
        d["triage"] = Triage(d.get("triage", "T0"))
        d["dep_path"] = tuple(d.get("dep_path") or [])
        return cls(**d)


@dataclass
class RunContext:
    """一次运行的环境与完整度上下文,绑定 commit SHA(设计文档 §3.1)。"""

    repo_id: str
    language: str
    sha: str
    branch: str = ""
    started_at: str = ""
    completeness: Completeness = Completeness.FULL
    missing_scopes: list = field(default_factory=list)   # PARTIAL 时缺失范围明细
    partial_reasons: list = field(default_factory=list)
    fingerprint: dict = field(default_factory=dict)      # 环境指纹:工具版本/profile/漏洞库 digest

    def note_partial(self, scope: str, reason: str) -> None:
        self.completeness = Completeness.PARTIAL
        if scope not in self.missing_scopes:
            self.missing_scopes.append(scope)
        self.partial_reasons.append(reason)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["completeness"] = self.completeness.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "RunContext":
        d = dict(d)
        d["completeness"] = Completeness(d.get("completeness", "FULL"))
        return cls(**d)
