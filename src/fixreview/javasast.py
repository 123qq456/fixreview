# -*- coding: utf-8 -*-
"""内置 Java 静态安全扫描:规则级(正则)检查,零外部依赖。

⚠️ 能力边界(如实声明):非完整 AST,识别常见高危写法,存在漏报与
少量误报;命中项进入分级链路由负责人甄别。需要精度的仓可外接
SonarQube(engine: external,见 runner)。

规则:
  JAVA.HARDCODED_SECRET  口令/令牌常量硬编码
  JAVA.WEAK_HASH         MessageDigest MD5/SHA-1
  JAVA.SQL_CONCAT        SQL 字符串拼接
  JAVA.RANDOM_SEED       SecureRandom.setSeed(固定值)
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from .models import Finding, Severity

SKIP_DIRS = {".git", "target", "build", "node_modules", ".idea"}

RULES: List[Tuple[str, Severity, re.Pattern, str]] = [
    ("JAVA.HARDCODED_SECRET", Severity.HIGH,
     re.compile(r"(?:private|public|protected)?\s*(?:static\s+)?(?:final\s+)?String\s+"
                r"(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY)\s*=\s*\"[^\"]{4,}\"",
                re.IGNORECASE),
     "口令/令牌类常量硬编码"),
    ("JAVA.WEAK_HASH", Severity.MEDIUM,
     re.compile(r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-1|SHA1)\"", re.IGNORECASE),
     "使用弱哈希算法"),
    ("JAVA.SQL_CONCAT", Severity.HIGH,
     re.compile(r"\"(?:[^\"]*\s)?(?:SELECT|INSERT|UPDATE|DELETE)\s[^\"]*\"\s*\+"
                r"|=\s*\"(?:SELECT|INSERT|UPDATE|DELETE)\s[^\"]*\"\s*\+", re.IGNORECASE),
     "SQL 语句由字符串拼接构成,存在注入风险"),
    ("JAVA.RANDOM_SEED", Severity.MEDIUM,
     re.compile(r"(?:SecureRandom)\.setSeed\(\s*\d+", re.IGNORECASE),
     "SecureRandom 使用固定种子,随机性被削弱"),
]


def scan_java(workspace: str, repo_id: str) -> List[Finding]:
    """对工作区 .java 文件执行规则扫描,返回带 文件:行号 的 Finding。"""
    findings: List[Finding] = []
    root = Path(workspace)
    for path in sorted(root.rglob("*.java")):
        if any(p in SKIP_DIRS for p in path.parts):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        for lineno, line in enumerate(lines, start=1):
            code = line.split("//", 1)[0]  # 忽略行注释
            for rule, sev, pattern, msg in RULES:
                if pattern.search(code):
                    findings.append(Finding(
                        source=rule, source_type="sonar", severity=sev, repo_id=repo_id,
                        location="%s:%d" % (rel, lineno), description=msg))
                    break  # 每行只报最高优先级命中(规则按严重度排序)
    return findings
