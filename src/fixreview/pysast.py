# -*- coding: utf-8 -*-
"""内置 Python 静态安全扫描:标准库 ast 实现,零外部依赖。

规则(确定性、可复现;误报宁可进 T0 由负责人甄别,不做激进改写):
  PY.SHELL_TRUE        subprocess 系列调用 shell=True(命令注入面)
  PY.YAML_LOAD         yaml.load 未指定安全 Loader
  PY.HARDCODED_SECRET  口令/令牌类变量硬编码赋值
  PY.EVAL              eval / exec 动态执行
  PY.PICKLE_LOAD       pickle.loads 反序列化
  PY.VERIFY_FALSE      requests verify=False 关闭证书校验
  PY.WEAK_HASH         md5/sha1 弱哈希
  PY.SQL_CONCAT        SQL 语句字符串拼接/格式化
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import List

from .models import Finding, Severity

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "build", "dist", ".tox", "tests", "test"}

SECRET_NAMES = {"password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "access_key", "private_key"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, repo_id: str, findings: List[Finding]):
        self.path, self.repo_id, self.findings = path, repo_id, findings

    def _add(self, rule: str, node, sev: Severity, msg: str):
        self.findings.append(Finding(
            source=rule, source_type="sonar", severity=sev, repo_id=self.repo_id,
            location="%s:%d" % (self.path, getattr(node, "lineno", 0)), description=msg))

    # ── PY.SHELL_TRUE ──
    def visit_Call(self, node):
        name = ""
        func = node.func
        if isinstance(func, ast.Attribute):
            name = func.attr
            if isinstance(func.value, ast.Name):
                name = "%s.%s" % (func.value.id, func.attr)
        elif isinstance(func, ast.Name):
            name = func.id
        bare = name.split(".")[-1]
        if bare in SUBPROCESS_FUNCS or name == "subprocess":
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add("PY.SHELL_TRUE", node, Severity.HIGH, "%s(...) 使用 shell=True,存在命令注入面" % name)
        if name in ("yaml.load",) or bare == "load" and name.startswith("yaml"):
            has_safe_loader = any(
                (kw.arg in ("Loader", "load") and "Safe" in _const_str(kw.value)) for kw in node.keywords)
            if not has_safe_loader:
                self._add("PY.YAML_LOAD", node, Severity.HIGH, "yaml.load 未指定 SafeLoader,可被构造恶意对象")
        if name in ("eval", "exec"):
            self._add("PY.EVAL", node, Severity.MEDIUM, "使用 %s 动态执行代码" % name)
        if name == "pickle.loads" or (bare == "loads" and name.startswith("pickle")):
            self._add("PY.PICKLE_LOAD", node, Severity.MEDIUM, "pickle 反序列化不可信数据可致代码执行")
        if name in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.request",
                    "requests.head", "requests.patch", "session.request", "session.get", "session.post"):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add("PY.VERIFY_FALSE", node, Severity.HIGH, "%s 关闭了 TLS 证书校验(verify=False)" % name)
        if name in ("hashlib.new",) or name in ("hashlib.md5", "hashlib.sha1"):
            arg = _const_str(node.args[0]) if node.args else ""
            if name == "hashlib.new" and arg.lower() in ("md5", "sha1", "sha-1") or name in ("hashlib.md5", "hashlib.sha1"):
                self._add("PY.WEAK_HASH", node, Severity.MEDIUM, "使用弱哈希 %s" % (arg or name.split(".")[-1]))
        # ── PY.SQL_CONCAT:.execute(sql) 且 sql 由拼接/格式化得到 ──
        if bare == "execute" and node.args:
            sql = node.args[0]
            if isinstance(sql, (ast.BinOp, ast.JoinedStr)) and _looks_like_sql(sql):
                self._add("PY.SQL_CONCAT", node, Severity.HIGH, "SQL 语句由字符串拼接/内插构成,存在注入风险")
        self.generic_visit(node)

    # ── PY.HARDCODED_SECRET / PY.SQL_CONCAT(赋值形态) ──
    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.lower() in SECRET_NAMES:
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value:
                    self._add("PY.HARDCODED_SECRET", node, Severity.HIGH,
                              "变量 %s 被硬编码为字符串字面量" % target.id)
            if (isinstance(target, ast.Name) and "SQL" in target.id.upper()
                    and isinstance(node.value, (ast.BinOp, ast.JoinedStr)) and _looks_like_sql(node.value)):
                self._add("PY.SQL_CONCAT", node, Severity.HIGH,
                          "SQL 语句(%s)由字符串拼接/内插构成,存在注入风险" % target.id)
        self.generic_visit(node)


def _const_str(node) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _looks_like_sql(node) -> bool:
    text = ""
    if isinstance(node, ast.BinOp):
        text = _const_str(node.left) + _const_str(node.right)
    elif isinstance(node, ast.JoinedStr):
        text = "".join(_const_str(v) for v in node.values)
    return any(k in text.upper() for k in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE "))


def scan_python(workspace: str, repo_id: str) -> List[Finding]:
    """对工作区全部 .py 执行内置规则扫描(跳过测试与虚拟环境目录)。"""
    findings: List[Finding] = []
    root = Path(workspace)
    for path in sorted(root.rglob("*.py")):
        if any(p in SKIP_DIRS for p in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = path.relative_to(root)
        _Visitor(str(rel), repo_id, findings).visit(tree)
    return findings
