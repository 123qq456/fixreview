# -*- coding: utf-8 -*-
"""规则化代码修复(SAFE_RULES 确定性 recipe,设计文档 §3.4 T1②)。

原则:只收「机械变更、可独立复现」的规则;每条 recipe 必须有单测覆盖;
不满足确定性的一律不进白名单(T0 存量治理)。
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

# ── recipe:yaml.load → yaml.safe_load(python:B506 / Sonar python:S5068) ──
YAML_LOAD = re.compile(r"\byaml\.load\(")


def rewrite_yaml_safe_load(text: str) -> tuple:
    """逐行替换 yaml.load( → yaml.safe_load(,跳过注释行;返回 (新文本, 是否变更)。"""
    changed = False
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#") or "yaml.safe_load(" in line:
            out.append(line)
            continue
        if YAML_LOAD.search(line):
            out.append(YAML_LOAD.sub("yaml.safe_load(", line))
            changed = True
        else:
            out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else ""), changed


RECIPES = {
    "PY.YAML_LOAD": rewrite_yaml_safe_load,
    "python:B506": rewrite_yaml_safe_load,
    "python:S5068": rewrite_yaml_safe_load,
}


def apply_recipe(rule: str, workspace: str) -> List[str]:
    """对 workspace 全部 .py 应用确定性 recipe,返回被修改的文件。"""
    fn = RECIPES.get(rule)
    if fn is None:
        return []
    changed_files: List[str] = []
    for path in Path(workspace).rglob("*.py"):
        if any(part in {".git", ".venv", "venv", "node_modules", "build", "dist"} for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        new_text, changed = fn(text)
        if changed and new_text != text:
            path.write_text(new_text, encoding="utf-8")
            changed_files.append(str(path))
    return changed_files


def recipe_for(finding) -> Optional[str]:
    """Sonar 规则 → recipe 名(不在白名单返回 None)。"""
    if finding.source_type == "sonar" and finding.source in RECIPES:
        return finding.source
    return None
