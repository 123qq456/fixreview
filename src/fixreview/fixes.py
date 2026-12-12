# -*- coding: utf-8 -*-
"""修复执行器(设计文档 §3.4 T1):

- Java 依赖升级:OpenRewrite UpgradeDependencyVersion(生成命令,由 CI 执行);
- Python 依赖升级:确定性脚本改写 requirements.txt / pyproject.toml 版本约束;
- 修复分支 secfix/<问题ID> + PR/MR 交付命令;fix-bot 无合并权限(§3.6)。
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

REQUIREMENT_LINE = re.compile(r"^(\s*)([A-Za-z0-9_.\-\[\]]+)(\s*)([=~<>!]=|===|==|~=|>=|<=|>|<)?\s*([^\s#;]+)?(.*)$")


def _norm(name: str) -> str:
    return re.sub(r"[-_]+", "-", name.strip().lower())


def update_requirements_text(text: str, pkg: str, new_version: str) -> Tuple[str, bool]:
    """改写 requirements*.txt 中 pkg 的版本为 new_version,保留原有操作符风格。

    例:lib-a==2.1.0 → lib-a==2.1.7;lib-a>=2.0 → lib-a>=2.1.7。
    """
    changed = False
    out_lines = []
    for line in text.splitlines():
        m = REQUIREMENT_LINE.match(line)
        if m and _norm(m.group(2)) == _norm(pkg) and not line.strip().startswith("#"):
            indent, name, sp, op, _old, rest = m.groups()
            op = op or "=="
            new_line = "%s%s%s%s%s%s" % (indent, name, sp, op, new_version, rest)
            if new_line != line:
                changed = True
            out_lines.append(new_line)
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else ""), changed


PYPROJECT_DEP = re.compile(r"""^(\s*)(["']?)([A-Za-z0-9_.\-]+)(["']?)\s*=\s*(.+)$""")


def update_pyproject_text(text: str, pkg: str, new_version: str) -> Tuple[str, bool]:
    """改写 pyproject.toml 中 pkg 的版本约束。

    覆盖三种形态:
      [project].dependencies 列表:  "lib-a==2.1.0" / "lib-a>=2.0"
      poetry:                       lib-a = "2.1.0" / lib-a = "^2.1"
      poetry 带额外字段:             lib-a = {version = "2.1.0", extras = [...]}
    """
    changed = False
    lines = text.splitlines()
    for i, line in enumerate(lines):
        # 形态 1:dependencies 数组内的字符串项
        sm = re.match(r"^(\s*[\"\'])([A-Za-z0-9_.\-\[\]]+)([=~<>!]=|===|==|~=|>=|<=|>|<)?([^\s\"\'#;]+)([\"\'],?\s*)$", line)
        if sm and _norm(sm.group(2)) == _norm(pkg):
            op = sm.group(3) or "=="
            lines[i] = "%s%s%s%s%s" % (sm.group(1), sm.group(2), op, new_version, sm.group(5))
            changed = True
            continue
        # 形态 2/3:key = value
        km = PYPROJECT_DEP.match(line)
        if km and _norm(km.group(3)) == _norm(pkg):
            value = km.group(5).strip()
            if value.startswith("{"):
                nv = re.sub(r'(["\']?version["\']?\s*=\s*["\'])([^"\']+)(["\'])',
                            lambda m: m.group(1) + new_version + m.group(3), value, count=1)
            else:
                nv = '"%s"' % new_version
            lines[i] = "%s%s%s%s = %s" % (km.group(1), km.group(2), km.group(3), km.group(4), nv)
            changed = True
    return "\n".join(lines) + ("\n" if text.endswith("\n") else ""), changed


def apply_python_dependency_fix(workspace: str, pkg: str, new_version: str) -> List[str]:
    """在 workspace 内改写依赖清单,返回被修改的文件列表(幂等)。"""
    changed_files: List[str] = []
    root = Path(workspace)
    candidates = list(root.glob("requirements*.txt")) + [root / "pyproject.toml"]
    for path in candidates:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".txt":
            new_text, changed = update_requirements_text(text, pkg, new_version)
        else:
            new_text, changed = update_pyproject_text(text, pkg, new_version)
        if changed and new_text != text:
            path.write_text(new_text, encoding="utf-8")
            changed_files.append(str(path))
    return changed_files


def openrewrite_upgrade_command(group_id: str, artifact_id: str, new_version: str, settings_file: str = "") -> str:
    """生成 Maven + OpenRewrite UpgradeDependencyVersion 命令(目标版本锁定为官方修复版本)。"""
    s = " -s %s" % settings_file if settings_file else ""
    return (
        "mvn -U%s org.openrewrite.maven:rewrite-maven-plugin:run "
        "-Drewrite.activeRecipes=org.openrewrite.java.dependencies.UpgradeDependencyVersion "
        "-Drewrite.options=%s:%s:%s" % (s, group_id, artifact_id, new_version)
    )


def plan_fix(finding) -> Optional[dict]:
    """为 T1 依赖问题生成修复计划(命令或脚本动作),供编排器执行。"""
    if finding.source_type != "trivy" or not finding.fixed_version:
        return None
    if ":" in (finding.dep_name or ""):  # Maven 坐标 group:artifact
        group, _, artifact = finding.dep_name.partition(":")
        return {
            "tool": "openrewrite",
            "command": openrewrite_upgrade_command(group, artifact, finding.fixed_version),
            "target_version": finding.fixed_version,
        }
    return {
        "tool": "python-rewrite",
        "action": "update_dependency",
        "pkg": finding.dep_name,
        "target_version": finding.fixed_version,
    }


# ── 分支与 MR(fix-bot 仅分支推送 + 创建 MR,无合并权限) ─────────────────
def branch_name(issue_id: str) -> str:
    return "secfix/%s" % issue_id


def create_fix_branch(workspace: str, issue_id: str, base: str = "") -> str:
    """从交付分支切出修复分支 secfix/<问题ID>。"""
    name = branch_name(issue_id)
    if base:
        subprocess.run(["git", "checkout", base], cwd=workspace, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-B", name], cwd=workspace, check=True, capture_output=True)
    return name


def mr_create_command(remote: str, branch: str, title: str, description: str) -> str:
    """按远端类型生成 MR/PR 创建命令(在修复分支上执行;合并由负责人操作)。"""
    if "gitlab" in remote:
        return (
            'git push -o merge_request.create -o merge_request.title="%s" '
            '-o merge_request.description="%s" origin %s' % (title, description.replace('"', "'"), branch)
        )
    return 'gh pr create --title "%s" --body "%s" --base HEAD' % (title, description.replace('"', "'"))
