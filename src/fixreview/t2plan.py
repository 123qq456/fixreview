# -*- coding: utf-8 -*-
"""T2 方案生成(设计文档 §3.4):智能体出方案,负责人决策后人工执行。

方案四要素固定:风险解释、改动清单、验证步骤、回滚方式。
可选接入内网模型网关做风险解释增强(modelgw,只传非源码事实字段)。
"""
from __future__ import annotations

from typing import List

from .config import RepoConfig
from .models import Finding


def generate_t2_plan(findings: List[Finding], repo: RepoConfig, use_model: bool = False) -> str:
    """为一个组件/主题的一组 T2 问题生成修复方案(Markdown)。"""
    if not findings:
        return ""
    head = findings[0]
    title = head.dep_name or head.source
    lines: List[str] = []
    lines.append("# T2 修复方案 · %s @ %s" % (title, repo.id))
    lines.append("")
    lines.append("## 1. 风险解释")
    lines.append("- 涉及问题:%s" % ", ".join(sorted({f.source for f in findings})))
    lines.append("- 严重度:最高 %s;影响面:%s" % (
        max(f.severity.value for f in findings), head.location or "见明细"))
    if head.source_type == "trivy":
        lines.append("- 现版本 %s → 官方修复版本 %s%s" % (
            head.dep_version or "?", head.fixed_version or "未声明",
            "(跨 major,属大版本升级)" if head.fixed_version and _major(head.fixed_version) != _major(head.dep_version) else ""))
        if head.dep_path:
            lines.append("- 依赖路径:%s(%s)" % ("→".join(head.dep_path), "直接依赖" if head.direct else "传递依赖"))
    if head.reference:
        lines.append("- 参考:%s" % head.reference)
    lines.append("")
    lines.append("## 2. 改动清单(负责人确认后执行)")
    if head.source_type == "trivy" and head.dep_name:
        lines.append("- [%s] 依赖 `%s` 版本收敛至 `%s`(先在父 POM/公共组件统一,再各仓跟进)" % (
            "Maven" if ":" in head.dep_name else "PyPI", head.dep_name, head.fixed_version or "待定"))
        lines.append("- 排查其他仓对同一组件的版本声明,避免互相覆盖(P0 依赖顺序图)")
    else:
        lines.append("- 代码整改:`%s`(%s)" % (head.source, head.location))
    lines.append("")
    lines.append("## 3. 验证步骤")
    lines.append("1. 修复分支 CI:构建成功 + 既有测试通过")
    lines.append("2. 同口径复扫(同规则/同漏洞库快照)→ 报告二「修复已验证」")
    lines.append("3. 负责人审查 diff 后合并;状态回写问题库")
    lines.append("")
    lines.append("## 4. 回滚方式")
    lines.append("- 未合并:直接废弃 `secfix/%s` 分支" % head.source)
    lines.append("- 已合并:`git revert <merge commit>`,问题库状态回退 owner_action")
    lines.append("")
    if use_model:
        from . import modelgw

        facts = {k: getattr(head, k) for k in ("source", "severity", "dep_name", "dep_version",
                                               "fixed_version", "description", "location")}
        extra = modelgw.explain("用三句话向仓库负责人解释该风险为何需要升级处理。", facts)
        if extra:
            lines.append("## 附:模型解释(仅供参考,事实以扫描器/构建/测试为准)")
            lines.append(extra.strip())
            lines.append("")
    return "\n".join(lines)


def _major(v: str) -> str:
    import re
    m = re.match(r"\s*v?(\d+)", v or "")
    return m.group(1) if m else ""
