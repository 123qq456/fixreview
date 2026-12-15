# -*- coding: utf-8 -*-
"""报告渲染:报告一(基线风险与整改清单)、报告二(修复前后对比)。

骨架对齐设计文档附录 B;扫描不完整时顶部如实标注,PARTIAL/FAILED
绝不呈现为「零风险」或通过态(§3.2 硬规则)。
"""
from __future__ import annotations

import html
import re
from pathlib import Path
from typing import List, Optional, Sequence

from .aggregate import severity_counts
from .models import Finding, RunContext, Verdict
from .verify import VerifyResult

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def fingerprint_line(ctx: RunContext) -> str:
    fp = ctx.fingerprint or {}
    parts = [
        "SonarQube %s" % fp.get("sonar_version", "?"),
        "profile %s" % fp.get("quality_profile", "?"),
        "Trivy %s" % fp.get("trivy_version", "?"),
        "漏洞库 %s" % fp.get("trivy_db_digest", "?"),
    ]
    return "环境指纹:" + " · ".join(parts) + " · 时间 %s" % (ctx.started_at or "?")


def render_report_one(ctx: RunContext, findings: List[Finding]) -> str:
    lines: List[str] = []
    lines.append("# 基线风险与整改清单 · %s @ %s" % (ctx.repo_id, ctx.sha[:12]))
    if ctx.completeness.value == "FULL":
        lines.append("扫描完整度:FULL")
    elif ctx.completeness.value == "PARTIAL":
        missing = ";".join(ctx.missing_scopes) or "部分扫描器未成功"
        lines.append("**扫描不完整:PARTIAL(缺失:%s)**" % missing)
        lines.append("")
        lines.append("> 风险数只能表述为「已发现 N 项(范围受限)」,不得视为零风险。")
    else:
        lines.append("**扫描完整度:FAILED —— 本次无可信结果,本报告仅为失败记录**")
    lines.append(fingerprint_line(ctx))
    counts = severity_counts(findings)
    overview = " · ".join("%s %d(新增 %d / 存量 %d)" % (s, counts[s][0], counts[s][1], counts[s][0] - counts[s][1])
                          for s in SEV_ORDER if counts[s][0])
    lines.append("总览:" + (overview or "未发现问题(以完整度口径解读)"))
    lines.append("")
    lines.append("| ID | 来源 | 严重度 | 位置 | 依赖路径 | 分级 | 状态 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for f in sorted(findings, key=lambda x: -x.severity.rank):
        dep = "直接依赖" if f.direct else ("传递依赖 %s" % "→".join(f.dep_path) if f.dep_path else "传递依赖")
        if f.source_type != "trivy":
            dep = "—"
        state = "待修复" if f.triage.value == "T1" else ("方案待决策" if f.triage.value == "T2" else "记录")
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            f.finding_id, f.source, f.severity.value, f.location or "-", dep, f.triage.value, state))
    if ctx.completeness.value in ("PARTIAL", "FAILED") and ctx.missing_scopes:
        lines.append("")
        lines.append("## 缺失范围与补救建议")
        for scope, reason in zip(ctx.missing_scopes, ctx.partial_reasons or ["-"] * len(ctx.missing_scopes)):
            lines.append("- %s:%s(建议修复后重扫补齐)" % (scope, reason))
    lines.append("")
    return "\n".join(lines)


def render_report_two(
    ctx: RunContext, fix_sha: str, target_desc: str, result: VerifyResult,
    ci_link: str = "", pr_link: str = "", artifact_urls: Sequence[str] = (),
    suppressions: Sequence[str] = (), db_digest_changed: bool = False,
) -> str:
    lines: List[str] = []
    lines.append("# 修复前后对比 · %s @ %s" % (ctx.repo_id, fix_sha[:12]))
    lines.append("基线 %s vs 修复分支 %s(同规则 / 同漏洞库快照)" % (ctx.sha[:12], fix_sha[:12]))
    lines.append("目标问题:%s → %s" % (target_desc, "已消失" if not result.remaining else "仍存在"))
    lines.append("构建/测试:%s(%s)" % ("通过" if "构建失败" not in result.reasons and "测试未通过" not in result.reasons else "未通过", ci_link or "CI 链接待补"))
    lines.append("新增风险:%s" % ("无" if not result.new_high else ", ".join(f.source for f in result.new_high)))
    if artifact_urls:
        lines.append("制品下载:" + ";".join(artifact_urls))
    # ── 反粉饰约束(§3.5):抑制与漏洞库变化必须显式公示,不混入修复对比 ──
    if suppressions:
        lines.append("")
        lines.append("## 抑制清单变更(suppression,需负责人审批)")
        for s in suppressions:
            lines.append("- %s" % s)
    if db_digest_changed:
        lines.append("")
        lines.append("## 漏洞库版本变化")
        lines.append("本次复扫漏洞库快照与基线不一致,新检出单独归入本段,**不计入修复对比**;如需严格对比,请固定同一快照后重扫。")
    if result.verdict == Verdict.PENDING_MERGE:
        lines.append("结论:**修复已验证 · 待合并**(%s,审批人:【负责人】)" % (pr_link or "PR 链接待补"))
    elif result.verdict == Verdict.VERIFIED:
        lines.append("结论:**修复已验证**(已合并)")
    else:
        lines.append("结论:**未通过** —— %s" %(";".join(result.reasons) if result.reasons else "未知原因"))
    lines.append("")
    return "\n".join(lines)


# ── 轻量 Markdown → HTML(无第三方依赖) ────────────────────────────────
def md_to_html(md_text: str, title: str = "fixreview report") -> str:
    lines = md_text.splitlines()
    out = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>%s</title><style>"
           "body{font-family:'Microsoft YaHei',sans-serif;margin:32px auto;max-width:960px;color:#182030;line-height:1.6}"
           "h1{color:#0A1628}h2{color:#0A1628;border-bottom:2px solid #1B6B7A;padding-bottom:4px}"
           "table{border-collapse:collapse;width:100%;font-size:14px}"
           "th{background:#1B6B7A;color:#fff;padding:6px 10px;text-align:left}"
           "td{border-bottom:1px solid #C8DDE2;padding:6px 10px}"
           "blockquote{border-left:4px solid #1B6B7A;background:#EDF3F5;margin:8px 0;padding:8px 14px}"
           "</style></head><body>"]
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("| ") and i + 1 < len(lines) and set(lines[i + 1].replace("|", "").replace(" ", "")) <= {"-", ":"} and "-" in lines[i + 1]:
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows.append(cells)
                i += 1
            header, body = rows[0], rows[2:]
            out.append("<table><tr>" + "".join("<th>%s</th>" % _inline(c) for c in header) + "</tr>")
            for r in body:
                out.append("<tr>" + "".join("<td>%s</td>" % _inline(c) for c in r) + "</tr>")
            out.append("</table>")
            continue
        if line.startswith("# "):
            out.append("<h1>%s</h1>" % _inline(line[2:]))
        elif line.startswith("## "):
            out.append("<h2>%s</h2>" % _inline(line[3:]))
        elif line.startswith("> "):
            out.append("<blockquote>%s</blockquote>" % _inline(line[2:]))
        elif line.startswith("- "):
            out.append("<p>• %s</p>" % _inline(line[2:]))
        elif line.strip():
            out.append("<p>%s</p>" % _inline(line))
        i += 1
    out.append("</body></html>")
    return "".join(out)


def _inline(text: str) -> str:
    text = html.escape(text)
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)


def write_reports(outdir: str | Path, stem: str, md_text: str) -> tuple:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / (stem + ".md")
    html_path = out / (stem + ".html")
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(md_to_html(md_text, stem), encoding="utf-8")
    return md_path, html_path
