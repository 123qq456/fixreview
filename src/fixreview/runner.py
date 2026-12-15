# -*- coding: utf-8 -*-
"""编排器(设计文档 §2.1):锁定 commit → 构建 → 扫描 → 汇聚差分 →
分级入库 → 报告一;复扫同口径 → 报告二(§3.5)。

降级规则(§3.2):
- 构建失败 → 仅依赖解析扫描,完整度 PARTIAL;
- 单个扫描器失败 → PARTIAL 并记缺失范围;
- 全部扫描器失败且无构建 → FAILED,只出失败报告。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .aggregate import BaselineStore, assign_ids, classify, dedupe, diff_baseline
from .builtin_sca import OSCAError, scan_dependencies
from .build import annotate, parse_maven_tree, parse_pip_tree, publish_artifacts, run_build
from .javasast import scan_java
from .pysast import scan_python
from .config import GlobalConfig, RepoConfig, load_config
from .fixes import apply_python_dependency_fix, plan_fix
from .issuestore import IssueStore
from .models import Completeness, Finding, RunContext, State, Verdict
from .report import render_report_one, render_report_two, write_reports
from .scanners import ScannerError, SonarScanner, TrivyScanner
from .verify import VerifyInput, evaluate


@dataclass
class PipelineResult:
    ctx: RunContext
    findings: List[Finding] = field(default_factory=list)
    artifact_urls: List[str] = field(default_factory=list)
    report_md: Path = None
    report_html: Path = None
    fix_plans: List[dict] = field(default_factory=list)


def resolve_head(workspace: str) -> str:
    proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=workspace, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("无法锁定 commit(非 Git 仓库?):%s" % workspace)
    return proc.stdout.strip()


def _tool_version(name: str) -> str:
    try:
        proc = subprocess.run([name, "--version"], capture_output=True, text=True, timeout=60)
        return (proc.stdout or proc.stderr or "?").strip().splitlines()[0][:60]
    except Exception:
        return "未安装"


def _dependency_tree(repo: RepoConfig, workspace: str) -> dict:
    """尽力解析依赖树(构建失败时作为降级扫描依据)。"""
    if repo.language == "java":
        cmd = ["mvn", "-B"] + (["-s", repo.build.settings_file] if repo.build.settings_file else []) + ["dependency:tree"]
        try:
            proc = subprocess.run(cmd, cwd=workspace, capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
            return parse_maven_tree(proc.stdout or "")
        except Exception:
            return {}
    for cmd in (["pipdeptree", "-l"], ["pip", "freeze"]):
        try:
            proc = subprocess.run(cmd, cwd=workspace, capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace")
            if proc.returncode == 0 and proc.stdout.strip():
                return parse_pip_tree(proc.stdout)
        except Exception:
            continue
    return {}


def run_pipeline(
    config_path: str,
    repo_id: str,
    workspace: str,
    out_dir: str,
    baseline_dir: Optional[str] = None,
    issue_store_path: Optional[str] = None,
    sonar_base_url: Optional[str] = None,
    sonar_token: Optional[str] = None,
    trivy_db_dir: Optional[str] = None,
    upload_artifacts: bool = False,
    skip_build: bool = False,
) -> PipelineResult:
    cfg: GlobalConfig = load_config(config_path)
    repo = cfg.repo(repo_id)
    sha = resolve_head(workspace)

    db_fixed = bool(trivy_db_dir) and (Path(trivy_db_dir) / "metadata.json").exists()
    ctx = RunContext(
        repo_id=repo.id, language=repo.language, sha=sha,
        branch=repo.delivery_branch, started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
        fingerprint={
            "sonar_version": _tool_version("sonar-scanner") if sonar_base_url else "未接入",
            "quality_profile": repo.scan.quality_profile or "?",
            "trivy_version": _tool_version("trivy"),
            "trivy_db_digest": "本地固定快照" if db_fixed else "未固定",
        },
    )
    findings: List[Finding] = []

    # ① 构建(尽力而为)
    artifacts: List[str] = []
    if skip_build:
        ctx.note_partial("构建", "本次跳过构建(--skip-build)")
        build_ok = False
    else:
        br = run_build(repo, workspace)
        build_ok = br.ok
        artifacts = br.artifacts
        if not br.ok:
            ctx.note_partial("产物扫描/镜像扫描", "构建失败:%s" % br.error)

    # ② 依赖树(直接/传递路径,修复点选择依据)
    dep_index = _dependency_tree(repo, workspace)
    if not dep_index:
        ctx.note_partial("依赖路径", "依赖树解析失败,直接/传递标记缺失")

    # ③ SCA(组件漏洞):engine 决定 外接 Trivy / 内置 OSV 快照
    engine = (repo.scan.engine or "auto").lower()
    trivy_present = shutil.which("trivy") is not None
    use_trivy = engine == "external" or (engine == "auto" and trivy_present)
    if use_trivy:
        trivy = TrivyScanner(repo.scan, db_dir=trivy_db_dir or "")
        try:
            findings += trivy.scan_fs(workspace, repo.id)
        except ScannerError as exc:
            ctx.note_partial("SCA(源码清单)", str(exc))
        if build_ok and repo.scan.scan_artifacts:
            for art in artifacts:
                try:
                    findings += trivy.scan_artifact(art, repo.id)
                except ScannerError as exc:
                    ctx.note_partial("产物扫描(%s)" % Path(art).name, str(exc))
        if build_ok and repo.scan.scan_image:
            try:
                findings += trivy.scan_image(repo.scan.scan_image, repo.id)
            except ScannerError as exc:
                ctx.note_partial("镜像扫描", str(exc))
    else:
        # 内置引擎:解析依赖清单 + OSV 漏洞库(本地快照,同口径复扫)
        try:
            sca_findings, snapshot_digest = scan_dependencies(
                workspace, repo.id, db_dir=trivy_db_dir or ".fixreview_db", refresh=os.environ.get("FIXREVIEW_REFRESH_DB") == "1")
            findings += sca_findings
            ctx.fingerprint["trivy_db_digest"] = snapshot_digest
            ctx.fingerprint["sca_engine"] = "builtin-osv"
            if engine == "auto" and repo.scan.scan_artifacts:
                ctx.note_partial("产物扫描/镜像扫描", "未安装 Trivy,内置引擎仅扫依赖清单(engine=builtin 可免注)")
        except OSCAError as exc:
            ctx.note_partial("SCA(依赖漏洞)", "%s;可配置 FIXREVIEW_OSV_ENDPOINT 指向内网镜像" % exc)

    # ④ SAST(代码质量):外接 SonarQube / 内置规则扫描(零依赖可用)
    if sonar_base_url:
        try:
            findings += SonarScanner(repo.scan, sonar_base_url, sonar_token or "").fetch(repo.id)
            ctx.fingerprint["sast_engine"] = "sonarqube"
        except ScannerError as exc:
            ctx.note_partial("代码质量扫描", str(exc))
    elif engine != "external":
        findings += scan_python(workspace, repo.id)
        findings += scan_java(workspace, repo.id)
        ctx.fingerprint["sast_engine"] = "builtin-pysast/javasast"
    else:
        ctx.note_partial("代码质量扫描", "engine=external 且未提供 sonar-base-url,跳过")

    # ⑤ 完整度终判:一个可用结果都没有 → FAILED
    if ctx.completeness == Completeness.PARTIAL and not findings and not build_ok:
        ctx.completeness = Completeness.FAILED

    # ⑥ 汇聚 → 去重 → 编号 → 基线差分 → 分级
    findings = dedupe(findings)
    annotate(findings, dep_index)
    assign_ids(findings)
    baseline_keys = set()
    if baseline_dir:
        baseline_keys = BaselineStore(baseline_dir).load_keys(repo.id)
    diff_baseline(findings, baseline_keys)
    for f in findings:
        classify(f, repo)

    # ⑦ 制品归档(下载地址入报告;上传可选)
    artifact_urls = []
    if cfg.artifact_repo and cfg.artifact_repo.url and artifacts:
        try:
            artifact_urls = publish_artifacts(cfg.artifact_repo, repo.id, sha, artifacts, upload=upload_artifacts)
        except Exception as exc:
            ctx.note_partial("制品归档", str(exc))

    # ⑧ 问题库 + 报告一
    if issue_store_path:
        store = IssueStore(issue_store_path)
        store.upsert_run(findings)
        store.save()

    stem = "report1_%s_%s" % (repo.id, sha[:8])
    md = render_report_one(ctx, findings)
    if artifact_urls:
        md += "\n## 制品下载\n" + "\n".join("- %s" % u for u in artifact_urls) + "\n"
    md_path, html_path = write_reports(out_dir, stem, md)

    # ⑨ 基线留存(FAILED 不更新基线)
    if baseline_dir and ctx.completeness != Completeness.FAILED:
        BaselineStore(baseline_dir).save_keys(repo.id, findings)

    plans = [p for p in (plan_fix(f) for f in findings if f.triage.value == "T1") if p]
    return PipelineResult(ctx=ctx, findings=findings, artifact_urls=artifact_urls,
                          report_md=md_path, report_html=html_path, fix_plans=plans)


def run_verify(
    config_path: str,
    repo_id: str,
    workspace: str,
    out_dir: str,
    target_sources: List[str],
    baseline_json: str,
    build_ok: bool,
    tests_ok: bool,
    merged: bool = False,
    sonar_base_url: Optional[str] = None,
    sonar_token: Optional[str] = None,
    trivy_db_dir: Optional[str] = None,
) -> tuple:
    """修复分支同口径复扫 → 报告二(判据固定,不可配置绕过)。"""
    archive = json.loads(Path(baseline_json).read_text(encoding="utf-8"))
    base_ctx = RunContext.from_dict(archive["ctx"])
    before = [Finding.from_dict(d) for d in archive["findings"]]

    res = run_pipeline(
        config_path, repo_id, workspace, out_dir,
        sonar_base_url=sonar_base_url, sonar_token=sonar_token, trivy_db_dir=trivy_db_dir,
    )
    targets = [f for f in before if f.source in target_sources]
    if not targets:
        raise ValueError("基线中未找到目标问题:%s" % ", ".join(target_sources))
    result = evaluate(VerifyInput(
        target_keys=[f.dedup_key for f in targets],
        before=before, after=res.findings,
        build_ok=build_ok, tests_ok=tests_ok, merged=merged,
    ))
    fix_sha = res.ctx.sha
    target_desc = "、".join("%s(%s)" % (t.source, t.severity.value) for t in targets)
    md = render_report_two(base_ctx, fix_sha, target_desc, result)
    stem = "report2_%s_%s" % (repo_id, fix_sha[:8])
    md_path, html_path = write_reports(out_dir, stem, md)
    return result, md_path, html_path


def dump_archive(path: str, result: PipelineResult) -> None:
    """把一次运行(上下文 + 结果)落盘,供报告二复用与审计。"""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({
        "ctx": result.ctx.to_dict(),
        "findings": [f.to_dict() for f in result.findings],
    }, ensure_ascii=False, indent=1), encoding="utf-8")


def _vtuple(ver: str):
    import re as _re
    return tuple(int(x) if x.isdigit() else 0 for x in _re.findall(r"\d+", ver or "0"))


def run_fix(config_path: str, repo_id: str, workspace: str, archive_json: str,
            push: bool = True, create_mr: bool = True, base: str = "") -> List[dict]:
    """执行 T1 自动修复:按组件分组 → secfix 分支 → 改写/recipe → 提交 → 推送 → MR(§3.4)。

    一个问题(或一个组件的一组收敛变更)一个 PR;fix-bot 只推分支开 MR,无合并权限。
    """
    from . import fixes as fx
    from . import gitops, recipes as rcp
    from .gitclient import GitHostingError, create_mr_for_fix

    cfg = load_config(config_path)
    repo = cfg.repo(repo_id)
    archive = json.loads(Path(archive_json).read_text(encoding="utf-8"))
    findings = [Finding.from_dict(d) for d in archive["findings"]]

    groups: dict = {}
    for f in findings:
        if f.triage.value != "T1":
            continue
        groups.setdefault(f.dep_name or f.source, []).append(f)

    remote = gitops.remote_url(workspace)
    results: List[dict] = []
    for key, fs in groups.items():
        issue_id = fs[0].source if len(fs) == 1 else key.replace(":", "_").replace("/", "-")
        branch = fx.branch_name(issue_id)
        try:
            gitops._git(["checkout", base or repo.delivery_branch or "HEAD"], workspace)
            gitops._git(["checkout", "-B", branch], workspace)
            changed: List[str] = []
            actions = []
            # 依赖升级:同组件收敛到最高修复版本(一次改写,避免逐条覆盖)
            plans = [p for p in (fx.plan_fix(f) for f in fs) if p]
            py_plans = [p for p in plans if p["tool"] == "python-rewrite"]
            ow_plans = [p for p in plans if p["tool"] == "openrewrite"]
            if py_plans:
                target = max((p["target_version"] for p in py_plans), key=_vtuple)
                changed += fx.apply_python_dependency_fix(workspace, py_plans[0]["pkg"], target)
                actions.append("%s → %s(收敛最高修复版本)" % (py_plans[0]["pkg"], target))
            for p in ow_plans:
                r = gitops.run_openrewrite(workspace, p["command"])
                changed += r.get("changed", [])
                actions.append("OpenRewrite %s → %s" % (p.get("dep", ""), p["target_version"]))
            # 规则化代码修复(recipe)
            for f in fs:
                rule = rcp.recipe_for(f)
                if rule:
                    changed += rcp.apply_recipe(rule, workspace)
                    actions.append("recipe %s" % rule)
            if not changed:
                results.append({"branch": branch, "status": "no-change", "issues": [f.source for f in fs]})
                continue
            commit = gitops.commit_changes(
                workspace,
                "fix: %s\n\n%s" % (issue_id, ";".join(actions)),
                paths=sorted(set(changed)),
            )
            item = {"branch": branch, "commit": commit, "changed": sorted(set(changed)),
                    "issues": [f.source for f in fs], "actions": actions, "status": "committed"}
            if push:
                gitops.push_branch(workspace, branch)
                item["status"] = "pushed"
                if create_mr:
                    desc = "问题:%s\n基线 commit:%s\n变更:%s\n验证:CI 构建/测试 + 同口径复扫(报告二)" % (
                        ", ".join(f.source for f in fs), archive["ctx"]["sha"][:12], "; ".join(actions))
                    try:
                        mr = create_mr_for_fix(
                            remote, branch,
                            base or repo.delivery_branch or "main",
                            "fix: %s" % issue_id, desc)
                        item["mr"] = mr.get("web_url", "")
                        item["status"] = "mr-created"
                    except GitHostingError as exc:
                        item["status"] = "pushed(mr 失败:%s)" % exc
            results.append(item)
        except Exception as exc:
            results.append({"branch": branch, "status": "error: %s" % exc, "issues": [f.source for f in fs]})
    return results


def apply_t1_python_fixes(workspace: str, findings: List[Finding]) -> List[dict]:
    """执行 Python T1 依赖修复(确定性脚本);Java 走 OpenRewrite 命令由 CI 执行。"""
    applied = []
    for f in findings:
        if f.triage.value != "T1" or f.source_type != "trivy" or ":" in (f.dep_name or ""):
            continue
        plan = plan_fix(f)
        if plan and plan["tool"] == "python-rewrite":
            files = apply_python_dependency_fix(workspace, plan["pkg"], plan["target_version"])
            if files:
                applied.append({"source": f.source, "pkg": plan["pkg"],
                                "version": plan["target_version"], "files": files})
    return applied
