# -*- coding: utf-8 -*-
"""fixreview CLI 入口。

用法示例:
    fixreview config-check --config config/repos.yaml
    fixreview scan --config config/repos.yaml --repo repo-a --workspace /ws/repo-a --out reports
    fixreview verify --config ... --repo repo-a --workspace /ws/repo-a --out reports \
        --baseline-json reports/repo-a_last_run.json --target CVE-XXXX-YYYY \
        --build-ok --tests-ok [--merged]
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="fixreview", description="上线前质量与漏洞整改智能体 v%s" % __version__)
    parser.add_argument("--version", action="version", version="fixreview %s" % __version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("config-check", help="校验接入配置")
    p_check.add_argument("--config", required=True)

    p_scan = sub.add_parser("scan", help="锁定 commit → 构建/扫描 → 报告一")
    p_scan.add_argument("--config", required=True)
    p_scan.add_argument("--repo", required=True)
    p_scan.add_argument("--workspace", required=True)
    p_scan.add_argument("--out", default="reports")
    p_scan.add_argument("--baseline-dir", default="baselines")
    p_scan.add_argument("--issue-store", default="issues.json")
    p_scan.add_argument("--archive", default="", help="本次运行归档 JSON 路径(报告二复用)")
    p_scan.add_argument("--sonar-base-url", default=os.environ.get("SONAR_BASE_URL", ""))
    p_scan.add_argument("--sonar-token", default=os.environ.get("SONAR_TOKEN", ""))
    p_scan.add_argument("--trivy-db-dir", default=os.environ.get("TRIVY_DB_DIR", ""))
    p_scan.add_argument("--skip-build", action="store_true")
    p_scan.add_argument("--upload-artifacts", action="store_true")

    p_verify = sub.add_parser("verify", help="同口径复扫 → 报告二")
    p_verify.add_argument("--config", required=True)
    p_verify.add_argument("--repo", required=True)
    p_verify.add_argument("--workspace", required=True)
    p_verify.add_argument("--out", default="reports")
    p_verify.add_argument("--baseline-json", required=True)
    p_verify.add_argument("--target", action="append", required=True, help="目标问题来源(CVE/规则ID),可多次")
    p_verify.add_argument("--build-ok", action="store_true")
    p_verify.add_argument("--tests-ok", action="store_true")
    p_verify.add_argument("--merged", action="store_true")
    p_verify.add_argument("--sonar-base-url", default=os.environ.get("SONAR_BASE_URL", ""))
    p_verify.add_argument("--sonar-token", default=os.environ.get("SONAR_TOKEN", ""))
    p_verify.add_argument("--trivy-db-dir", default=os.environ.get("TRIVY_DB_DIR", ""))
    p_verify.add_argument("--ci-auto", action="store_true",
                          help="自动回读修复分支 CI 状态作为 build/tests 判定(需 FIXREVIEW_MR_TOKEN)")

    p_fix = sub.add_parser("fix", help="执行 T1 自动修复:分支→改写→提交→推送→MR")
    p_fix.add_argument("--config", required=True)
    p_fix.add_argument("--repo", required=True)
    p_fix.add_argument("--workspace", required=True)
    p_fix.add_argument("--archive", required=True, help="scan 输出的运行归档 JSON")
    p_fix.add_argument("--base", default="", help="修复分支基线(默认取交付分支)")
    p_fix.add_argument("--no-push", action="store_true")
    p_fix.add_argument("--no-mr", action="store_true")

    p_gate = sub.add_parser("gate", help="交付门禁:PARTIAL/FAILED 或新增高危未闭环 → 退出码 2")
    p_gate.add_argument("--archive", required=True)

    p_metrics = sub.add_parser("metrics", help="三项部门价值度量导出(CSV)")
    p_metrics.add_argument("--issue-store", required=True)
    p_metrics.add_argument("--out", default="metrics.csv")
    p_metrics.add_argument("--actual-hours", type=float, default=0.0)
    p_metrics.add_argument("--intercepted", type=int, default=0)

    p_t2 = sub.add_parser("t2", help="生成 T2 修复方案(Markdown)")
    p_t2.add_argument("--archive", required=True)
    p_t2.add_argument("--repo", required=True)
    p_t2.add_argument("--out", default="")
    p_t2.add_argument("--use-model", action="store_true")

    p_serve = sub.add_parser("serve-config", help="启动配置页面(表单化维护接入配置)")
    p_serve.add_argument("--config", required=True)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)

    if args.cmd == "config-check":
        from .config import load_config

        cfg = load_config(args.config)
        for repo in cfg.repos.values():
            print("OK %-12s lang=%-6s tool=%-7s testable=%s%s%s" % (
                repo.id, repo.language, repo.build.tool, repo.testable,
                " settings=%s" % repo.build.settings_file if repo.build.settings_file else "",
                " index=%s" % repo.build.index_url if repo.build.index_url else ""))
        print("artifact_repo:", getattr(cfg.artifact_repo, "url", "") or "(未配置)")
        return 0

    if args.cmd == "scan":
        from .runner import dump_archive, run_pipeline

        res = run_pipeline(
            args.config, args.repo, args.workspace, args.out,
            baseline_dir=args.baseline_dir, issue_store_path=args.issue_store,
            sonar_base_url=args.sonar_base_url or None, sonar_token=args.sonar_token or None,
            trivy_db_dir=args.trivy_db_dir or None,
            upload_artifacts=args.upload_artifacts, skip_build=args.skip_build,
        )
        print("完整度:%s" % res.ctx.completeness.value)
        print("问题数:%d(报告:%s)" % (len(res.findings), res.report_md))
        for plan in res.fix_plans:
            if plan["tool"] == "openrewrite":
                print("T1(OpenRewrite):%s" % plan["command"])
            else:
                print("T1(Python):%s → %s" % (plan["pkg"], plan["target_version"]))
        if args.archive:
            dump_archive(args.archive, res)
            print("运行归档:%s" % args.archive)
        return 0 if res.ctx.completeness.value != "FAILED" else 2

    if args.cmd == "verify":
        from .runner import run_verify

        build_ok, tests_ok = args.build_ok, args.tests_ok
        if args.ci_auto:
            from .gitclient import ci_status
            from .gitops import remote_url

            status, _url = ci_status(remote_url(args.workspace), "HEAD")
            print("CI 状态回读:%s" % status)
            build_ok = tests_ok = status == "success"
        result, md_path, _html = run_verify(
            args.config, args.repo, args.workspace, args.out,
            target_sources=args.target, baseline_json=args.baseline_json,
            build_ok=build_ok, tests_ok=tests_ok, merged=args.merged,
            sonar_base_url=args.sonar_base_url or None, sonar_token=args.sonar_token or None,
            trivy_db_dir=args.trivy_db_dir or None,
        )
        print("结论:%s" % result.verdict.value)
        for r in result.reasons:
            print("  - %s" % r)
        print("报告:%s" % md_path)
        return 0 if result.verdict.value != "未通过" else 2

    if args.cmd == "fix":
        from .runner import run_fix

        results = run_fix(args.config, args.repo, args.workspace, args.archive,
                          push=not args.no_push, create_mr=not args.no_mr, base=args.base)
        for r in results:
            print("%-28s %s %s" % (r.get("branch", "?"), r.get("status", ""),
                                   r.get("mr", "") if r.get("mr") else ""))
        return 0

    if args.cmd == "gate":
        import json as _json
        from pathlib import Path as _Path

        from .gate import gate
        from .models import Finding as _F, RunContext as _RC

        arch = _json.loads(_Path(args.archive).read_text(encoding="utf-8"))
        ok, reasons = gate(_RC.from_dict(arch["ctx"]), [_F.from_dict(d) for d in arch["findings"]])
        print("交付门禁:%s" % ("放行" if ok else "阻断"))
        for r in reasons:
            print("  - %s" % r)
        return 0 if ok else 2

    if args.cmd == "metrics":
        from .issuestore import IssueStore
        from .metrics import export_metrics

        store = IssueStore(args.issue_store)
        m = export_metrics(store.data["issues"], args.out,
                           actual_manual_hours=args.actual_hours, intercepted=args.intercepted)
        for k, v in m.items():
            print("%s:%s" % (k, v))
        print("导出:%s" % args.out)
        return 0

    if args.cmd == "t2":
        import json as _json
        from pathlib import Path as _Path

        from .config import load_config as _lc
        from .models import Finding as _F
        from .t2plan import generate_t2_plan

        arch = _json.loads(_Path(args.archive).read_text(encoding="utf-8"))
        findings = [_F.from_dict(d) for d in arch["findings"] if d.get("triage") == "T2"]
        repo = _lc(args.config).repo(args.repo)
        groups: dict = {}
        for f in findings:
            groups.setdefault(f.dep_name or f.source, []).append(f)
        plans = [(k, generate_t2_plan(fs, repo, use_model=args.use_model)) for k, fs in groups.items()]
        for k, md in plans:
            out = args.out or ("t2_%s.md" % k.replace(":", "_").replace("/", "-"))
            _Path(out).write_text(md, encoding="utf-8")
            print("方案:%s" % out)
        return 0

    if args.cmd == "serve-config":
        from .configserver import serve

        serve(args.config, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
