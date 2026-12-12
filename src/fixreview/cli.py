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

        result, md_path, _html = run_verify(
            args.config, args.repo, args.workspace, args.out,
            target_sources=args.target, baseline_json=args.baseline_json,
            build_ok=args.build_ok, tests_ok=args.tests_ok, merged=args.merged,
            sonar_base_url=args.sonar_base_url or None, sonar_token=args.sonar_token or None,
            trivy_db_dir=args.trivy_db_dir or None,
        )
        print("结论:%s" % result.verdict.value)
        for r in result.reasons:
            print("  - %s" % r)
        print("报告:%s" % md_path)
        return 0 if result.verdict.value != "未通过" else 2

    return 1


if __name__ == "__main__":
    sys.exit(main())
