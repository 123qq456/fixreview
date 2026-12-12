# -*- coding: utf-8 -*-
"""配置加载、问题库状态机与报告渲染单测。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixreview.aggregate import assign_ids, classify
from fixreview.config import ConfigError, load_config
from fixreview.issuestore import IssueStore
from fixreview.models import Completeness, Finding, RunContext, Severity, State, Triage
from fixreview.report import md_to_html, render_report_one, write_reports

REPO_CONFIG_YAML = """
repos:
  - id: repo-a
    language: java
    url: git@intranet:team/repo-a.git
    delivery_branch: release/2026-12
    owner: 【负责人】
    build:
      tool: maven
      command: mvn -B -s settings-intranet.xml clean package
      settings_file: settings-intranet.xml
      artifacts: ["target/*.jar"]
      jdk: "17"
    scan:
      sonarqube: { project_key: "team:repo-a", quality_profile: dept-java-v1 }
      trivy: { severities: [HIGH, CRITICAL], scan_artifacts: true, scan_image: null }
    testable: true

  - id: repo-b
    language: python
    url: git@intranet:team/repo-b.git
    delivery_branch: release/2026-12
    owner: 【负责人】
    build:
      tool: poetry
      command: poetry build
      index_url: https://pypi.intranet/simple
      artifacts: ["dist/*.whl"]
      python: "3.11"
    scan:
      sonarqube: { project_key: "team:repo-b", quality_profile: dept-python-v1 }
      trivy: { severities: [HIGH, CRITICAL], scan_artifacts: true, scan_image: null }
    testable: false

artifact_repo:
  url: https://nexus.intranet/repository/deliveries
  path_prefix: "{repo}/{sha}"
"""


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "repos.yaml"
        self.path.write_text(REPO_CONFIG_YAML, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_load_dual_language(self):
        cfg = load_config(self.path)
        self.assertEqual(cfg.repo("repo-a").language, "java")
        self.assertEqual(cfg.repo("repo-a").build.settings_file, "settings-intranet.xml")
        self.assertEqual(cfg.repo("repo-b").language, "python")
        self.assertEqual(cfg.repo("repo-b").build.index_url, "https://pypi.intranet/simple")
        self.assertFalse(cfg.repo("repo-b").testable)
        self.assertEqual(cfg.artifact_repo.url, "https://nexus.intranet/repository/deliveries")

    def test_artifact_download_url(self):
        cfg = load_config(self.path)
        url = cfg.artifact_repo.download_url("repo-a", "abc123", "app.jar")
        self.assertEqual(url, "https://nexus.intranet/repository/deliveries/repo-a/abc123/app.jar")

    def test_unknown_repo(self):
        cfg = load_config(self.path)
        with self.assertRaises(ConfigError):
            cfg.repo("repo-z")

    def test_language_tool_mismatch(self):
        bad = REPO_CONFIG_YAML.replace("language: python", "language: python\n    x: 1").replace(
            "language: java", "language: perl")
        p2 = Path(self.tmp.name) / "bad.yaml"
        p2.write_text(bad, encoding="utf-8")
        with self.assertRaises(ConfigError):
            load_config(p2)

    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config(Path(self.tmp.name) / "nope.yaml")


class TestIssueStore(unittest.TestCase):
    def _findings(self):
        f1 = Finding(source="CVE-2026-1001", source_type="trivy", severity=Severity.HIGH,
                     repo_id="repo-a", location="requests 2.0.0", dep_name="requests",
                     dep_version="2.0.0", fixed_version="2.0.3")
        f1.triage = Triage.T1
        assign_ids([f1])
        return [f1]

    def test_upsert_and_transition(self):
        with tempfile.TemporaryDirectory() as td:
            store = IssueStore(Path(td) / "issues.json")
            store.upsert_run(self._findings())
            key = self._findings()[0].dedup_key
            self.assertEqual(store.state(key), State.CLASSIFIED)
            store.transition(key, State.FIX_PR, "secfix branch created")
            store.transition(key, State.VERIFIED_PENDING_MERGE, "报告二:修复已验证")
            store.transition(key, State.CLOSED, "负责人合并")
            store.save()
            # 持久化后重开
            store2 = IssueStore(Path(td) / "issues.json")
            self.assertEqual(store2.state(key), State.CLOSED)

    def test_fix_failed_path(self):
        with tempfile.TemporaryDirectory() as td:
            store = IssueStore(Path(td) / "issues.json")
            store.upsert_run(self._findings())
            key = self._findings()[0].dedup_key
            store.transition(key, State.FIX_PR)
            store.transition(key, State.FIX_FAILED, reason="测试未通过")
            store.transition(key, State.OWNER_ACTION)
            self.assertEqual(store.state(key), State.OWNER_ACTION)

    def test_illegal_transition(self):
        with tempfile.TemporaryDirectory() as td:
            store = IssueStore(Path(td) / "issues.json")
            store.upsert_run(self._findings())
            key = self._findings()[0].dedup_key
            with self.assertRaises(ValueError):
                store.transition(key, State.CLOSED)  # classified 不能直接 closed


class TestReport(unittest.TestCase):
    def _ctx(self, completeness=Completeness.FULL):
        return RunContext(repo_id="repo-a", language="python", sha="a" * 40,
                          started_at="2026-12-12 10:00:00", completeness=completeness,
                          missing_scopes=["产物扫描/镜像扫描"], partial_reasons=["构建失败"],
                          fingerprint={"sonar_version": "10.x", "quality_profile": "dept-python-v1",
                                       "trivy_version": "0.60", "trivy_db_digest": "sha256:abcd"})

    def test_report_one_partial_banner(self):
        f = Finding(source="CVE-2026-1001", source_type="trivy", severity=Severity.HIGH,
                    repo_id="repo-a", location="requests 2.0.0", dep_name="requests",
                    dep_version="2.0.0", fixed_version="2.0.3", direct=True,
                    finding_id="R-0031", triage=Triage.T1)
        md = render_report_one(self._ctx(Completeness.PARTIAL), [f])
        self.assertIn("扫描不完整:PARTIAL", md)
        self.assertIn("不得视为零风险", md)
        self.assertIn("R-0031", md)
        self.assertIn("CVE-2026-1001", md)
        self.assertIn("dept-python-v1", md)

    def test_report_one_failed(self):
        md = render_report_one(self._ctx(Completeness.FAILED), [])
        self.assertIn("FAILED", md)

    def test_write_reports_html(self):
        with tempfile.TemporaryDirectory() as td:
            md_path, html_path = write_reports(td, "demo", "# 标题\n\n| a | b |\n| --- | --- |\n| 1 | 2 |\n")
            self.assertTrue(md_path.exists() and html_path.exists())
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("<h1>标题</h1>", html_text)
            self.assertIn("<table>", html_text)

    def test_md_to_html_bold_escape(self):
        out = md_to_html("**重要** <script>")
        self.assertIn("<strong>重要</strong>", out)
        self.assertNotIn("<script>", out)


if __name__ == "__main__":
    unittest.main()
