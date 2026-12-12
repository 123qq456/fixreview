# -*- coding: utf-8 -*-
"""修复脚本与验证判据单测(Python 依赖改写、报告二三态、扫描器解析)。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixreview.build import parse_maven_tree, parse_pip_tree
from fixreview.fixes import (
    apply_python_dependency_fix,
    openrewrite_upgrade_command,
    plan_fix,
    update_pyproject_text,
    update_requirements_text,
)
from fixreview.models import Finding, Severity, Triage, Verdict
from fixreview.scanners import parse_sonar_issues, parse_trivy_json
from fixreview.verify import VerifyInput, evaluate


def cve(source="CVE-2026-1001", sev=Severity.HIGH, name="requests", ver="2.0.0", direct=True):
    return Finding(source=source, source_type="trivy", severity=sev, repo_id="repo-a",
                   location="%s %s" % (name, ver), dep_name=name, dep_version=ver,
                   fixed_version="2.0.3", direct=direct)


class TestPythonRewrite(unittest.TestCase):
    def test_requirements_eq(self):
        out, changed = update_requirements_text("requests==2.0.0\nflask==1.0\n", "requests", "2.0.3")
        self.assertTrue(changed)
        self.assertIn("requests==2.0.3", out)
        self.assertIn("flask==1.0", out)

    def test_requirements_operator_preserved(self):
        out, changed = update_requirements_text("requests>=2.0\n", "Requests", "2.0.3")
        self.assertTrue(changed)
        self.assertEqual(out.strip(), "requests>=2.0.3")

    def test_requirements_no_match_keeps_text(self):
        text = "# comment\nurllib3==1.24\n"
        out, changed = update_requirements_text(text, "requests", "2.0.3")
        self.assertFalse(changed)
        self.assertEqual(out.strip(), text.strip())

    def test_pyproject_pep621(self):
        text = '[project]\ndependencies = [\n    "requests==2.0.0",\n    "flask>=1.0",\n]\n'
        out, changed = update_pyproject_text(text, "requests", "2.0.3")
        self.assertTrue(changed)
        self.assertIn('"requests==2.0.3"', out)
        self.assertIn('"flask>=1.0"', out)

    def test_pyproject_poetry_caret(self):
        text = '[tool.poetry.dependencies]\nrequests = "^2.0"\nflask = "1.0"\n'
        out, changed = update_pyproject_text(text, "requests", "2.0.3")
        self.assertTrue(changed)
        self.assertIn('requests = "2.0.3"', out)
        self.assertIn('flask = "1.0"', out)

    def test_pyproject_poetry_table_value(self):
        text = '[tool.poetry.dependencies]\nrequests = {version = "2.0.0", extras = ["socks"]}\n'
        out, changed = update_pyproject_text(text, "requests", "2.0.3")
        self.assertTrue(changed)
        self.assertIn('version = "2.0.3"', out)
        self.assertIn('extras = ["socks"]', out)

    def test_apply_fix_on_disk(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "requirements.txt").write_text("requests==2.0.0\n", encoding="utf-8")
            files = apply_python_dependency_fix(td, "requests", "2.0.3")
            self.assertEqual(len(files), 1)
            self.assertIn("requests==2.0.3", (Path(td) / "requirements.txt").read_text(encoding="utf-8"))
            # 幂等:再跑一次文件内容不变
            apply_python_dependency_fix(td, "requests", "2.0.3")
            self.assertIn("requests==2.0.3", (Path(td) / "requirements.txt").read_text(encoding="utf-8"))

    def test_openrewrite_command(self):
        cmd = openrewrite_upgrade_command("com.example", "lib-a", "2.1.7", settings_file="settings-intranet.xml")
        self.assertIn("rewrite-maven-plugin:run", cmd)
        self.assertIn("-s settings-intranet.xml", cmd)
        self.assertIn("com.example:lib-a:2.1.7", cmd)

    def test_plan_fix_maven_vs_python(self):
        mv = cve(name="com.example:lib-a")
        self.assertEqual(plan_fix(mv)["tool"], "openrewrite")
        py = cve(name="requests")
        self.assertEqual(plan_fix(py)["tool"], "python-rewrite")


class TestVerify(unittest.TestCase):
    def test_verified_pending_merge(self):
        base = [cve()]
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[],
                                      build_ok=True, tests_ok=True, merged=False))
        self.assertEqual(result.verdict, Verdict.PENDING_MERGE)

    def test_verified_after_merge(self):
        base = [cve()]
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[],
                                      build_ok=True, tests_ok=True, merged=True))
        self.assertEqual(result.verdict, Verdict.VERIFIED)

    def test_failed_when_target_remains(self):
        base = [cve()]
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[cve()],
                                      build_ok=True, tests_ok=True, merged=True))
        self.assertEqual(result.verdict, Verdict.FAILED)
        self.assertTrue(any("仍在" in r for r in result.reasons))

    def test_failed_when_tests_fail(self):
        base = [cve()]
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[],
                                      build_ok=True, tests_ok=False, merged=True))
        self.assertEqual(result.verdict, Verdict.FAILED)

    def test_failed_when_new_high_risk(self):
        base = [cve()]
        new_high = cve(source="CVE-2026-9999", sev=Severity.CRITICAL, name="urllib3", ver="1.24")
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[new_high],
                                      build_ok=True, tests_ok=True, merged=True))
        self.assertEqual(result.verdict, Verdict.FAILED)
        self.assertTrue(any("新增高风险" in r for r in result.reasons))

    def test_new_medium_not_blocking(self):
        base = [cve()]
        new_mid = cve(source="CVE-2026-8888", sev=Severity.MEDIUM, name="urllib3", ver="1.24")
        result = evaluate(VerifyInput(target_keys=[base[0].dedup_key], before=base, after=[new_mid],
                                      build_ok=True, tests_ok=True, merged=True))
        self.assertEqual(result.verdict, Verdict.VERIFIED)


class TestParsers(unittest.TestCase):
    def test_trivy_parse(self):
        payload = {"Results": [{"target": "requirements.lock", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-1001", "PkgName": "requests", "InstalledVersion": "2.0.0",
             "FixedVersion": "2.0.3", "Severity": "HIGH", "Title": "SSRF in requests",
             "PrimaryURL": "https://cve.example/X"}]}]}
        fs = parse_trivy_json(payload, "repo-a", "fs")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].fixed_version, "2.0.3")
        self.assertEqual(fs[0].severity, Severity.HIGH)
        self.assertEqual(fs[0].location, "requests 2.0.0")

    def test_sonar_parse_severity_map(self):
        raw = [{"rule": "java:S2076", "severity": "BLOCKER", "component": "src/X.java", "line": 120, "message": "cmd injection"}]
        fs = parse_sonar_issues(raw, "repo-a")
        self.assertEqual(fs[0].severity, Severity.CRITICAL)
        self.assertEqual(fs[0].location, "src/X.java:120")

    def test_maven_tree(self):
        text = "[INFO] com.example:app:jar:1.0\n[INFO] +- com.example:lib-a:jar:2.1.0:compile\n[INFO] |  \\- org.apache:lib-b:jar:1.0:compile\n"
        nodes = parse_maven_tree(text)
        self.assertEqual(nodes["com.example:lib-a"].depth, 1)
        self.assertEqual(nodes["org.apache:lib-b"].depth, 2)
        self.assertEqual(nodes["org.apache:lib-b"].parent, "com.example:lib-a")

    def test_pip_freeze(self):
        nodes = parse_pip_tree("requests==2.0.0\nurllib3==1.24\n")
        self.assertEqual(nodes["requests"].depth, 1)


if __name__ == "__main__":
    unittest.main()
