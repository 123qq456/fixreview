# -*- coding: utf-8 -*-
"""核心逻辑单测:去重/编号/基线差分/分级/完整度口径。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixreview.aggregate import assign_ids, classify, dedupe, diff_baseline, severity_counts
from fixreview.config import BuildCfg, RepoConfig, ScanCfg
from fixreview.models import Completeness, Finding, RunContext, Severity, Triage


def repo(testable=True, language="python"):
    return RepoConfig(
        id="repo-a", language=language, url="git@x:team/repo-a.git",
        delivery_branch="release/2026-12", owner="【负责人】",
        build=BuildCfg(tool="poetry" if language == "python" else "maven", command="poetry build"),
        scan=ScanCfg(), testable=testable,
    )


def cve(source="CVE-2026-1001", sev=Severity.HIGH, name="requests", ver="2.0.0", fixed="2.0.3", direct=True):
    return Finding(source=source, source_type="trivy", severity=sev, repo_id="repo-a",
                   location="%s %s" % (name, ver), dep_name=name, dep_version=ver,
                   fixed_version=fixed, direct=direct)


class TestAggregate(unittest.TestCase):
    def test_dedupe_keeps_highest_severity(self):
        a = cve(sev=Severity.MEDIUM)
        b = cve(sev=Severity.HIGH)
        out = dedupe([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, Severity.HIGH)

    def test_dedupe_different_location_not_merged(self):
        a = cve(name="requests", ver="2.0.0")
        b = cve(name="urllib3", ver="1.24.0")
        self.assertEqual(len(dedupe([a, b])), 2)

    def test_assign_ids_sorted_by_severity(self):
        fs = [cve(source="CVE-A", sev=Severity.LOW), cve(source="CVE-B", sev=Severity.CRITICAL)]
        assign_ids(fs)
        by_src = {f.source: f.finding_id for f in fs}
        self.assertEqual(by_src["CVE-B"], "R-0001")
        self.assertEqual(by_src["CVE-A"], "R-0002")

    def test_baseline_diff_first_run_all_existing(self):
        fs = [cve(), cve(source="CVE-2026-1002")]
        diff_baseline(fs, set())
        self.assertTrue(all(f.is_new for f in fs))

    def test_baseline_diff_against_previous(self):
        f = cve()
        diff_baseline([f], {f.dedup_key})
        self.assertFalse(f.is_new)

    def test_severity_counts(self):
        fs = [cve(sev=Severity.HIGH), cve(source="X2", sev=Severity.HIGH)]
        diff_baseline(fs, {fs[0].dedup_key})
        counts = severity_counts(fs)
        self.assertEqual(counts["HIGH"], (2, 1))


class TestTriage(unittest.TestCase):
    def test_t1_same_major_patch(self):
        f = cve(ver="2.0.0", fixed="2.0.3")
        classify(f, repo(testable=True))
        self.assertEqual(f.triage, Triage.T1)

    def test_t2_major_jump(self):
        f = cve(ver="1.9.0", fixed="2.0.0")
        classify(f, repo(testable=True))
        self.assertEqual(f.triage, Triage.T2)
        self.assertIn("major", f.triage_reason)

    def test_t0_no_fixed_version(self):
        f = cve(fixed="")
        classify(f, repo(testable=True))
        self.assertEqual(f.triage, Triage.T0)

    def test_t2_when_repo_not_testable(self):
        f = cve()
        classify(f, repo(testable=False))
        self.assertEqual(f.triage, Triage.T2)
        self.assertIn("无测试", f.triage_reason)

    def test_sonar_safe_rule_t1(self):
        f = Finding(source="java:S2076", source_type="sonar", severity=Severity.HIGH,
                    repo_id="repo-a", location="src/X.java:120")
        classify(f, repo(testable=True, language="java"))
        self.assertEqual(f.triage, Triage.T1)

    def test_sonar_other_t0(self):
        f = Finding(source="java:S1128", source_type="sonar", severity=Severity.MEDIUM,
                    repo_id="repo-a", location="src/X.java:5")
        classify(f, repo(testable=True, language="java"))
        self.assertEqual(f.triage, Triage.T0)


class TestCompleteness(unittest.TestCase):
    def test_partial_never_zero_risk(self):
        ctx = RunContext(repo_id="r", language="python", sha="a" * 40)
        ctx.note_partial("产物扫描", "构建失败")
        self.assertEqual(ctx.completeness, Completeness.PARTIAL)
        self.assertIn("产物扫描", ctx.missing_scopes)

    def test_roundtrip(self):
        ctx = RunContext(repo_id="r", language="java", sha="b" * 40, completeness=Completeness.PARTIAL,
                         missing_scopes=["镜像扫描"])
        d = ctx.to_dict()
        ctx2 = RunContext.from_dict(d)
        self.assertEqual(ctx2.completeness, Completeness.PARTIAL)


if __name__ == "__main__":
    unittest.main()
