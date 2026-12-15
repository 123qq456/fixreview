# -*- coding: utf-8 -*-
"""内置引擎与新模块单测:SCA 解析、Python/Java SAST、recipe、门禁、度量、方案、远端解析。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixreview.aggregate import SAFE_RULES
from fixreview.builtin_sca import (
    collect_dependencies,
    fixed_version_of,
    osv_severity,
    parse_pom_text,
    parse_pyproject_text,
    parse_requirements_text,
)
from fixreview.config import BuildCfg, RepoConfig, ScanCfg
from fixreview.gate import gate
from fixreview.gitclient import parse_remote
from fixreview.javasast import scan_java
from fixreview.metrics import compute_metrics
from fixreview.models import Completeness, Finding, RunContext, Severity, Triage
from fixreview.pysast import scan_python
from fixreview.recipes import apply_recipe, rewrite_yaml_safe_load
from fixreview.t2plan import generate_t2_plan

REQUIREMENTS = "# comment\nrequests==2.0.0\nflask>=1.0\n-r other.txt\n"
PYPROJECT = """
[project]
dependencies = [
    "requests==2.0.0",
    "flask>=1.0",
]
"""
PYPROJECT_POETRY = """
[tool.poetry.dependencies]
requests = "^2.0"
flask = {version = "1.0", extras = ["async"]}
"""
POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><lib-a.version>2.1.0</lib-a.version></properties>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId><artifactId>lib-a</artifactId>
      <version>${lib-a.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache</groupId><artifactId>lib-b</artifactId><version>1.0.0</version>
    </dependency>
  </dependencies>
</project>"""


class TestBuiltinSCA(unittest.TestCase):
    def test_parse_requirements(self):
        pairs = parse_requirements_text(REQUIREMENTS)
        self.assertIn(("requests", "2.0.0"), pairs)
        self.assertIn(("flask", ""), pairs)  # 未锁定 → 空版本

    def test_parse_pyproject_pep621(self):
        pairs = parse_pyproject_text(PYPROJECT)
        self.assertIn(("requests", "2.0.0"), pairs)
        self.assertIn(("flask", ""), pairs)  # >= 区间约束不当作精确版本查库

    def test_parse_pyproject_poetry(self):
        pairs = parse_pyproject_text(PYPROJECT_POETRY)
        self.assertIn(("requests", ""), pairs)  # ^ 约束不查库
        self.assertIn(("flask", "1.0"), pairs)  # 精确版本查库

    def test_parse_pom_with_properties(self):
        pairs = parse_pom_text(POM)
        self.assertIn(("com.example:lib-a", "2.1.0"), pairs)
        self.assertIn(("org.apache:lib-b", "1.0.0"), pairs)

    def test_collect_dependencies_on_disk(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
            (Path(td) / ".git").mkdir()
            (Path(td) / ".git" / "requirements.txt").write_text("bad==1", encoding="utf-8")
            deps = collect_dependencies(td)
            self.assertIn(("PyPI", "requests", "2.0.0"), deps)
            self.assertFalse(any(d[1] == "bad" for d in deps))

    def test_osv_severity_mapping(self):
        self.assertEqual(osv_severity({"database_specific": {"severity": "MODERATE"}}), Severity.MEDIUM)
        self.assertEqual(osv_severity({"database_specific": {"severity": "HIGH"}}), Severity.HIGH)
        self.assertEqual(osv_severity({"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:N/A:N"}]}), Severity.HIGH)
        self.assertEqual(osv_severity({}), Severity.MEDIUM)  # 未评级按中危

    def test_fixed_version_of(self):
        vuln = {"affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                              "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.3.0"}, {"fixed": "2.31.0"}]}]}]}
        self.assertEqual(fixed_version_of(vuln, "PyPI", "requests"), "2.3.0")


BAD_PY = """
import subprocess, yaml, pickle
PASSWORD = "hunter2-secret"
def load_cfg(p):
    return yaml.load(open(p).read())
def run(cmd):
    subprocess.run(cmd, shell=True)
def unsafe(data):
    return pickle.loads(data)
def fetch(u):
    import requests
    return requests.get(u, verify=False)
SQL = "SELECT * FROM t WHERE id = " + uid
"""

GOOD_PY = """
import subprocess, yaml
def load_cfg(p):
    return yaml.safe_load(open(p).read())
def run(cmd):
    subprocess.run(cmd, shell=False, check=True)
"""


class TestPysast(unittest.TestCase):
    def test_detects_all_rules(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.py").write_text(BAD_PY, encoding="utf-8")
            fs = {f.source for f in scan_python(td, "repo-a")}
            self.assertIn("PY.HARDCODED_SECRET", fs)
            self.assertIn("PY.YAML_LOAD", fs)
            self.assertIn("PY.SHELL_TRUE", fs)
            self.assertIn("PY.PICKLE_LOAD", fs)
            self.assertIn("PY.VERIFY_FALSE", fs)
            self.assertIn("PY.SQL_CONCAT", fs)

    def test_clean_code_no_findings(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.py").write_text(GOOD_PY, encoding="utf-8")
            self.assertEqual(scan_python(td, "repo-a"), [])

    def test_location_has_lineno(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.py").write_text(BAD_PY, encoding="utf-8")
            f = next(x for x in scan_python(td, "repo-a") if x.source == "PY.YAML_LOAD")
            self.assertTrue(f.location.startswith("app.py:"))


BAD_JAVA = """
public class A {
    private static final String PASSWORD = "prod-secret-123";
    public byte[] h(String s) throws Exception {
        return MessageDigest.getInstance("MD5").digest(s.getBytes());
    }
    String sql = "SELECT * FROM users WHERE name = " + name;
}
"""


class TestJavasast(unittest.TestCase):
    def test_detects_rules(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "A.java").write_text(BAD_JAVA, encoding="utf-8")
            fs = {f.source for f in scan_java(td, "repo-a")}
            self.assertIn("JAVA.HARDCODED_SECRET", fs)
            self.assertIn("JAVA.WEAK_HASH", fs)
            self.assertIn("JAVA.SQL_CONCAT", fs)

    def test_skips_target_dir(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "target").mkdir()
            (Path(td) / "target" / "Gen.java").write_text(BAD_JAVA, encoding="utf-8")
            self.assertEqual(scan_java(td, "repo-a"), [])


class TestRecipes(unittest.TestCase):
    def test_yaml_safe_load_rewrite(self):
        out, changed = rewrite_yaml_safe_load("import yaml\ny = yaml.load(s)\nz = yaml.safe_load(s)\n")
        self.assertTrue(changed)
        self.assertIn("yaml.safe_load(s)", out)
        self.assertEqual(out.count("yaml.safe_load(s)"), 2)

    def test_comment_line_untouched(self):
        out, changed = rewrite_yaml_safe_load("# yaml.load(x)\n")
        self.assertFalse(changed)

    def test_apply_recipe_on_disk(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.py").write_text("y = yaml.load(s)\n", encoding="utf-8")
            changed = apply_recipe("PY.YAML_LOAD", td)
            self.assertEqual(changed, [str(Path(td) / "a.py")])
            self.assertIn("yaml.safe_load", (Path(td) / "a.py").read_text(encoding="utf-8"))

    def test_yaml_rule_in_safe_rules(self):
        self.assertIn("PY.YAML_LOAD", SAFE_RULES)


def _repo():
    return RepoConfig(id="repo-a", language="python", url="git@x:t/r.git",
                      build=BuildCfg(tool="pip", command="pip wheel ."), scan=ScanCfg(), testable=True)


class TestGate(unittest.TestCase):
    def _ctx(self, comp=Completeness.FULL):
        return RunContext(repo_id="r", language="python", sha="a" * 40, completeness=comp,
                          missing_scopes=["构建"])

    def _f(self, sev=Severity.HIGH, is_new=True, triage=Triage.T1):
        f = Finding(source="CVE-1", source_type="trivy", severity=sev, repo_id="r", dep_name="x",
                    dep_version="1.0", fixed_version="1.1")
        f.is_new = is_new
        f.triage = triage
        return f

    def test_full_no_new_high_passes(self):
        ok, _ = gate(self._ctx(), [self._f(is_new=False)])
        self.assertTrue(ok)

    def test_new_high_blocks(self):
        ok, reasons = gate(self._ctx(), [self._f()])
        self.assertFalse(ok)
        self.assertTrue(any("新增高危" in r for r in reasons))

    def test_partial_blocks(self):
        ok, reasons = gate(self._ctx(Completeness.PARTIAL), [self._f(is_new=False)])
        self.assertFalse(ok)
        self.assertTrue(any("PARTIAL" in r for r in reasons))

    def test_failed_blocks(self):
        ok, _ = gate(self._ctx(Completeness.FAILED), [])
        self.assertFalse(ok)


class TestMetrics(unittest.TestCase):
    def test_compute(self):
        issues = {
            "k1": {"severity": "HIGH", "triage": "T1", "source": "CVE-1", "state": "closed",
                   "first_detected": "2026-12-01T10:00:00",
                   "history": [{"ts": "2026-12-01T12:00:00", "to": "verified_pending_merge"}]},
            "k2": {"severity": "HIGH", "triage": "T1", "source": "PY.YAML_LOAD", "state": "closed",
                   "first_detected": "2026-12-01T10:00:00",
                   "history": [{"ts": "2026-12-01T13:00:00", "to": "verified_pending_merge"}]},
            "k3": {"severity": "MEDIUM", "triage": "T0", "source": "CVE-2", "state": "open",
                   "first_detected": "2026-12-02T10:00:00", "history": []},
        }
        m = compute_metrics(issues, actual_manual_hours=1.0, intercepted=2)
        self.assertEqual(m["标准工时折算项数"], {"依赖升级": 1, "规则化代码修复": 1})
        self.assertEqual(m["交付节省人工(小时)"], round(1.5 + 0.5 - 1.0, 1))  # 1.0
        self.assertEqual(m["高危修复时长·已验证(小时均值)"], 2.5)  # 2h 与 3h 均值
        self.assertEqual(m["发版前拦截(高危项)"], 2)


class TestT2Plan(unittest.TestCase):
    def test_plan_sections(self):
        f = Finding(source="CVE-2026-1001", source_type="trivy", severity=Severity.HIGH, repo_id="repo-a",
                    dep_name="org.spring:spring-x", dep_version="5.3.1", fixed_version="6.1.5",
                    description="RCE", reference="https://example/x")
        f.triage = Triage.T2
        md = generate_t2_plan([f], _repo())
        for sec in ("风险解释", "改动清单", "验证步骤", "回滚方式"):
            self.assertIn(sec, md)
        self.assertIn("跨 major", md)
        self.assertIn("org.spring:spring-x", md)


class TestParseRemote(unittest.TestCase):
    def test_ssh_gitlab(self):
        self.assertEqual(parse_remote("git@intranet:team/repo-a.git"),
                         ("gitlab", "https://intranet", "team/repo-a"))

    def test_https_github(self):
        self.assertEqual(parse_remote("https://github.com/123qq456/fixreview.git"),
                         ("github", "https://github.com", "123qq456/fixreview"))

    def test_invalid(self):
        from fixreview.gitclient import GitHostingError
        with self.assertRaises(GitHostingError):
            parse_remote("not-a-url")


if __name__ == "__main__":
    unittest.main()
