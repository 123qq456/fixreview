# -*- coding: utf-8 -*-
"""内置依赖漏洞扫描(SCA):零外部工具,替代 Trivy 的核心能力。

流程:解析依赖清单(pom.xml / requirements*.txt / pyproject.toml)→
OSV 漏洞库批量查询(可配内网镜像/离线库)→ 产出统一 Finding(含修复版本)。

同口径保证:查询结果按「生态:包:版本」缓存为本地 JSON 快照,
基线与复扫默认复用同一快照(--refresh-db 才更新),对应设计文档 §3.2。
"""
from __future__ import annotations

import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import Finding, Severity

DEFAULT_OSV_ENDPOINT = "https://api.osv.dev/v1/querybatch"

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "build", "target", "dist", ".tox"}


class OSCAError(RuntimeError):
    pass


# ── 依赖清单解析(纯函数,可单测) ────────────────────────────────────────
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*([=~<>!]=|===|==|~=|>=|<=|>|<)?\s*([^\s#;]+)?")


def _exact(op: str, ver: str) -> str:
    """只有精确锁定(== / === / 无操作符的版本)才可查库;区间约束(>=/^/~)返回 ''。"""
    ver = (ver or "").strip().strip("\"'")
    if op in ("==", "===", "") and re.match(r"^\d", ver or ""):
        return ver
    return ""


def parse_requirements_text(text: str) -> List[Tuple[str, str]]:
    """requirements*.txt → [(包名, 精确锁定版本)];未锁定记版本为 ''。"""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "-r", "--")):
            continue
        m = REQ_LINE.match(line)
        if m and m.group(1):
            out.append((m.group(1), _exact(m.group(2) or "", m.group(3) or "")))
    return out


def parse_pyproject_text(text: str) -> List[Tuple[str, str]]:
    """pyproject.toml(PEP621 dependencies 数组 与 poetry 表)→ [(包名, 精确版本)]。"""
    out: List[Tuple[str, str]] = []
    section = ""
    in_array = False
    dep_item = re.compile(r"^[\"']([A-Za-z0-9_.\-]+)\s*([=~<>!]=|===|==|~=|>=|<=|>|<)?\s*([^\s\"',#]+)[\"'],?$")
    for line in text.splitlines():
        t = line.strip()
        if t.startswith("["):
            section, in_array = t, False
            continue
        if not t or t.startswith("#"):
            continue
        if section == "[project]":
            if in_array:
                if t.startswith("]"):
                    in_array = False
                else:
                    m = dep_item.match(t)
                    if m:
                        out.append((m.group(1), _exact(m.group(2) or "", m.group(3) or "")))
            elif t.startswith("dependencies"):
                rhs = t.split("=", 1)[1] if "=" in t else ""
                for m in re.finditer(
                        r"[\"']([A-Za-z0-9_.\-]+)\s*([=~<>!]=|===|==|~=|>=|<=|>|<)?\s*([^\s\"',]+)[\"']", rhs):
                    out.append((m.group(1), _exact(m.group(2) or "", m.group(3) or "")))
                in_array = not rhs.rstrip().endswith("]")
        elif section == "[tool.poetry.dependencies]":
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*=\s*(.+)$", t)
            if not m:
                continue
            value = m.group(2).strip()
            vm = re.match(r"^(\^|~|>=|<=|>|<|==)?\{?\s*(?:version\s*=\s*)?[\"']([^\"']+)", value)
            if vm:
                out.append((m.group(1), _exact(vm.group(1) or "", vm.group(2))))
    return out


def parse_pom_text(text: str) -> List[Tuple[str, str]]:
    """pom.xml 直接依赖(含 ${prop} 版本解析,尽力而为)。"""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise OSCAError("pom.xml 解析失败:%s" % exc) from exc
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    props = {}
    for el in root.iter("%sproperties" % ns):
        for p in el:
            props[p.tag.replace(ns, "")] = (p.text or "").strip()
    out = []
    deps = root.find("%sdependencies" % ns)
    if deps is None:
        return out
    for dep in deps.findall("%sdependency" % ns):
        g = (dep.findtext("%sgroupId" % ns) or "").strip()
        a = (dep.findtext("%sartifactId" % ns) or "").strip()
        v = (dep.findtext("%sversion" % ns) or "").strip()
        if v.startswith("${") and v.endswith("}"):
            v = props.get(v[2:-1], "")
        if g and a and v and not v.startswith("$"):
            out.append(("%s:%s" % (g, a), v))
    return out


def collect_dependencies(workspace: str) -> List[Tuple[str, str, str]]:
    """扫描工作区 → [(生态, 包名, 版本)]。生态:Maven / PyPI。"""
    found: Dict[str, Tuple[str, str, str]] = {}
    root = Path(workspace)
    files = list(root.rglob("requirements*.txt")) + list(root.rglob("pyproject.toml"))
    for path in files:
        if any(p in SKIP_DIRS for p in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        pairs = parse_requirements_text(text) if path.suffix == ".txt" else parse_pyproject_text(text)
        for name, ver in pairs:
            found.setdefault("PyPI:%s" % _norm(name), ("PyPI", _norm(name), ver))
    poms = [p for p in root.rglob("pom.xml") if not any(x in SKIP_DIRS for x in p.parts)]
    for pom in poms[:3]:  # 聚合工程只看前 3 个(父 POM 优先)
        try:
            for name, ver in parse_pom_text(pom.read_text(encoding="utf-8")):
                found.setdefault("Maven:%s" % name, ("Maven", name, ver))
        except OSCAError:
            continue
    return list(found.values())


def _norm(name: str) -> str:
    return re.sub(r"[-_]+", "-", name.strip().lower())


# ── OSV 查询与快照 ───────────────────────────────────────────────────────
def osv_query_batch(packages: List[Tuple[str, str, str]], endpoint: str = DEFAULT_OSV_ENDPOINT,
                    timeout: int = 120) -> Dict[str, list]:
    """OSV querybatch:返回 {'生态:包:版本': [vuln, ...]}。"""
    queries = [{"package": {"name": name, "ecosystem": "PyPI" if eco == "PyPI" else "Maven"},
                "version": ver} for eco, name, ver in packages]
    payload = json.dumps({"queries": queries}).encode()
    req = urllib.request.Request(endpoint, data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise OSCAError("OSV 漏洞库不可达(%s):%s" % (endpoint, exc)) from exc
    out = {}
    for (eco, name, ver), result in zip(packages, data.get("results") or []):
        key = "%s:%s:%s" % (eco, name, ver)
        out[key] = result.get("vulns") or []
    return out


def fixed_version_of(vuln: dict, eco: str, name: str) -> str:
    """从 OSV affected.ranges[].events[].fixed 取官方声明的修复版本(最保守取最小)。"""
    versions = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name", "").lower() != name.lower() or pkg.get("ecosystem") != eco:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    versions.append(ev["fixed"])
    return min(versions) if versions else ""


def fetch_vuln_details(vuln_ids: List[str], base_endpoint: str = "https://api.osv.dev/v1",
                       timeout: int = 60) -> Dict[str, dict]:
    """querybatch 只返回轻量记录,逐条拉取完整详情(affected/severity,含修复版本)。"""
    out: Dict[str, dict] = {}
    for vid in vuln_ids:
        url = base_endpoint.rstrip("/") + "/vulns/" + urllib.parse.quote(vid, safe="")
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                out[vid] = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise OSCAError("OSV 详情拉取失败(%s):%s" % (vid, exc)) from exc
    return out


def osv_severity(vuln: dict) -> Severity:
    # 1) GitHub/OSV database_specific.severity(CRITICAL/HIGH/MODERATE/LOW)
    label = (vuln.get("database_specific") or {}).get("severity", "")
    if label:
        return Severity.parse(label)
    # 2) CVSS 向量兜底:机密性/完整性全损影响按 HIGH
    for sev in vuln.get("severity") or []:
        score = sev.get("score") or ""
        if "/C:H" in score or "/I:H" in score:
            return Severity.HIGH
    return Severity.MEDIUM  # 未评级按中危呈现,不降级为低危


class VulnSnapshot:
    """本地漏洞库快照:query 结果 + 漏洞详情,基线/复扫同口径。"""

    def __init__(self, db_dir: str):
        self.path = Path(db_dir) / "osv_snapshot.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def get(self, key: str):
        return self.data.get(key)

    def update(self, results: Dict[str, object]) -> None:
        self.data.update(results)
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")

    @property
    def digest(self) -> str:
        n = sum(1 for k in self.data if k.startswith("vuln:"))
        return "osv-snapshot-%d-advisories" % n


def scan_dependencies(workspace: str, repo_id: str, db_dir: str = ".fixreview_db",
                      endpoint: str = DEFAULT_OSV_ENDPOINT, refresh: bool = False) -> Tuple[List[Finding], str]:
    """内置 SCA 主入口:依赖清单 + OSV 快照 → Finding 列表。"""
    packages = collect_dependencies(workspace)
    snap = VulnSnapshot(db_dir)
    todo = [(eco, name, ver) for eco, name, ver in packages
            if refresh or snap.get("%s:%s:%s" % (eco, name, ver)) is None]
    if todo:
        snap.update(osv_query_batch(todo, endpoint))
    # 详情缺失时独立补拉(与 query 缓存解耦)
    ids = {v.get("id") for lst in snap.data.values()
           if isinstance(lst, list) for v in lst if isinstance(v, dict) and v.get("id")}
    missing = [i for i in ids if refresh or snap.get("vuln:%s" % i) is None]
    if missing:
        base = endpoint.rsplit("/", 1)[0]  # .../v1/querybatch → .../v1
        snap.update({"vuln:%s" % k: v for k, v in fetch_vuln_details(missing, base).items()})
    findings: List[Finding] = []
    for eco, name, ver in packages:
        key = "%s:%s:%s" % (eco, name, ver)
        for light in snap.get(key) or []:
            vid = light.get("id") if isinstance(light, dict) else None
            vuln = snap.get("vuln:%s" % vid) if vid else None
            if not vuln:
                continue  # 详情缺失(库不可达中途失败)不计入,避免误报口径
            aliases = [vuln.get("id")] + (vuln.get("aliases") or [])
            cve = next((a for a in aliases if a.startswith("CVE")), vuln.get("id", ""))
            findings.append(
                Finding(
                    source=cve, source_type="trivy",  # 复用依赖类口径与分级链路
                    severity=osv_severity(vuln), repo_id=repo_id,
                    location="%s %s" % (name, ver), dep_name=name, dep_version=ver,
                    fixed_version=fixed_version_of(vuln, eco, name),
                    description=vuln.get("summary", "") or vuln.get("id", ""),
                    reference=(vuln.get("references") or [{}])[0].get("url", ""),
                )
            )
    return findings, snap.digest
