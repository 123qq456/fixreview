# -*- coding: utf-8 -*-
"""扫描器:SonarQube(代码质量)与 Trivy(组件漏洞 SCA)。

适配层设计:本模块只负责「调用 + 解析」,解析函数(parse_*)为纯函数、
可单测;外部工具缺失或执行失败抛 ScannerError,由编排器降级为
PARTIAL(设计文档 §3.2),绝不让失败冒充零风险。
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.parse
import urllib.request
from typing import List, Optional

from .config import ScanCfg
from .models import Finding, Severity

SONAR_SEVERITY_MAP = {
    "BLOCKER": Severity.CRITICAL,
    "CRITICAL": Severity.HIGH,
    "MAJOR": Severity.MEDIUM,
    "MINOR": Severity.LOW,
    "INFO": Severity.LOW,
}


class ScannerError(RuntimeError):
    pass


def _run(cmd: List[str], cwd: str, env: Optional[dict] = None, timeout: int = 1800) -> str:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=merged, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
        )
    except FileNotFoundError as exc:
        raise ScannerError("工具不存在:%s(%s)" % (cmd[0], exc)) from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerError("执行超时:%s" % " ".join(cmd[:3])) from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-5:]
        raise ScannerError("执行失败(%s):%s" % (cmd[0], " | ".join(tail)))
    return proc.stdout


# ── SonarQube ────────────────────────────────────────────────────────────
def parse_sonar_issues(raw: list, repo_id: str) -> List[Finding]:
    """解析 SonarQube /api/issues/search 的 issues 数组。"""
    out = []
    for it in raw or []:
        sev = SONAR_SEVERITY_MAP.get((it.get("severity") or "").upper(), Severity.LOW)
        out.append(
            Finding(
                source=it.get("rule", ""),
                source_type="sonar",
                severity=sev,
                repo_id=repo_id,
                location="%s:%s" % (it.get("component", ""), it.get("line", "")),
                description=it.get("message", ""),
            )
        )
    return out


class SonarScanner:
    """通过 SonarQube Web API 拉取扫描结果(需先由 CI 执行 sonar-scanner)。"""

    def __init__(self, cfg: ScanCfg, base_url: str, token: str = ""):
        if not cfg.project_key:
            raise ScannerError("SonarQube project_key 未配置")
        if not base_url:
            raise ScannerError("SonarQube base_url 未提供")
        self.cfg = cfg
        self.base_url = base_url.rstrip("/")
        self.token = token

    def fetch(self, repo_id: str) -> List[Finding]:
        query = urllib.parse.urlencode(
            {"componentKeys": self.cfg.project_key, "ps": 500, "impactSeverities": "BLOCKER,CRITICAL,MAJOR,MINOR,INFO"}
        )
        url = "%s/api/issues/search?%s" % (self.base_url, query)
        req = urllib.request.Request(url)
        if self.token:
            import base64

            b64 = base64.b64encode(("%s:" % self.token).encode()).decode()
            req.add_header("Authorization", "Basic %s" % b64)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise ScannerError("SonarQube API 调用失败:%s" % exc) from exc
        return parse_sonar_issues(payload.get("issues") or [], repo_id)


# ── Trivy ────────────────────────────────────────────────────────────────
def parse_trivy_json(payload: dict, repo_id: str, layer: str) -> List[Finding]:
    """解析 trivy --format json 输出(layer: fs / artifact / image)。"""
    out = []
    for result in payload.get("Results") or []:
        target = result.get("target", "")
        for vuln in result.get("Vulnerabilities") or []:
            out.append(
                Finding(
                    source=vuln.get("VulnerabilityID", ""),
                    source_type="trivy",
                    severity=Severity.parse(vuln.get("Severity", "")),
                    repo_id=repo_id,
                    location="%s %s" % (vuln.get("PkgName", ""), vuln.get("InstalledVersion", "")),
                    dep_name=vuln.get("PkgName", ""),
                    dep_version=vuln.get("InstalledVersion", ""),
                    fixed_version=vuln.get("FixedVersion", "") or "",
                    description=vuln.get("Title", "") or "",
                    reference=(vuln.get("PrimaryURL") or ""),
                )
            )
    _ = layer  # 供报告呈现「依赖清单/产物/镜像」口径,这里仅透传
    return out


class TrivyScanner:
    """trivy fs / artifact 扫描;漏洞库快照固定(--skip-db-update + 本地 DB)。"""

    def __init__(self, cfg: ScanCfg, db_dir: str = "", severities: Optional[List[str]] = None):
        self.cfg = cfg
        self.db_dir = db_dir
        self.severities = severities or cfg.severities

    def _base_cmd(self) -> List[str]:
        cmd = ["trivy", "--skip-db-update", "--quiet", "--format", "json"]
        if self.severities:
            cmd += ["--severity", ",".join(self.severities)]
        if self.db_dir:
            cmd += ["--cache-dir", self.db_dir]
        return cmd

    def scan_target(self, target: str, repo_id: str, layer: str) -> List[Finding]:
        cmd = self._base_cmd() + (["image", target] if layer == "image" else ["fs", target])
        stdout = _run(cmd, cwd=os.path.dirname(target) or ".", timeout=3600)
        try:
            payload = json.loads(stdout or "{}")
        except json.JSONDecodeError as exc:
            raise ScannerError("Trivy 输出解析失败:%s" % exc) from exc
        return parse_trivy_json(payload, repo_id, layer)

    def scan_fs(self, workspace: str, repo_id: str) -> List[Finding]:
        return self.scan_target(workspace, repo_id, "fs")

    def scan_artifact(self, artifact: str, repo_id: str) -> List[Finding]:
        return self.scan_target(artifact, repo_id, "artifact")

    def scan_image(self, ref: str, repo_id: str) -> List[Finding]:
        return self.scan_target(ref, repo_id, "image")
