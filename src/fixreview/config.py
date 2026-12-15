# -*- coding: utf-8 -*-
"""接入配置加载与校验(设计文档 §3.1、附录 A)。

配置形态:v1 为 YAML 配置文件(随配置仓入库、MR 评审留痕);配置页面
(表单化维护、同一数据模型)为后续扩展,不改变本模块的数据结构。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    raise ImportError("需要 PyYAML:pip install pyyaml") from exc


class ConfigError(ValueError):
    pass


ALLOWED_TOOLS = {
    "java": {"maven"},
    "python": {"pip", "poetry"},
}


@dataclass
class BuildCfg:
    tool: str
    command: str
    settings_file: str = ""    # Java:含内网 Maven 私库地址的 settings.xml(凭据由 CI 注入)
    index_url: str = ""        # Python:内网 PyPI 源
    artifacts: List[str] = field(default_factory=list)
    jdk: str = ""
    python: str = ""


@dataclass
class ScanCfg:
    project_key: str = ""
    quality_profile: str = ""
    severities: List[str] = field(default_factory=lambda: ["HIGH", "CRITICAL"])
    scan_artifacts: bool = True
    scan_image: Optional[str] = None
    engine: str = "auto"  # auto | builtin | external(auto:有 Trivy/Sonar 用之,否则内置)


@dataclass
class RepoConfig:
    id: str
    language: str             # java | python
    url: str
    delivery_branch: str = ""
    owner: str = ""
    build: BuildCfg = None
    scan: ScanCfg = None
    testable: bool = False    # 无测试仓库只扫描、只出方案(不自动修)


@dataclass
class ArtifactRepoCfg:
    """制品库归档(设计文档 §3.1 制品归档与下载)。"""

    url: str = ""
    path_prefix: str = "{repo}/{sha}"

    def download_url(self, repo_id: str, sha: str, filename: str) -> str:
        prefix = (self.path_prefix or "{repo}/{sha}").format(repo=repo_id, sha=sha)
        return "%s/%s/%s" % (self.url.rstrip("/"), prefix, filename)


@dataclass
class GlobalConfig:
    repos: Dict[str, RepoConfig] = field(default_factory=dict)
    artifact_repo: ArtifactRepoCfg = None

    def repo(self, repo_id: str) -> RepoConfig:
        if repo_id not in self.repos:
            raise ConfigError("未配置的仓库:%s(可用:%s)" % (repo_id, ", ".join(self.repos)))
        return self.repos[repo_id]


def _build_cfg(d: dict) -> BuildCfg:
    return BuildCfg(
        tool=d.get("tool", ""),
        command=d.get("command", ""),
        settings_file=d.get("settings_file", ""),
        index_url=d.get("index_url", ""),
        artifacts=list(d.get("artifacts") or []),
        jdk=str(d.get("jdk", "")),
        python=str(d.get("python", "")),
    )


def _scan_cfg(d: dict) -> ScanCfg:
    d = d or {}
    sonar = d.get("sonarqube") or {}
    trivy = d.get("trivy") or {}
    return ScanCfg(
        project_key=sonar.get("project_key", ""),
        quality_profile=sonar.get("quality_profile", ""),
        severities=list(trivy.get("severities") or ["HIGH", "CRITICAL"]),
        scan_artifacts=bool(trivy.get("scan_artifacts", True)),
        scan_image=trivy.get("scan_image"),
        engine=(d.get("engine") or "auto").strip().lower(),
    )


def _repo_cfg(d: dict) -> RepoConfig:
    return RepoConfig(
        id=d.get("id", ""),
        language=(d.get("language") or "").strip().lower(),
        url=d.get("url", ""),
        delivery_branch=d.get("delivery_branch", ""),
        owner=d.get("owner", ""),
        build=_build_cfg(d.get("build") or {}),
        scan=_scan_cfg(d.get("scan") or {}),
        testable=bool(d.get("testable", False)),
    )


def validate_repo(repo: RepoConfig) -> None:
    if not repo.id:
        raise ConfigError("仓库缺少 id")
    if repo.language not in ALLOWED_TOOLS:
        raise ConfigError("仓库 %s:language 必须为 java/python,当前 %r" % (repo.id, repo.language))
    if repo.build.tool not in ALLOWED_TOOLS[repo.language]:
        raise ConfigError(
            "仓库 %s:构建工具 %r 与语言 %s 不匹配(允许:%s)"
            % (repo.id, repo.build.tool, repo.language, sorted(ALLOWED_TOOLS[repo.language]))
        )
    if not repo.build.command:
        raise ConfigError("仓库 %s:缺少 build.command" % repo.id)
    if repo.language == "java" and not repo.build.settings_file:
        # 不阻断(可复用 runner 全局 settings),但给出提示性校验错误由使用方决定
        pass
    if repo.language == "python" and not repo.build.index_url:
        pass  # 同上:允许外网默认源,但内网部署应在配置中显式声明


def load_config(path: str | Path) -> GlobalConfig:
    path = Path(path)
    if not path.exists():
        raise ConfigError("配置文件不存在:%s" % path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    repos = {}
    for item in data.get("repos") or []:
        repo = _repo_cfg(item)
        if repo.id in repos:
            raise ConfigError("仓库 id 重复:%s" % repo.id)
        validate_repo(repo)
        repos[repo.id] = repo
    if not repos:
        raise ConfigError("配置中没有 repos")
    ar = data.get("artifact_repo") or {}
    cfg = GlobalConfig(
        repos=repos,
        artifact_repo=ArtifactRepoCfg(url=ar.get("url", ""), path_prefix=ar.get("path_prefix", "{repo}/{sha}")),
    )
    return cfg
