# -*- coding: utf-8 -*-
"""构建执行器:按语言分流构建、依赖树解析、制品归档(设计文档 §3.2、§3.1)。

- Java:Maven,私库地址经 settings_file(-s)显式传入,凭据由 CI 注入;
- Python:pip / poetry,内网源经 index_url(PIP_INDEX_URL)传入;
- 构建失败不阻断流水线:降级为「依赖解析扫描」,完整度记 PARTIAL;
- 制品按「仓库 + 运行 SHA」归档制品库,报告附只读下载地址。
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .config import ArtifactRepoCfg, RepoConfig

MAVEN_NODE = re.compile(r"([\w\.\-]+):([\w\.\-]+):(?:jar|war|pom|test-jar):([^:]+):(\w+)")


@dataclass
class BuildResult:
    ok: bool
    artifacts: List[str] = field(default_factory=list)
    log_tail: str = ""
    error: str = ""


def _env_for(repo: RepoConfig) -> dict:
    env = {}
    if repo.language == "python" and repo.build.index_url:
        env["PIP_INDEX_URL"] = repo.build.index_url
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def run_build(repo: RepoConfig, workspace: str, timeout: int = 3600) -> BuildResult:
    """执行配置中的构建命令(尽力而为:失败返回 ok=False,不抛异常)。"""
    cmd = repo.build.command.split()
    env = dict(os.environ)
    env.update(_env_for(repo))
    try:
        proc = subprocess.run(
            cmd, cwd=workspace, env=env, capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError as exc:
        return BuildResult(ok=False, error="构建命令不存在:%s" % cmd[0])
    except subprocess.TimeoutExpired:
        return BuildResult(ok=False, error="构建超时(%ss)" % timeout)
    tail = "\n".join((proc.stdout or "").splitlines()[-20:])
    if proc.returncode != 0:
        return BuildResult(ok=False, log_tail=tail, error="构建退出码 %s" % proc.returncode)
    artifacts: List[str] = []
    for pattern in repo.build.artifacts:
        artifacts.extend(sorted(glob.glob(os.path.join(workspace, pattern))))
    return BuildResult(ok=True, artifacts=artifacts, log_tail=tail)


# ── 依赖树解析(修复点选择依据:优先在直接依赖上收敛版本) ────────────────
@dataclass
class DepNode:
    name: str            # group:artifact 或 python 包名(规范化)
    version: str
    depth: int           # 1 = 直接依赖
    parent: str = ""


def parse_maven_tree(text: str) -> Dict[str, DepNode]:
    """解析 `mvn dependency:tree` 输出(含 [INFO] 前缀与 +- / \\- 树形符号)。"""
    nodes: Dict[str, DepNode] = {}
    parents: Dict[int, str] = {}
    for line in text.splitlines():
        line = line.replace("[INFO] ", "", 1) if "[INFO] " in line else line
        m = re.search(r"([ +|\\\-]*)([+\-\\]?)-?\s*", line) if False else None
        # 定位树形符号 +- / \-
        tm = re.search(r"([| +\\\-]*)([+\\])-\s*(.*)$", line)
        if not tm:
            continue
        prefix, branch, rest = tm.group(1), tm.group(2), tm.group(3)
        nm = MAVEN_NODE.search(rest)
        if not nm:
            continue
        group, artifact, version, _scope = nm.groups()
        name = "%s:%s" % (group, artifact)
        depth = prefix.count(" |") + prefix.count("  ") + 1 if prefix else 1
        depth = max(1, len(prefix) // 3 + 1)
        parent = parents.get(depth - 1, "")
        nodes[name] = DepNode(name=name, version=version, depth=depth, parent=parent)
        parents[depth] = name
    return nodes


def parse_pip_tree(text: str) -> Dict[str, DepNode]:
    """解析 `pipdeptree -l` 输出;退化为 `pip freeze` 时全部记为直接依赖。"""
    nodes: Dict[str, DepNode] = {}
    indirect = False
    last_direct = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        if re.match(r"^[\w\-.]+==[\w.]+$", line.strip()):  # freeze 形态
            name, _, ver = line.strip().partition("==")
            key = _norm(name)
            nodes[key] = DepNode(name=key, version=ver, depth=1)
            last_direct = key
            continue
        tm = re.match(r"^([│├└─\s]*)([│├└]+[─\s]*)?(.+?)==([\w.\-]+)", line)
        if not tm:
            # pipdeptree -l 平铺形态:"parent==1.0" / "  └── child==0.1" 前缀已含层级
            sm = re.match(r"^(\s*)([\w\-.]+)==([\w.\-]+)", line)
            if not sm:
                continue
            indent, name, ver = sm.groups()
            key = _norm(name)
            if indent:
                nodes[key] = DepNode(name=key, version=ver, depth=2, parent=last_direct)
            else:
                nodes[key] = DepNode(name=key, version=ver, depth=1)
                last_direct = key
            continue
        indent, _branch, name, ver = tm.group(1), tm.group(2), tm.group(3), tm.group(4)
        key = _norm(name)
        indirect = bool(indent.strip() or "└" in line or "├" in line)
        nodes[key] = DepNode(name=key, version=ver, depth=2 if indirect else 1, parent=last_direct if indirect else "")
        if not indirect:
            last_direct = key
    return nodes


def _norm(name: str) -> str:
    return re.sub(r"[-_]+", "-", name.strip().lower())


def annotate(findings: list, dep_index: Dict[str, DepNode]) -> None:
    """为依赖类问题回填 直接/传递 与依赖路径。"""
    for f in findings:
        if f.source_type != "trivy" or not f.dep_name:
            continue
        node = dep_index.get(_norm(f.dep_name)) or dep_index.get(f.dep_name)
        if node is None:
            f.direct = None  # 未能定位(依赖树缺失/降级)
            continue
        f.direct = node.depth == 1
        path = [node.name]
        cur = node
        while cur.parent and cur.parent not in path:
            path.append(cur.parent)
            cur = dep_index.get(cur.parent, cur)
            if cur.parent == cur.name:
                break
        f.dep_path = tuple(reversed(path))


# ── 制品归档 ─────────────────────────────────────────────────────────────
def publish_artifacts(
    cfg: ArtifactRepoCfg, repo_id: str, sha: str, files: List[str], upload: bool = False
) -> List[str]:
    """生成制品只读下载地址;upload=True 时尝试 PUT 上传(适配 Nexus 布局)。

    上传凭据来自环境变量 FIXREVIEW_REPO_USER / FIXREVIEW_REPO_TOKEN,
    不写入配置文件与代码仓(设计文档 §3.6)。
    """
    urls: List[str] = []
    for f in files:
        name = os.path.basename(f)
        url = cfg.download_url(repo_id, sha, name)
        urls.append(url)
        if upload:
            _upload(f, url)
    return urls


def _upload(local_path: str, url: str) -> None:
    import urllib.request

    user = os.environ.get("FIXREVIEW_REPO_USER", "")
    token = os.environ.get("FIXREVIEW_REPO_TOKEN", "")
    req = urllib.request.Request(url, data=open(local_path, "rb").read(), method="PUT")
    if user:
        import base64

        req.add_header("Authorization", "Basic %s" % base64.b64encode(("%s:%s" % (user, token)).encode()).decode())
    try:
        urllib.request.urlopen(req, timeout=600)
    except Exception as exc:  # 上传失败不阻断报告生成,地址仍记录待补传
        raise RuntimeError("制品上传失败 %s:%s" % (url, exc)) from exc
