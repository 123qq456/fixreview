# -*- coding: utf-8 -*-
"""Git 托管 API 客户端(GitLab / GitHub):MR/PR 创建与 CI 状态回读。

fix-bot 权限边界(设计文档 §3.6):只创建 MR/PR,不提供合并接口;
token 从环境变量读取(FIXREVIEW_MR_TOKEN),不落配置文件。
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from typing import Optional, Tuple


class GitHostingError(RuntimeError):
    pass


def parse_remote(url: str) -> Tuple[str, str, str]:
    """解析远端地址 → (hosting, api_base, project)。

    支持:git@host:group/repo.git 与 https://host/group/repo.git(-sufix)
    """
    url = (url or "").strip()
    m = re.match(r"^git@([^:]+):(.+?)(?:\.git)?$", url)
    if m:
        host, project = m.group(1), m.group(2)
        scheme = "https://"
    else:
        m = re.match(r"^(https?://)([^/]+)/(.+?)(?:\.git)?/?$", url)
        if not m:
            raise GitHostingError("无法解析远端地址:%s" % url)
        scheme, host, project = m.group(1), m.group(2), m.group(3)
    project = "/".join(p for p in project.split("/") if p)
    hosting = "gitlab" if not host.startswith("github") else "github"
    api = "%s%s" % (scheme, host)
    return hosting, api, project


def _request(method: str, url: str, token: str, payload: Optional[dict] = None, timeout: int = 60) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("PRIVATE-TOKEN", token)      # GitLab
        req.add_header("Authorization", "Bearer %s" % token)  # GitHub
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise GitHostingError("HTTP %s %s:%s" % (exc.code, url, detail)) from exc
    except Exception as exc:
        raise GitHostingError("请求失败 %s:%s" % (url, exc)) from exc


class GitLabClient:
    def __init__(self, api_base: str, token: str):
        self.api = api_base.rstrip("/")
        self.token = token

    def project_path(self, project: str) -> str:
        return urllib.parse.quote(project, safe="")

    def create_mr(self, project: str, source: str, target: str, title: str, description: str) -> dict:
        url = "%s/api/v4/projects/%s/merge_requests" % (self.api, self.project_path(project))
        payload = {"source_branch": source, "target_branch": target,
                   "title": title, "description": description, "remove_source_branch": False}
        return _request("POST", url, self.token, payload)

    def mr_status(self, project: str, source: str) -> Tuple[str, str]:
        """返回 (merge_status, web_url):可合并/不可合并 + MR 链接。"""
        url = "%s/api/v4/projects/%s/merge_requests?state=opened&source_branch=%s" % (
            self.api, self.project_path(project), urllib.parse.quote(source))
        rows = _request("GET", url, self.token)
        if not rows:
            return "missing", ""
        mr = rows[0]
        return ("can_merge" if mr.get("merge_status") == "can_be_merged" and not mr.get("has_conflicts")
                else "conflict"), mr.get("web_url", "")

    def pipeline_status(self, project: str, ref: str) -> Tuple[str, str]:
        """返回 (status, web_url):success/failed/pending/missing。"""
        url = "%s/api/v4/projects/%s/pipelines?ref=%s&per_page=1" % (
            self.api, self.project_path(project), urllib.parse.quote(ref))
        rows = _request("GET", url, self.token)
        if not rows:
            return "missing", ""
        return rows[0].get("status", "unknown"), rows[0].get("web_url", "")


class GitHubClient:
    def __init__(self, token: str, api_base: str = "https://api.github.com"):
        self.api = api_base.rstrip("/")
        self.token = token

    def create_pr(self, project: str, head: str, base: str, title: str, body: str) -> dict:
        url = "%s/repos/%s/pulls" % (self.api, project)
        return _request("POST", url, self.token, {"head": head, "base": base, "title": title, "body": body})

    def checks_status(self, project: str, ref: str) -> Tuple[str, str]:
        """聚合 check-runs / statuses → (success/failed/pending/missing, 链接)。"""
        rows = _request("GET", "%s/repos/%s/commits/%s/check-runs" % (self.api, project, ref), self.token)
        runs = rows.get("check_runs") or []
        if not runs:
            return "missing", "https://github.com/%s/actions" % project
        statuses = {r.get("conclusion") or r.get("status") for r in runs}
        if "failure" in statuses or "timed_out" in statuses:
            return "failed", runs[0].get("html_url", "")
        if statuses <= {"success", "skipped", "neutral"}:
            return "success", runs[0].get("html_url", "")
        return "pending", runs[0].get("html_url", "")


def client_for(remote_url: str, token: Optional[str] = None):
    hosting, api, project = parse_remote(remote_url)
    token = token or os.environ.get("FIXREVIEW_MR_TOKEN", "")
    if hosting == "gitlab":
        return GitLabClient(api, token), project
    return GitHubClient(token), project


def create_mr_for_fix(remote_url: str, branch: str, target: str, title: str, description: str,
                      token: Optional[str] = None) -> dict:
    """在修复分支上创建 MR/PR(不合并),返回含 web 链接的字典。"""
    cli, project = client_for(remote_url, token)
    if isinstance(cli, GitLabClient):
        mr = cli.create_mr(project, branch, target, title, description)
        return {"web_url": mr.get("web_url", ""), "iid": mr.get("iid"), "hosting": "gitlab"}
    pr = cli.create_pr(project, branch, target, title, description)
    return {"web_url": pr.get("html_url", ""), "iid": pr.get("number"), "hosting": "github"}


def ci_status(remote_url: str, ref: str, token: Optional[str] = None) -> Tuple[str, str]:
    """回读修复分支 CI 状态(设计文档 §2.1 ⑦)。"""
    cli, project = client_for(remote_url, token)
    if isinstance(cli, GitLabClient):
        return cli.pipeline_status(project, ref)
    return cli.checks_status(project, ref)
