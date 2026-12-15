# -*- coding: utf-8 -*-
"""Git 与 OpenRewrite 执行封装:修复分支上的提交流水线(设计文档 §3.4 T1)。

fix-bot 只推分支、开 MR,无合并权限;所有 git 操作 check=True,失败即抛错。
"""
from __future__ import annotations

import subprocess
from typing import List, Optional


def _git(args: List[str], workspace: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git"] + args, cwd=workspace, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=check)


def push_branch(workspace: str, branch: str, remote: str = "origin") -> str:
    _git(["push", remote, branch], workspace)
    return branch


def commit_changes(workspace: str, message: str, paths: Optional[List[str]] = None) -> str:
    if paths:
        _git(["add", "--"] + paths, workspace)
    else:
        _git(["add", "-A"], workspace)
    _git(["commit", "-m", message], workspace)
    return _git(["rev-parse", "HEAD"], workspace).stdout.strip()


def run_openrewrite(workspace: str, command: str, timeout: int = 3600) -> dict:
    """在修复分支上执行 OpenRewrite 命令并提交改动。

    command 来自 fixes.openrewrite_upgrade_command(目标版本已锁定为官方修复版本)。
    返回 {ok, commit, log_tail};diff 复核可独立复现(recipe + 版本入库,§6)。
    """
    proc = subprocess.run(command, shell=True, cwd=workspace, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    log_tail = "\n".join(((proc.stdout or "") + (proc.stderr or "")).splitlines()[-15:])
    if proc.returncode != 0:
        return {"ok": False, "commit": "", "log_tail": log_tail}
    status = _git(["status", "--porcelain"], workspace)
    if not status.stdout.strip():
        return {"ok": True, "commit": "", "log_tail": "no changes", "changed": []}
    changed = [l[3:].strip() for l in status.stdout.splitlines() if l.strip()]
    commit = commit_changes(workspace, "fix: OpenRewrite dependency upgrade\n\n%s" % command)
    return {"ok": True, "commit": commit, "log_tail": log_tail, "changed": changed}


def remote_url(workspace: str, remote: str = "origin") -> str:
    return _git(["remote", "get-url", remote], workspace).stdout.strip()
