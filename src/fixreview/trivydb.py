# -*- coding: utf-8 -*-
"""Trivy 漏洞库快照管理(设计文档 §3.2):运行前预下载固定,复扫同口径。"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path


def download_db(db_dir: str) -> dict:
    """预下载漏洞库到本地目录(--download-db-only),供扫描用 --skip-db-update。"""
    Path(db_dir).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(["trivy", "image", "--cache-dir", db_dir, "--download-db-only"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
    return {"ok": proc.returncode == 0, "log_tail": "\n".join(((proc.stdout or "") + (proc.stderr or "")).splitlines()[-5:])}


def db_digest(db_dir: str) -> str:
    """读取本地漏洞库 digest(metadata.json),写入环境指纹;为空表示未固定。"""
    meta = Path(db_dir) / "metadata.json"
    if not meta.exists():
        return ""
    try:
        data = json.loads(meta.read_text(encoding="utf-8"))
    except Exception:
        return ""
    return str(data.get("Digest", ""))[:19] or "本地快照"


def scan_snapshot_info(db_dir: str) -> dict:
    digest = db_digest(db_dir)
    return {"trivy_db_digest": digest or "未固定", "db_dir": db_dir if digest else ""}
