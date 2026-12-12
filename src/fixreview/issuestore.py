# -*- coding: utf-8 -*-
"""问题库:JSON 文件起步,生命周期状态机(设计文档 §3.7)。

    open → classified(T1/T2/T0) → fix_pr → verified_pending_merge → closed(合并)
                                      └→ fix_failed(带原因) → owner_action(人工)
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

from .models import Finding, State

TRANSITIONS: Dict[State, List[State]] = {
    State.OPEN: [State.CLASSIFIED],
    State.CLASSIFIED: [State.FIX_PR, State.OWNER_ACTION],
    State.FIX_PR: [State.VERIFIED_PENDING_MERGE, State.FIX_FAILED],
    State.VERIFIED_PENDING_MERGE: [State.CLOSED],
    State.FIX_FAILED: [State.OWNER_ACTION],
    State.OWNER_ACTION: [State.CLOSED],
    State.CLOSED: [],
}


class IssueStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.data = {"issues": {}}
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def upsert_run(self, findings: List[Finding]) -> List[str]:
        """按 dedup_key 入库/更新;新问题置 open,已有问题保留状态。"""
        changed = []
        for f in findings:
            key = f.dedup_key
            rec = self.data["issues"].get(key)
            if rec is None:
                self.data["issues"][key] = {
                    "repo": f.repo_id,
                    "source": f.source,
                    "location": f.location or "%s %s" % (f.dep_name, f.dep_version),
                    "severity": f.severity.value,
                    "triage": f.triage.value,
                    "state": State.CLASSIFIED.value,  # 扫描产出即已分级
                    "first_detected": _now(),
                    "history": [{"ts": _now(), "from": "open", "to": "classified"}],
                }
                changed.append(key)
            else:
                rec["severity"] = f.severity.value
                rec["triage"] = f.triage.value
        return changed

    def state(self, key: str) -> State:
        rec = self.data["issues"].get(key)
        return State(rec["state"]) if rec else State.OPEN

    def transition(self, key: str, to: State, reason: str = "") -> None:
        frm = self.state(key)
        if to not in TRANSITIONS[frm]:
            raise ValueError("非法状态迁移:%s → %s(key=%s)" % (frm.value, to.value, key))
        rec = self.data["issues"][key]
        rec["state"] = to.value
        rec["history"].append({"ts": _now(), "from": frm.value, "to": to.value, "reason": reason})

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")

    def open_high_risk(self, repo_id: str = "") -> List[dict]:
        out = []
        for key, rec in self.data["issues"].items():
            if repo_id and rec.get("repo") != repo_id:
                continue
            if rec["state"] not in (State.CLOSED.value,) and rec.get("severity") in ("CRITICAL", "HIGH"):
                out.append({"key": key, **{k: v for k, v in rec.items() if k != "history"}})
        return out


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")
