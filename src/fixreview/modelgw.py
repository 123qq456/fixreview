# -*- coding: utf-8 -*-
"""模型网关适配(内网 / 公司批准的 OpenAI 兼容网关)。

安全边界(设计文档 §3.6):仅传输 diff、依赖坐标、规则 ID、漏洞描述,
不传整仓源码;所有事实性结论以扫描器/构建/测试为准,数字不经模型。
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Optional


def _conf() -> tuple:
    base = os.environ.get("FIXREVIEW_LLM_BASE_URL", "")
    key = os.environ.get("FIXREVIEW_LLM_API_KEY", "")
    model = os.environ.get("FIXREVIEW_LLM_MODEL", "")
    return base, key, model


def available() -> bool:
    base, _key, _model = _conf()
    return bool(base)


def explain(prompt: str, facts: dict, timeout: int = 120) -> str:
    """让模型基于给定「事实字段」生成解释文本;失败返回空串,不阻断流程。

    facts 只允许依赖坐标/规则 ID/严重度/漏洞描述等非源码字段。
    """
    base, key, model = _conf()
    if not base:
        return ""
    payload = {
        "model": model or "default",
        "messages": [
            {"role": "system", "content": "你是安全整改助手。只依据给定事实字段作答,不得编造数字与结论。"},
            {"role": "user", "content": prompt + "\n\n事实字段(JSON):\n" + json.dumps(facts, ensure_ascii=False)},
        ],
        "temperature": 0.2,
    }
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions",
                                 data=json.dumps(payload).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("Authorization", "Bearer %s" % key)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
    except Exception:
        return ""
