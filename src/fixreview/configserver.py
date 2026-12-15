# -*- coding: utf-8 -*-
"""配置页面(设计文档 §3.1 v0.2 预留项):表单化维护接入配置。

实现口径:
- 与配置文件同一数据模型:页面保存 = 生成/更新 YAML 并追加变更日志(变更人/时间);
- 不提供绕过配置仓的第二入口:保存仅写本地文件,入库与评审仍走 Git MR;
- 凭据不在页面维护,只在各字段引用 CI 凭据名(§3.6);
- 零依赖:标准库 http.server 实现,内网使用(建议置于 CI 网络内)。

启动:fixreview serve-config --config config/repos.yaml --port 8765
变更人通过 --editor 或页面输入框标识,默认取环境变量 USERNAME。
"""
from __future__ import annotations

import html
import os
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

FIELDS = [
    # (路径前缀, 字段, 中文名, 类型)
    ("", "id", "仓库 ID", "text"),
    ("", "language", "语言(java/python)", "text"),
    ("", "url", "仓库地址", "text"),
    ("", "delivery_branch", "交付分支", "text"),
    ("", "owner", "负责人", "text"),
    ("build", "tool", "构建工具", "text"),
    ("build", "command", "构建命令", "text"),
    ("build", "settings_file", "Maven 私库 settings 文件(Java)", "text"),
    ("build", "index_url", "内网 PyPI 源(Python)", "text"),
    ("build", "artifacts", "产物路径(逗号分隔)", "text"),
    ("build", "jdk", "JDK 版本", "text"),
    ("build", "python", "Python 版本", "text"),
    ("scan", "sonarqube.project_key", "SonarQube project key", "text"),
    ("scan", "sonarqube.quality_profile", "quality profile", "text"),
    ("scan", "trivy.severities", "Trivy 严重度门槛(逗号分隔)", "text"),
    ("scan", "engine", "扫描引擎(auto/builtin/external)", "text"),
    ("", "testable", "有测试·允许自动修复(1/0)", "text"),
]

PAGE_CSS = ("body{font-family:'Microsoft YaHei',sans-serif;max-width:960px;margin:24px auto;color:#182030}"
            "a{color:#1B6B7A}table{border-collapse:collapse;width:100%}"
            "th{background:#1B6B7A;color:#fff;padding:6px 10px;text-align:left}"
            "td{border-bottom:1px solid #C8DDE2;padding:6px 10px}"
            "input{width:96%;padding:4px 6px}blockquote{background:#EDF3F5;border-left:4px solid #1B6B7A;padding:8px 14px}")


class ConfigServer(ThreadingHTTPServer):
    def __init__(self, addr, handler, config_path: str):
        super().__init__(addr, handler)
        self.config_path = Path(config_path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # 安静模式
        pass

    # ── 读取 ──
    def _load(self) -> dict:
        return yaml.safe_load(self.server.config_path.read_text(encoding="utf-8")) or {}

    def _save(self, data: dict) -> None:
        self.server.config_path.write_text(
            yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")

    def _log_change(self, repo_id: str, editor: str) -> None:
        log = self.server.config_path.parent / "config.changes.log"
        with log.open("a", encoding="utf-8") as fh:
            fh.write("%s\t%s\t%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), editor or os.environ.get("USERNAME", "?"), repo_id))

    # ── 页面 ──
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        data = self._load()
        repos = data.get("repos") or []
        if parsed.path == "/edit":
            repo_id = (qs.get("repo") or [""])[0]
            repo = next((r for r in repos if r.get("id") == repo_id), {})
            body = self._form(repo)
        else:
            body = self._list(repos, data.get("artifact_repo") or {})
        self._html(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        repo_id = (form.get("_id") or [""])[0]
        editor = (form.get("_editor") or [""])[0].strip()
        data = self._load()
        repos = data.setdefault("repos", [])
        repo = next((r for r in repos if r.get("id") == repo_id), None)
        created = repo is None
        if created:
            repo = {"id": repo_id, "build": {}, "scan": {"sonarqube": {}, "trivy": {}}}
            repos.append(repo)
        for prefix, field, _cn, _t in FIELDS:
            if field == "id":
                continue
            raw = (form.get(field) or [""])[0].strip()
            if prefix == "":
                if field == "testable":
                    repo["testable"] = raw in ("1", "true", "True")
                elif raw:
                    repo[field] = raw
            elif prefix == "build":
                if field == "artifacts":
                    repo["build"]["artifacts"] = [x.strip() for x in raw.split(",") if x.strip()]
                elif raw:
                    repo["build"][field] = raw
            elif prefix == "scan":
                section, key = field.split(".", 1)
                if key == "severities":
                    repo["scan"]["trivy"]["severities"] = [x.strip().upper() for x in raw.split(",") if x.strip()]
                elif raw:
                    repo["scan"][section][key] = raw
        self._save(data)
        self._log_change(repo_id, editor)
        self._html("<blockquote>已保存仓库 <b>%s</b>(%s)。变更日志已记录;请提交配置仓 MR 走评审。<br>"
                   "<a href='/'>返回列表</a></blockquote>" % (html.escape(repo_id), "新建" if created else "更新"))

    # ── 渲染 ──
    def _list(self, repos, artifact_repo) -> str:
        rows = "".join(
            "<tr><td><a href='/edit?repo=%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                urllib.parse.quote(r.get("id", "")), html.escape(r.get("id", "")),
                html.escape(str(r.get("language", ""))), html.escape(str(r.get("build", {}).get("tool", ""))),
                html.escape(str(r.get("build", {}).get("settings_file") or r.get("build", {}).get("index_url") or "-")),
                html.escape(str(r.get("owner", ""))), "是" if r.get("testable") else "否")
            for r in repos)
        ar = artifact_repo or {}
        return ("<h1>fixreview · 接入配置</h1>"
                "<p>制品库:%s | 快照前缀:%s</p>"
                "<table><tr><th>仓库</th><th>语言</th><th>构建工具</th><th>私库(源)</th><th>负责人</th><th>testable</th></tr>%s</table>"
                "<p><a href='/edit?repo='>＋ 新建仓库配置</a> · "
                "页面与配置文件同一数据模型,保存即写 YAML 并记录变更人/时间;凭据不在此维护(引用 CI 凭据名)。</p>"
                % (html.escape(str(ar.get("url", "-"))), html.escape(str(ar.get("path_prefix", "-"))), rows))

    def _form(self, repo) -> str:
        build = repo.get("build") or {}
        scan = repo.get("scan") or {}
        sonar = scan.get("sonarqube") or {}
        trivy = scan.get("trivy") or {}
        values = {
            "id": repo.get("id", ""), "language": repo.get("language", ""), "url": repo.get("url", ""),
            "delivery_branch": repo.get("delivery_branch", ""), "owner": repo.get("owner", ""),
            "tool": build.get("tool", ""), "command": build.get("command", ""),
            "settings_file": build.get("settings_file", ""), "index_url": build.get("index_url", ""),
            "artifacts": ",".join(build.get("artifacts") or []), "jdk": build.get("jdk", ""), "python": build.get("python", ""),
            "sonarqube.project_key": sonar.get("project_key", ""), "sonarqube.quality_profile": sonar.get("quality_profile", ""),
            "trivy.severities": ",".join(trivy.get("severities") or []), "engine": scan.get("engine", "auto"),
            "testable": "1" if repo.get("testable") else "0",
        }
        inputs = []
        for prefix, field, cn, _t in FIELDS:
            if field == "id":
                continue
            inputs.append("<tr><td>%s</td><td><input name='%s' value=\"%s\"></td></tr>"
                          % (cn, field, html.escape(str(values.get(field, "")))))
        return ("<h1>编辑仓库配置 %s</h1><form method='post'>"
                "<input type='hidden' name='_id' value=\"%s\">"
                "<table><tr><th>字段</th><th>值</th></tr>%s</table>"
                "<p>变更人:<input name='_editor' size='16'>(记录进变更日志)<br>"
                "<button type='submit'>保存</button> <a href='/'>取消</a></p></form>"
                % (html.escape(str(repo.get("id", "(新建)"))), html.escape(str(values["id"])), "".join(inputs)))

    def _html(self, body: str):
        payload = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>fixreview 配置</title>"
                   "<style>%s</style></head><body>%s</body></html>" % (PAGE_CSS, body)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def serve(config_path: str, host: str = "127.0.0.1", port: int = 8765) -> None:
    srv = ConfigServer((host, port), Handler, config_path)
    print("配置页面:http://%s:%d(config=%s,Ctrl+C 退出;内网使用,建议置于 CI 网络内)" % (host, port, config_path))
    srv.serve_forever()
