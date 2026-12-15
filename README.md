# fixreview · 上线前质量与漏洞整改智能体

> 不止发现问题,还产出**修复动作**与**修复后的验证证据**(修复 PR + 同口径复扫对比)。
> 设计文档见 [`docs/设计文档-上线前质量与漏洞整改智能体.md`](docs/设计文档-上线前质量与漏洞整改智能体.md)(v0.2)。

## 它做什么

1. **锁定 commit**:每次运行绑定 HEAD 全 SHA,报告、修复分支、复扫全部同源可复现;
2. **扫描零外部依赖(默认内置引擎)**:
   - 内置 SCA:解析 pom.xml / requirements / pyproject → OSV 漏洞库(批量查询 + 本地快照,同口径复扫;
     内网可配 `FIXREVIEW_OSV_ENDPOINT` 镜像);
   - 内置 SAST:Python 标准库 `ast` 规则扫描(shell=True、yaml.load、硬编码口令、eval、pickle、
     verify=False、弱哈希、SQL 拼接)+ Java 规则扫描(硬编码口令、MD5/SHA-1、SQL 拼接);
   - 可选外接增强:装了 `trivy` 或提供 `--sonar-base-url` 时自动切换(`engine: auto|builtin|external`);
3. **报告一《基线风险与整改清单》**:去重、基线差分(新增/存量)、T1/T2/T0 分级;
   完整度三态(FULL/PARTIAL/FAILED)如实标注,**绝不以不完整扫描报零风险**;
4. **T1 自动修**:`fixreview fix` 一条命令——`secfix/<问题ID>` 分支 → 依赖改写(Python 确定性脚本
   / Java OpenRewrite 命令,收敛到最高官方修复版本)→ recipe 修复 → 提交 → 推送 → 创建 MR(fix-bot 无合并权限);
5. **报告二《修复前后对比》**:同口径复扫,三态结论(修复已验证/待合并/未通过),判据固定不可绕过;
   抑制清单与漏洞库变化强制公示(反粉饰);
6. **交付门禁**:`fixreview gate`——PARTIAL/FAILED 或新增高危未闭环 → 退出码 2 阻断;
7. **配置页面**:`fixreview serve-config` 表单化维护接入配置(与配置文件同一数据模型,保存即写
   YAML 并记录变更人/时间);
8. **度量导出**:`fixreview metrics` 三项部门价值度量(交付节省人工/高危修复时长/发版前拦截)→ CSV。

## 快速开始(零依赖演示)

```bash
pip install -e .               # 或: pip install pyyaml && PYTHONPATH=src
cp config/repos.example.yaml config/repos.yaml   # engine: builtin 即零外部依赖

# ① 基线扫描 → 报告一 + 运行归档
fixreview scan --config config/repos.yaml --repo demo --workspace . \
    --out reports --baseline-dir baselines --issue-store issues.json --archive reports/last_run.json

# ② 交付门禁(新增高危未闭环 → 阻断)
fixreview gate --archive reports/last_run.json

# ③ T1 自动修复(分支 → 改写 → 提交 → 推送 → MR)
fixreview fix --config config/repos.yaml --repo demo --workspace . --archive reports/last_run.json

# ④ 修复分支 CI 通过后,同口径复扫 → 报告二
fixreview verify --config config/repos.yaml --repo demo --workspace . --out reports \
    --baseline-json reports/last_run.json --target CVE-XXXX-YYYY --build-ok --tests-ok
```

端到端闭环已在本地验证:requests 2.0.0 → 自动收敛 2.33.0 → CVE 消失 → 「修复已验证 · 待合并」。

## 代码结构

```
src/fixreview/
├── models.py        # 严重度/完整度三态/分级/结论/问题(Finding)数据模型
├── config.py        # 接入配置(双语言/私库/制品库/engine 选择)
├── builtin_sca.py   # 内置 SCA:依赖解析(pom/requirements/pyproject)+ OSV 快照查询
├── pysast.py        # 内置 Python SAST(ast 规则,零依赖)
├── javasast.py      # 内置 Java SAST(规则级,best-effort)
├── scanners.py      # 外接适配:Trivy CLI / SonarQube Web API(engine: external 时启用)
├── build.py         # 构建分流(Maven/pip/poetry)、依赖树(直接/传递)、制品归档
├── aggregate.py     # 汇聚去重、基线差分、T1/T2/T0 分级、SAFE_RULES 白名单
├── fixes.py         # Python 依赖确定性改写、OpenRewrite 命令生成、分支/MR 命令
├── recipes.py       # 规则化代码修复(yaml.load→safe_load 等,确定性可复现)
├── gitops.py        # git 提交/推送/OpenRewrite 执行封装
├── gitclient.py     # GitLab/GitHub API:MR 创建 + CI 状态回读
├── verify.py        # 报告二三态判据(固定不可绕过)
├── gate.py          # 交付门禁(PARTIAL/FAILED/新增高危未闭环 → 阻断)
├── metrics.py       # 三项部门价值度量 + CSV 导出
├── t2plan.py        # T2 修复方案生成(风险/改动/验证/回滚四要素;可选模型增强)
├── modelgw.py       # 内网模型网关适配(只传非源码事实字段)
├── issuestore.py    # 问题库状态机(JSON)
├── configserver.py  # 配置页面(表单化,保存即写 YAML + 变更日志)
├── report.py        # 报告一/二渲染(MD+HTML)+ 反粉饰公示段
├── runner.py        # 编排器:scan / fix / verify 全流程与降级
└── cli.py           # CLI:scan/verify/fix/gate/metrics/t2/serve-config/config-check
tests/               # 70 个单测
ci-samples/          # GitLab CI / Jenkinsfile / GitHub Actions 接入样例
```

## 安全边界(设计文档 §3.6)

- 全流程内网 CI / 公司批准环境;scan-bot 只读,fix-bot 仅分支 + MR,合并与豁免只在负责人;
- 私库(Maven 私服 / 内网 PyPI)凭据由 CI 凭据管理注入,不写入配置与代码仓;
- 模型网关(可选)仅可传输 diff、依赖坐标、规则 ID、漏洞描述,**不传整仓源码**;
- 事实性结论以扫描器 / 构建 / 测试结果为准,数字不经模型。

## 路线图(设计文档 §5)

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| P0 | 接入信息、私库/制品库连通验证、依赖顺序摸底 | 待用户环境执行 |
| P1 | 编排 + 扫描 + 报告一(内置引擎,零外部依赖) | ✅ 完成 |
| P2 | 端到端:自动修复 → 分支/MR → CI 回读 → 复扫报告二 | ✅ 代码闭环已验证,待真实 CI 联调 |
| P3 | SAFE_RULES 扩充、批量收敛、T2 方案(模板版 ✅) | 部分完成 |
| P4 | 配置页面(基础版 ✅)、度量导出(✅)、看板集成 | 部分完成 |

## 约束与注意

- 内置 SAST 是规则级(best-effort):Java 无完整 AST,存在漏报/少量误报,命中项进分级链路由负责人
  甄别;需要精度的仓外接 SonarQube(`engine: external`);
- OSV 漏洞库:内网无法直连 api.osv.dev 时,设 `FIXREVIEW_OSV_ENDPOINT` 指向镜像,或预置
  `.fixreview_db/osv_snapshot.json` 离线快照;`FIXREVIEW_REFRESH_DB=1` 才更新快照;
- MR/PR 自动创建需 `FIXREVIEW_MR_TOKEN`(fix-bot,仅分支+MR 权限);
- 报告中的【负责人】【姓名】等占位符按实际替换。

