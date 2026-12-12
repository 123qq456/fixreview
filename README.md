# fixreview · 上线前质量与漏洞整改智能体

> 不止发现问题,还产出**修复动作**与**修复后的验证证据**(修复 PR + 同口径复扫对比)。
> 设计文档见 [`docs/设计文档-上线前质量与漏洞整改智能体.md`](docs/设计文档-上线前质量与漏洞整改智能体.md)(v0.2)。

## 它做什么

1. **锁定 commit**:每次运行绑定 HEAD 全 SHA,报告、修复分支、复扫全部同源可复现;
2. **构建 + 双扫描**:Java(Maven,经内网私库)/ Python(pip / poetry,经内网 PyPI 源)构建出
   实际交付物(JAR / Wheel / 镜像),SonarQube 扫代码质量、Trivy 扫组件漏洞;
3. **报告一《基线风险与整改清单》**:去重、与上一交付基线差分(新增 / 存量分开)、
   T1/T2/T0 分级;扫描完整度三态(FULL / PARTIAL / FAILED)如实标注,**绝不以不完整扫描报零风险**;
4. **T1 自动修**:Java 走 OpenRewrite `UpgradeDependencyVersion`,Python 走确定性脚本改写
   requirements / pyproject,版本锁定为官方声明的修复版本;修复只进 `secfix/<问题ID>` 分支 + PR/MR,
   **fix-bot 无合并权限**;
5. **报告二《修复前后对比》**:同规则 + 同漏洞库快照复扫,结论三态
   (修复已验证 / 待合并 / 未通过),判据固定不可配置绕过;
6. **制品归档**:构建产物按「仓库 + 运行 SHA」推内网制品库,报告附只读下载地址。

## 快速开始

```bash
pip install -e .               # 或: pip install pyyaml && PYTHONPATH=src
cp config/repos.example.yaml config/repos.yaml   # 按仓库实际情况修改

fixreview config-check --config config/repos.yaml

# 报告一(在仓库工作区执行;CI 中传入 SONAR_BASE_URL/SONAR_TOKEN/TRIVY_DB_DIR)
fixreview scan --config config/repos.yaml --repo repo-a \
    --workspace /ws/repo-a --out reports \
    --baseline-dir baselines --issue-store issues.json \
    --archive reports/repo-a_last_run.json

# T1 修复(Python 仓确定性改写依赖;Java 仓由 CI 执行输出的 OpenRewrite 命令)
# → 提交修复分支 secfix/<问题ID>,创建 MR,等待负责人审查合并

# 报告二(修复分支 CI 通过后,同口径复扫)
fixreview verify --config config/repos.yaml --repo repo-a \
    --workspace /ws/repo-a --out reports \
    --baseline-json reports/repo-a_last_run.json \
    --target CVE-XXXX-YYYY --build-ok --tests-ok
```

## 代码结构

```
src/fixreview/
├── models.py        # 严重度/完整度三态/分级/结论/问题(Finding)数据模型
├── config.py        # 接入配置加载校验(附录 A schema;双语言 + 私库 + 制品库)
├── scanners.py      # SonarQube(Web API)与 Trivy(fs/产物/镜像)适配,纯函数解析可单测
├── build.py         # 构建分流(Maven/pip/poetry)、依赖树解析(直接/传递)、制品归档
├── aggregate.py     # 汇聚去重、基线差分(新增/存量)、T1/T2/T0 分级
├── fixes.py         # OpenRewrite 命令生成、Python 依赖确定性改写、分支/MR 命令
├── verify.py        # 报告二三态判据(目标消失 ∧ 构建测试通过 ∧ 无新增高风险)
├── issuestore.py    # 问题库状态机(open → classified → fix_pr → verified_pending_merge → closed)
├── report.py        # 报告一/二渲染(MD + HTML,轻量转换无三方依赖)
├── runner.py        # 编排器:锁定 commit → 构建 → 扫描 → 差分 → 报告;降级 PARTIAL/FAILED
└── cli.py           # 命令行入口:config-check / scan / verify
tests/               # 45 个单测:去重差分、分级、Python 改写、判据三态、状态机、配置、报告
```

## 安全边界(设计文档 §3.6)

- 全流程内网 CI / 公司批准环境;scan-bot 只读,fix-bot 仅分支 + MR,合并与豁免只在负责人;
- 私库(Maven 私服 / 内网 PyPI)凭据由 CI 凭据管理注入,不写入配置与代码仓;
- 外部模型网关仅可传输 diff、依赖坐标、规则 ID、漏洞描述,**不传整仓源码**;
- 事实性结论以扫描器 / 构建 / 测试结果为准,数字不经模型。

## 路线图(设计文档 §5)

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| P0 | 接入信息、私库/制品库连通验证、依赖顺序摸底 | 待启动 |
| P1 | 编排 + 构建 + 双扫描 + 报告一(本仓库已具备核心逻辑) | **本版本** |
| P2 | 端到端试点:真实漏洞 → OpenRewrite/脚本修复 → PR → 复扫 → 报告二 | 判据与渲染已就绪,待接入真实 CI |
| P3 | 规则化代码修复、批量依赖收敛、T2 方案生成 | 计划中 |
| P4 | 配置页面、度量看板、交付前检查单 | 计划中 |

## 约束与注意

- `SAFE_RULES`(规则化自动修白名单)从空集逐步扩充,避免误改业务代码;
- Trivy 漏洞库快照:CI 中先 `trivy image --download-db-only` 到固定目录,再以
  `--skip-db-update` + `TRIVY_DB_DIR` 运行,保证基线与复扫同口径;
- 报告中的【负责人】【姓名】等占位符按实际替换。
