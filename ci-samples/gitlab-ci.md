# CI 接入样例

## GitLab CI(.gitlab-ci.yml)

```yaml
stages: [scan, fix, verify]

variables:
  PIP_INDEX_URL: "https://pypi.intranet/simple"   # 内网 PyPI 源(按仓覆盖)
  FIXREVIEW_MR_TOKEN: "$FIX_BOT_TOKEN"            # fix-bot:仅分支+MR,无合并权限

scan:
  stage: scan
  script:
    - pip install fixreview
    - fixreview scan --config config/repos.yaml --repo $CI_PROJECT_NAME
        --workspace . --out reports --baseline-dir baselines
        --issue-store issues.json --archive reports/last_run.json
    - fixreview gate --archive reports/last_run.json
  artifacts:
    paths: [reports/, baselines/, issues.json]
    when: always

# 修复分支流水线:构建+测试通过后自动出报告二
verify:
  stage: verify
  rules:
    - if: '$CI_COMMIT_BRANCH =~ /^secfix\//'
  script:
    - fixreview verify --config config/repos.yaml --repo $CI_PROJECT_NAME
        --workspace . --out reports --baseline-json reports/last_run.json
        --target $TARGET_CVE --ci-auto
```

## Jenkinsfile(声明式)

```groovy
pipeline {
  agent any
  environment { MR_TOKEN = credentials('fix-bot-token') }
  stages {
    stage('scan') {
      steps {
        sh 'pip install fixreview'
        sh 'fixreview scan --config config/repos.yaml --repo repo-a --workspace . --out reports --baseline-dir baselines --issue-store issues.json --archive reports/last_run.json'
        sh 'fixreview gate --archive reports/last_run.json'
      }
    }
  }
  post { always { archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true } }
}
```

## GitHub Actions(扫描 + 门禁)

```yaml
name: fixreview-scan
on: { push: { branches: [release/**] } }
jobs:
  scan:
    runs-on: [self-hosted, intranet]
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: pip install fixreview
      - run: fixreview scan --config config/repos.yaml --repo ${{ github.event.repository.name }} --workspace . --out reports --baseline-dir baselines --issue-store issues.json --archive reports/last_run.json
      - run: fixreview gate --archive reports/last_run.json
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: fixreview-reports, path: reports/ }
```

## T1 修复入口(手动触发或独立任务)

```bash
# 基于 scan 归档执行自动修(改写 → secfix 分支 → 推送 → 创建 MR)
fixreview fix --config config/repos.yaml --repo repo-a --workspace . --archive reports/last_run.json

# T2 问题出方案(交负责人决策)
fixreview t2 --archive reports/last_run.json --repo repo-a

# 部门度量导出(月报)
fixreview metrics --issue-store issues.json --out metrics_$(date +%Y%m).csv
```
