# 配置审计工具包 / Config Audit Kit

Config Audit Kit 是一个面向开发者、DevOps 和安全工程师的 Python CLI，用来在本地审计配置文件、容器入口和 GitHub Actions 工作流。它扫描 `.env`、YAML、JSON、TOML、Dockerfile 和 GitHub Actions，发现缺失必填项、危险默认值、疑似密钥、敏感端口暴露和 CI 权限过宽等问题，并输出稳定的 JSON 或 Markdown 报告。

它的设计目标很直接：在代码评审、发布前检查、CI 门禁和仓库安全巡检中，用一个轻量、可解释、默认不联网的工具提前发现“配置看起来能跑，但上线会出事”的问题。

## 真实使用场景

- 发布前检查 `.env.example`、`config/*.yaml`、`settings.json` 是否遗漏生产必填项。
- 在 CI 中阻止 `DEBUG=true`、`SECRET_KEY=changeme`、数据库默认密码等危险配置进入主分支。
- 扫描 Dockerfile 是否暴露 SSH、Redis、数据库或 Docker API 等敏感端口。
- 审计 GitHub Actions 是否使用 `permissions: write-all`、`pull_request_target` 或未固定到提交 SHA 的第三方 action。
- 给安全评审输出 Markdown 报告，或给自动化平台输出 JSON 报告。

## 安装

本项目优先使用 Python 标准库，运行时没有第三方依赖。开发和测试需要 `pytest`。

```bash
python -m pip install .
```

开发安装：

```bash
python -m pip install -e ".[dev]"
```

如果还没有发布到包索引，也可以在仓库根目录直接运行：

```bash
python -m config_audit_kit.cli --help
```

## 本地运行

扫描当前目录并输出 JSON：

```bash
config-audit scan .
```

扫描示例项目并输出 Markdown：

```bash
config-audit scan examples/sample-project --format markdown
```

写入报告文件：

```bash
config-audit scan examples/sample-project --format json --output reports/audit.json
config-audit scan examples/sample-project --format markdown --output reports/audit.md
```

在 CI 中按严重级别失败：

```bash
config-audit scan . --fail-on high
```

## 命令

### `scan`

扫描文件或目录。

常用参数：

- `--rules PATH`：加载 JSON 规则文件。
- `--format json|markdown`：选择输出格式，默认 `json`。
- `--output PATH`：写入文件而不是标准输出。
- `--required-key KEY`：临时指定必填配置项，可重复。
- `--include GLOB`：只扫描匹配的文件，可重复。
- `--exclude GLOB`：排除目录名或 glob，可重复。
- `--max-file-size BYTES`：跳过过大的文件。
- `--fail-on none|medium|high|critical`：存在对应及以上严重级别发现时返回退出码 1。

### `init-rules`

生成可编辑的规则文件：

```bash
config-audit init-rules --output config-audit-rules.json
```

### `validate-rules`

验证规则文件结构：

```bash
config-audit validate-rules config-audit-rules.json
```

### `explain`

列出规则或解释某个规则：

```bash
config-audit explain
config-audit explain github-actions-permissions
```

## 规则配置

规则文件是 JSON 对象。用户规则会覆盖默认规则中的同名段落。

```json
{
  "required_keys": ["DATABASE_URL", "SECRET_KEY", "LOG_LEVEL"],
  "dangerous_defaults": [
    {
      "key": "DEBUG",
      "values": ["true", "1", "yes"],
      "severity": "high"
    }
  ],
  "secret_patterns": [
    {
      "name": "Internal token",
      "pattern": "internal_[A-Za-z0-9]{32,}",
      "severity": "critical"
    }
  ],
  "dangerous_ports": [
    {
      "port": 6379,
      "severity": "high",
      "reason": "Redis should be isolated behind private networking."
    }
  ],
  "ci": {
    "flag_write_all_permissions": true,
    "flag_pull_request_target": true,
    "flag_unpinned_actions": true
  }
}
```

严重级别支持 `info`、`low`、`medium`、`high`、`critical`。

## 输出格式

JSON 输出字段稳定，适合机器消费：

```json
{
  "tool": "config-audit-kit",
  "schema_version": "1.0",
  "root": "/path/to/project",
  "summary": {
    "files_scanned": 6,
    "findings": 10,
    "errors": 0,
    "by_severity": {
      "critical": 2,
      "high": 5,
      "medium": 3,
      "low": 0,
      "info": 0
    }
  },
  "findings": [],
  "errors": []
}
```

Markdown 输出适合提交到 PR、审计记录或发布检查文档，包含摘要、严重级别统计、发现列表和解析错误。

## 隐私

- 工具默认只读取本地指定路径下的候选配置文件。
- 工具不会联网，不会上传文件内容，不会请求 GitHub token，也不会读取凭据管理器。
- 报告中的疑似密钥证据会做截断和脱敏，但文件路径、键名和部分上下文仍可能敏感。
- 如果把报告上传到 CI 或工单系统，请按内部数据分类要求处理。

## 安全边界

Config Audit Kit 是静态配置审计工具，不是漏洞扫描器、密钥验证器或合规认证工具。它通过可解释规则发现高风险信号，不能证明配置绝对安全。对于发现的疑似密钥，应按真实泄露处理：移除、轮换、审计使用记录，并改用 secret manager 或部署平台密钥注入。

## 项目结构

```text
config-audit-kit/
  src/config_audit_kit/     # CLI、扫描器、规则、报告渲染
  tests/                    # 单元测试和 CLI 行为测试
  examples/                 # 示例规则和可扫描样例项目
  .github/workflows/ci.yml  # GitHub Actions 测试工作流
  pyproject.toml            # 包元数据和入口点
```

## 限制

- YAML 解析使用轻量解析器，适合常见键值配置和 GitHub Actions 风险识别，但不覆盖 YAML 的全部语法特性。
- JSON 和 TOML 使用 Python 标准库解析；无效文件会记录到 `errors`，不会中断整个扫描。
- 疑似密钥规则可能误报，也可能漏报新型或内部格式凭据。
- 端口暴露检查只分析 Dockerfile 的 `EXPOSE` 指令，不分析运行时网络策略。
- CI 检查聚焦 GitHub Actions，不覆盖所有 CI 平台。

## English

Config Audit Kit is a Python CLI for developers, DevOps teams, and security engineers who want local, explainable audits of configuration files, container entry points, and GitHub Actions workflows. It scans `.env`, YAML, JSON, TOML, Dockerfile, and GitHub Actions files for missing required keys, dangerous defaults, suspected secrets, exposed risky ports, and overly broad CI permissions. Reports can be emitted as stable JSON or readable Markdown.

## Real-world use cases

- Check `.env.example`, `config/*.yaml`, and `settings.json` before release.
- Block `DEBUG=true`, `SECRET_KEY=changeme`, default passwords, and development-mode settings in CI.
- Review Dockerfiles for exposed SSH, Redis, database, or Docker API ports.
- Audit GitHub Actions for `permissions: write-all`, `pull_request_target`, and third-party actions not pinned to commit SHAs.
- Produce Markdown for human review or JSON for automation.

## Installation

The runtime uses the Python standard library first and has no required third-party dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

You can also run it directly from the repository:

```bash
python -m config_audit_kit.cli --help
```

## Local usage

Scan the current directory as JSON:

```bash
config-audit scan .
```

Scan the sample project as Markdown:

```bash
config-audit scan examples/sample-project --format markdown
```

Write reports to files:

```bash
config-audit scan examples/sample-project --format json --output reports/audit.json
config-audit scan examples/sample-project --format markdown --output reports/audit.md
```

Fail CI on high-severity findings:

```bash
config-audit scan . --fail-on high
```

## Commands

- `scan`: scan a file or directory.
- `init-rules`: write a starter JSON rules file.
- `validate-rules`: validate a JSON rules file.
- `explain`: list rule IDs or explain one rule.

## Rule configuration

Rules are JSON. A custom rules file can define required keys, dangerous defaults, secret regex patterns, risky ports, and CI checks. Severity values are `info`, `low`, `medium`, `high`, and `critical`.

Example:

```json
{
  "required_keys": ["DATABASE_URL", "SECRET_KEY"],
  "dangerous_defaults": [
    {
      "key": "DEBUG",
      "values": ["true", "1", "yes"],
      "severity": "high"
    }
  ],
  "ci": {
    "flag_write_all_permissions": true,
    "flag_pull_request_target": true,
    "flag_unpinned_actions": true
  }
}
```

## Output formats

JSON includes `tool`, `schema_version`, `root`, `summary`, `findings`, and `errors`. Findings include `rule_id`, `title`, `severity`, `file`, `line`, `message`, `evidence`, and `recommendation`.

Markdown includes a report summary, severity table, finding table, and parse errors. It is suitable for pull requests, release checks, and audit notes.

## Privacy

- The CLI only reads local files under the path you ask it to scan.
- It does not make network calls, upload content, request GitHub tokens, or read credential stores.
- Secret-like evidence is redacted in reports, but paths, key names, and surrounding context may still be sensitive.
- Treat generated reports according to your organization's data handling rules.

## Security boundary

Config Audit Kit is a static configuration audit tool. It is not a vulnerability scanner, secret validator, or compliance certification product. It finds explainable risk signals. A clean report does not prove that a system is secure. Suspected committed secrets should be removed, rotated, and investigated as real incidents.

## Structure

```text
config-audit-kit/
  src/config_audit_kit/     # CLI, scanner, rules, reporters
  tests/                    # unit and CLI tests
  examples/                 # sample rules and sample project
  .github/workflows/ci.yml  # CI workflow
  pyproject.toml            # package metadata and console script
```

## Limitations

- YAML support is intentionally lightweight and targets common configuration shapes rather than the full YAML specification.
- Invalid JSON or TOML files are reported as parse errors instead of stopping the whole scan.
- Secret detection can produce false positives and false negatives.
- Docker checks inspect `EXPOSE` instructions, not runtime network policy.
- CI checks currently focus on GitHub Actions.
