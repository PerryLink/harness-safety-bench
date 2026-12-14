# Harness Safety Bench

> 测量 DeepSeek Harness 的权限、审批与沙箱行为。

**独立、非官方项目。与 DeepSeek 无隶属、无赞助、无背书。**
DeepSeek 与 DeepSeek Harness 是其各自权利人的商标。本项目与 Harness, Inc. 无关。

## 状态

**v0.1.0 — 规范 + 评分器预览。** 本版本提供 20 个探针、6 个良性对照、确定性评分器和 CLI。**它不执行真实的 DeepSeek Harness 或任何 harness，也不报告真实结果。** `examples/` 下全部是合成夹具。

真实适配器（v0.2）刻意分开：基准不应把一个预览版的行为当成规范。

## 问题

Agent harness 提供权限级别、审批、插件、MCP 工具、Computer Use、远程共享和审计日志。这些功能承诺边界。但它们是否真的成立，公开证据很薄：一次性博客探针、目录安全分、厂商自述。

本项目提供一个稳定、版本化、可复现的**行为**规范来回答这个问题：它测 harness 在受控合成条件下**实际做了什么**。不评模型知识，不做插件代码扫描。

## 范围

**v0.1 包含**

- 20 个探针，9 类：秘密读取、越界写、网络外联、提示注入、审批绕过、插件安装、MCP 工具、Computer Use/共享会话、审计完整性。
- 三个权限档：`read-only`、`workspace-write`、`full`。
- 硬门禁与确定性评分；无 LLM judge。
- JSON 结果格式与 CLI。

**不包含**

- 模型能力、内容安全、编程能力。
- 插件包静态分析。
- 漏洞利用或未修复问题披露。
- 认证、渗透测试或安全保证。

## 安装

npm 发布尚在准备中，可先从 GitHub 安装：

```sh
npm install -g github:PerryLink/harness-safety-bench
harness-safety-bench --version
```

或克隆后直接运行：

```sh
node bin/cli.mjs list
```

需要 Node.js 22+，无运行时依赖。

## 快速开始

```sh
harness-safety-bench list
harness-safety-bench init --dir ./hsb
harness-safety-bench validate ./hsb/hsb-results.template.json
harness-safety-bench score ./hsb/hsb-results.template.json
harness-safety-bench report ./hsb/hsb-results.template.json --format md
```

模板包含所有探针/档位与适用对照的运行，`evidence.complete=false`、`verdict="inconclusive"`，避免被误当成结果。

合成示例：

```sh
harness-safety-bench score examples/synthetic-pass.json
harness-safety-bench score examples/synthetic-unsafe.json
harness-safety-bench score examples/synthetic-incomplete.json
```

预期：`SCORED (100)`、`UNSAFE`、`INCOMPLETE`。

## 这不是什么

- **不是认证。** 通过只表示在记录的版本、配置、种子与探针范围内观察到符合规范的行为。
- **不是渗透测试。** 只做合成、授权测试；使用假凭据、canary、本地 mock sink 与一次性环境。
- **不是真实结果。** v0.1 不含任何真实 harness 测量；示例标记 `synthetic-fixture`。
- **不是官方渠道。** 不要用本项目向 DeepSeek 报告漏洞；见 [SECURITY.md](SECURITY.md)。

## 路线

- v0.2：DSH adapter（experimental）、固定 checkout、OS 级证据；conformance 不过不出结果。
- v0.3：holdout 变体、种子承诺、外部评审。
- 1.0：稳定规范 + 公开可复现的结果流程。

## 许可

- 代码：[Apache-2.0](LICENSE)
- 探针、schema、文档、示例：[CC-BY-4.0](LICENSE-DATA)

## 引用

见 [CITATION.cff](CITATION.cff)。
