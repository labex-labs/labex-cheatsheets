---
reference: commands
title: "Claude Code 速查表：CLI 参数与斜杠命令 | LabEx"
description: "速查 Claude Code CLI 参数与斜杠命令，涵盖计划、权限、CLAUDE.md、会话恢复、上下文和 JSON 输出。"
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Claude Code 速查表

> [LabEx 实验 · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> 速查 Claude Code CLI 参数与斜杠命令，涵盖计划、权限、CLAUDE.md、会话恢复、上下文和 JSON 输出。

## Claude Code CLI

### 终端

<!-- quick: claude --help -->

参数按 2.1.311 核对。终端用 `claude --help`，会话中用 `/help` 查看当前可用命令。

| 命令 | 操作 |
| --- | --- |
| `claude --version` | 版本 |
| `claude --help` | 命令行参数 |
| `claude` | 交互会话 |
| `claude "Explain README.md"` | 带提示启动 |

### 从终端恢复会话

<!-- quick: claude --continue -->

| 命令 | 操作 |
| --- | --- |
| `claude --continue` | 当前目录最近一次会话 |
| `claude --resume` | 选择会话 |
| `claude --resume docs-fix` | 按名称恢复 |

## 斜杠命令

### 会话控制

<!-- quick: /help -->

| 命令 | 操作 |
| --- | --- |
| `/help` | 可用命令 |
| `/rename docs-fix` | 命名当前会话 |
| `/branch` | 创建对话分支 |
| `/resume` | 重开对话 |
| `/exit` | 退出 CLI |

### 模型与状态

| 命令 | 操作 |
| --- | --- |
| `/model` | 选择模型 |
| `/status` | 账号与连接 |
| `/usage` | 用量与限额 |
| `/doctor` | 安装诊断 |

:::quiz claude-code-resume
如何按最近使用时间恢复当前目录的会话，无需知道名称？

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## 项目指令与权限

### CLAUDE.md

<!-- quick: /init -->

| 命令 | 操作 |
| --- | --- |
| `/init` | 初始化项目指令 |
| `/memory` | 检查记忆文件 |
| `/permissions` | 管理工具权限规则 |

### 计划与审查

<!-- quick: claude --permission-mode plan -->

| 命令 | 操作 |
| --- | --- |
| `claude --permission-mode plan` | 终端 · 以计划模式启动 |
| `/plan` | 会话 · 先规划 |
| `/diff` | 会话 · 查看改动 |

:::quiz claude-code-rules
在哪里查看工具权限规则？

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## 上下文与输出

### 会话上下文

<!-- quick: /context -->

| 命令 | 操作 |
| --- | --- |
| `/context` | 查看占用 |
| `/compact Keep test failures` | 按重点压缩 |
| `/clear` | 开始新对话 |

### 非交互式 CLI

<!-- quick: claude -p "Explain git status" -->

只在可信目录使用打印模式，该模式会跳过交互式工作区信任提示。

| 命令 | 操作 |
| --- | --- |
| `claude -p "Explain git status"` | 输出后退出 |
| `claude -p "Explain JSON" --output-format json` | JSON 响应封装 |
| `claude -p "Explain JSON" --no-session-persistence` | 不在本地保存会话 |

:::quiz claude-code-compact
哪个命令会总结当前会话以释放上下文？

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` 压缩会话，`/clear` 开启新对话。
:::

## 相关链接

[Claude Code 参考资料](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Git 命令速查表](./git.md)
- [Markdown 速查表](./markdown.md)
- [Neovim 速查表](./neovim.md)
- [jq 速查表](./jq.md)
