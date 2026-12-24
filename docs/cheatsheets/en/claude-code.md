---
reference: commands
title: "Claude Code Cheat Sheet: CLI Flags & Slash Commands | LabEx"
description: "Find Claude Code CLI flags and slash commands for planning, permissions, CLAUDE.md, session recovery, context management and JSON output."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Claude Code Cheat Sheet

> [LabEx lab · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Find Claude Code CLI flags and slash commands for planning, permissions, CLAUDE.md, session recovery, context management and JSON output.

## Claude Code CLI

### Terminal

<!-- quick: claude --help -->

CLI flags checked against 2.1.311. Run `claude --help` in your shell and `/help` inside a session to see what your installation supports.

| Command | Task |
| --- | --- |
| `claude --version` | Version |
| `claude --help` | CLI flags |
| `claude` | Interactive session |
| `claude "Explain README.md"` | Start with a prompt |

### Resume from the shell

<!-- quick: claude --continue -->

| Command | Task |
| --- | --- |
| `claude --continue` | Latest in this directory |
| `claude --resume` | Session picker |
| `claude --resume docs-fix` | By name |

## Slash commands

### Session controls

<!-- quick: /help -->

| Command | Task |
| --- | --- |
| `/help` | Available commands |
| `/rename docs-fix` | Name this session |
| `/branch` | Branch conversation |
| `/resume` | Reopen conversation |
| `/exit` | Leave CLI |

### Model and status

| Command | Task |
| --- | --- |
| `/model` | Model picker |
| `/status` | Account and connection |
| `/usage` | Usage and limits |
| `/doctor` | Setup diagnostics |

:::quiz claude-code-resume
Which resumes the latest conversation here regardless of its name?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Project instructions and permissions

### CLAUDE.md

<!-- quick: /init -->

| Command | Task |
| --- | --- |
| `/init` | Start project instructions |
| `/memory` | Review memory files |
| `/permissions` | Manage tool rules |

### Plan and review

<!-- quick: claude --permission-mode plan -->

| Command | Task |
| --- | --- |
| `claude --permission-mode plan` | Shell · start in plan mode |
| `/plan` | Session · plan first |
| `/diff` | Session · inspect changes |

:::quiz claude-code-rules
Where can you inspect tool permission rules?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Context and output

### Conversation context

<!-- quick: /context -->

| Command | Task |
| --- | --- |
| `/context` | Inspect usage |
| `/compact Keep test failures` | Summarize with focus |
| `/clear` | New conversation |

### Non-interactive CLI

<!-- quick: claude -p "Explain git status" -->

Use print mode only in trusted directories. It skips the interactive workspace trust prompt.

| Command | Task |
| --- | --- |
| `claude -p "Explain git status"` | Print and exit |
| `claude -p "Explain JSON" --output-format json` | JSON response envelope |
| `claude -p "Explain JSON" --no-session-persistence` | Skip local session save |

:::quiz claude-code-compact
Which summarizes the current conversation to free context?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` = summary. `/clear` = new conversation.
:::

## Relevant Links

[Claude Code reference](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Git Commands Cheat Sheet](./git.md)
- [Markdown Cheat Sheet](./markdown.md)
- [Neovim Cheat Sheet](./neovim.md)
- [jq Cheat Sheet](./jq.md)
