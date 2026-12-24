---
reference: commands
title: "Claude Code チートシート：CLI とスラッシュコマンド | LabEx"
description: "Claude Code の CLI とスラッシュコマンドで計画、権限、CLAUDE.md、セッション再開、コンテキスト、JSON 出力を確認します。"
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Claude Code チートシート

> [LabEx 演習 · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Claude Code の CLI とスラッシュコマンドで計画、権限、CLAUDE.md、セッション再開、コンテキスト、JSON 出力を確認します。

## Claude Code CLI

### ターミナル

<!-- quick: claude --help -->

オプションは 2.1.311 で確認。端末で `claude --help`、セッションで `/help` を使い、利用可能なコマンドを確認します。

| コマンド | 操作 |
| --- | --- |
| `claude --version` | バージョン |
| `claude --help` | CLI オプション |
| `claude` | 対話セッション |
| `claude "Explain README.md"` | 質問して開始 |

### 端末から再開

<!-- quick: claude --continue -->

| コマンド | 操作 |
| --- | --- |
| `claude --continue` | このディレクトリの直近の会話 |
| `claude --resume` | セッション選択 |
| `claude --resume docs-fix` | 名前で再開 |

## スラッシュコマンド

### セッション操作

<!-- quick: /help -->

| コマンド | 操作 |
| --- | --- |
| `/help` | 利用可能なコマンド |
| `/rename docs-fix` | 名前を付ける |
| `/branch` | 会話を分岐 |
| `/resume` | 会話を再開 |
| `/exit` | 終了 |

### モデルと状態

| コマンド | 操作 |
| --- | --- |
| `/model` | モデル選択 |
| `/status` | アカウントと接続 |
| `/usage` | 使用量と上限 |
| `/doctor` | 設定の診断 |

:::quiz claude-code-resume
名前を指定せずこの場所の直近の会話を再開するには？

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## プロジェクト指示と権限

### CLAUDE.md

<!-- quick: /init -->

| コマンド | 操作 |
| --- | --- |
| `/init` | 指示を初期化 |
| `/memory` | メモリファイルを確認 |
| `/permissions` | ツール権限を管理 |

### 計画とレビュー

<!-- quick: claude --permission-mode plan -->

| コマンド | 操作 |
| --- | --- |
| `claude --permission-mode plan` | 端末 · プランモードで起動 |
| `/plan` | 会話 · 計画 |
| `/diff` | 会話 · 差分を確認 |

:::quiz claude-code-rules
ツールの権限ルールを確認する場所は？

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## コンテキストと出力

### 会話のコンテキスト

<!-- quick: /context -->

| コマンド | 操作 |
| --- | --- |
| `/context` | 使用量を確認 |
| `/compact Keep test failures` | 重点を指定して要約 |
| `/clear` | 新規会話 |

### 非対話 CLI

<!-- quick: claude -p "Explain git status" -->

信頼できる場所でのみ使います。ワークスペースの信頼確認は省略されます。

| コマンド | 操作 |
| --- | --- |
| `claude -p "Explain git status"` | 出力して終了 |
| `claude -p "Explain JSON" --output-format json` | JSON 形式の応答 |
| `claude -p "Explain JSON" --no-session-persistence` | ローカル保存を省略 |

:::quiz claude-code-compact
会話を要約して空きを作るコマンドは？

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` は要約、`/clear` は新規会話です。
:::

## 関連リンク

[Claude Code リファレンス](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Git コマンドチートシート](./git.md)
- [Markdown チートシート](./markdown.md)
- [Neovim チートシート](./neovim.md)
- [jq チートシート](./jq.md)
