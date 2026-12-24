---
reference: commands
title: "Neovim チートシート：Lua 設定・LSP・診断 | LabEx"
description: "Vim から Neovim 0.11 以降へ。init.lua の場所、Lua 設定、プラグイン不要の LSP と診断を確認します。"
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Neovim チートシート

> [LabEx 演習 · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Vim から Neovim 0.11 以降へ。init.lua の場所、Lua 設定、プラグイン不要の LSP と診断を確認します。

## Vim からの移行

### シェルから起動

<!-- quick: nvim --clean -->

| コマンド | 操作 |
| --- | --- |
| `nvim --version` | バージョン |
| `nvim main.c` | ファイルを開く |
| `nvim --clean` | ユーザー設定と追加プラグインを省略 |

### init.lua の場所

<!-- quick: :echo stdpath('config') -->

`init.lua` と `init.vim` はどちらか一方を使います。Vim 演習は共通の基本操作を扱います。

| コマンド | 操作 |
| --- | --- |
| `:echo stdpath('config')` | 設定ディレクトリ |
| `:echo $MYVIMRC` | 起動ファイル |
| `:echo stdpath('data')` | データの場所 |
| `:help nvim-from-vim` | 移行ガイド |

## Lua 設定

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| コマンド | 操作 |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Lua の実行

<!-- quick: :lua print(vim.bo.filetype) -->

| コマンド | 操作 |
| --- | --- |
| `:lua print(vim.bo.filetype)` | ファイル形式 |
| `:lua vim.print(vim.version())` | バージョン詳細 |
| `:luafile %` | 保存済み Lua ファイルを実行 |

:::quiz neovim-config
Lua の起動ファイルは？

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## 組み込み LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

clangd を別途インストールし、例を init.lua に追加して C ファイルを開き直します。

| コマンド | 操作 |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | LSP の状態 |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### 言語サーバー操作

<!-- quick: :lua vim.lsp.buf.definition() -->

| コマンド | 操作 |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | 定義 |
| `:lua vim.lsp.buf.hover()` | ドキュメント |
| `:lua vim.lsp.buf.references()` | 参照 |
| `:lua vim.lsp.buf.rename()` | シンボル名を変更 |

:::quiz neovim-definition
定義へ移動する Lua 呼び出しは？

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## 診断と端末

### 診断メッセージ

<!-- quick: :lua vim.diagnostic.open_float() -->

| コマンド | 操作 |
| --- | --- |
| `]d` | 次の診断 |
| `[d` | 前の診断 |
| `:lua vim.diagnostic.open_float()` | 詳細表示 |
| `:lua vim.diagnostic.setloclist()` | 位置リスト |

### 端末モード

| コマンド | 操作 |
| --- | --- |
| `:split \| terminal` | 分割して端末を開く |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
LSP を診断するコマンドは？

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

動作中のクライアントを一覧できます。
:::

## 関連リンク

[Neovim リファレンス](https://neovim.io/doc/user/)

- [Vim コマンドチートシート](./vim.md)
- [tmux チートシート](./tmux.md)
- [GDB チートシート](./gdb.md)
- [Claude Code チートシート](./claude-code.md)
