---
reference: commands
title: "Neovim 速查表：Lua 配置、LSP 与诊断 | LabEx"
description: "从 Vim 转到 Neovim 0.11+，定位 init.lua，把设置改写成 Lua，无需插件即可配置内置 LSP 并查看诊断。"
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Neovim 速查表

> [LabEx 实验 · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> 从 Vim 转到 Neovim 0.11+，定位 init.lua，把设置改写成 Lua，无需插件即可配置内置 LSP 并查看诊断。

## 从 Vim 迁移

### 在终端启动

<!-- quick: nvim --clean -->

| 命令 | 操作 |
| --- | --- |
| `nvim --version` | 版本 |
| `nvim main.c` | 打开文件 |
| `nvim --clean` | 跳过用户配置和插件 |

### 查找 init.lua

<!-- quick: :echo stdpath('config') -->

配置目录中只保留 `init.lua` 或 `init.vim` 之一。上方 Vim 实验用于练习通用编辑操作。

| 命令 | 操作 |
| --- | --- |
| `:echo stdpath('config')` | 配置目录 |
| `:echo $MYVIMRC` | 启动文件 |
| `:echo stdpath('data')` | 数据目录 |
| `:help nvim-from-vim` | 迁移指南 |

## Lua 配置

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| 命令 | 操作 |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### 运行 Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| 命令 | 操作 |
| --- | --- |
| `:lua print(vim.bo.filetype)` | 文件类型 |
| `:lua vim.print(vim.version())` | 版本详情 |
| `:luafile %` | 运行已保存的当前 Lua 文件 |

:::quiz neovim-config
哪个启动文件使用 Lua？

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## 内置 LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

另行安装 clangd。将示例加入 init.lua 后重新打开 C 文件。

| 命令 | 操作 |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | LSP 状态 |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### 语言服务器操作

<!-- quick: :lua vim.lsp.buf.definition() -->

| 命令 | 操作 |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | 定义 |
| `:lua vim.lsp.buf.hover()` | 文档 |
| `:lua vim.lsp.buf.references()` | 引用 |
| `:lua vim.lsp.buf.rename()` | 重命名符号 |

:::quiz neovim-definition
哪个 Lua 调用跳转到定义？

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## 诊断与终端

### 诊断消息

<!-- quick: :lua vim.diagnostic.open_float() -->

| 命令 | 操作 |
| --- | --- |
| `]d` | 下一条诊断 |
| `[d` | 上一条诊断 |
| `:lua vim.diagnostic.open_float()` | 查看详情 |
| `:lua vim.diagnostic.setloclist()` | 位置列表 |

### 终端模式

| 命令 | 操作 |
| --- | --- |
| `:split \| terminal` | 分屏打开终端 |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
哪个命令检查 LSP 状态？

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

`:checkhealth vim.lsp` 会列出活动客户端。
:::

## 相关链接

[Neovim 参考资料](https://neovim.io/doc/user/)

- [Vim 命令速查表](./vim.md)
- [tmux 速查表](./tmux.md)
- [GDB 速查表](./gdb.md)
- [Claude Code 速查表](./claude-code.md)
