---
reference: commands
title: "Neovim Cheat Sheet: Lua Config, LSP & Diagnostics | LabEx"
description: "Coming from Vim? Find init.lua, translate settings into Lua, configure built-in LSP and navigate diagnostics in Neovim 0.11+ without plugins."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Neovim Cheat Sheet

> [LabEx lab · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Coming from Vim? Find init.lua, translate settings into Lua, configure built-in LSP and navigate diagnostics in Neovim 0.11+ without plugins.

## Vim to Neovim

### Start in a shell

<!-- quick: nvim --clean -->

| Command | Task |
| --- | --- |
| `nvim --version` | Version |
| `nvim main.c` | Open file |
| `nvim --clean` | Skip user config and plugins |

### Find init.lua

<!-- quick: :echo stdpath('config') -->

Choose `init.lua` or `init.vim` in the config directory. Keep just one. The linked Vim lab covers shared editing basics.

| Command | Task |
| --- | --- |
| `:echo stdpath('config')` | Config directory |
| `:echo $MYVIMRC` | Startup file |
| `:echo stdpath('data')` | Data directory |
| `:help nvim-from-vim` | Migration guide |

## Lua configuration

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Command | Task |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Run Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| Command | Task |
| --- | --- |
| `:lua print(vim.bo.filetype)` | File type |
| `:lua vim.print(vim.version())` | Version details |
| `:luafile %` | Run saved Lua file |

:::quiz neovim-config
Which startup file uses Lua?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## Built-in LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

Install clangd separately. Add this to init.lua and reopen a C file.

| Command | Task |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | LSP status |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Language server actions

<!-- quick: :lua vim.lsp.buf.definition() -->

| Command | Task |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Definition |
| `:lua vim.lsp.buf.hover()` | Documentation |
| `:lua vim.lsp.buf.references()` | References |
| `:lua vim.lsp.buf.rename()` | Rename symbol |

:::quiz neovim-definition
Which Lua call goes to the definition?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Diagnostics and terminal

### Diagnostic messages

<!-- quick: :lua vim.diagnostic.open_float() -->

| Command | Task |
| --- | --- |
| `]d` | Next diagnostic |
| `[d` | Previous diagnostic |
| `:lua vim.diagnostic.open_float()` | Show details |
| `:lua vim.diagnostic.setloclist()` | Location list |

### Terminal mode

| Command | Task |
| --- | --- |
| `:split \| terminal` | Open terminal split |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
Which command checks LSP health?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

`:checkhealth vim.lsp` lists active clients.
:::

## Relevant Links

[Neovim reference](https://neovim.io/doc/user/)

- [Vim Commands Cheat Sheet](./vim.md)
- [tmux Cheat Sheet](./tmux.md)
- [GDB Cheat Sheet](./gdb.md)
- [Claude Code Cheat Sheet](./claude-code.md)
