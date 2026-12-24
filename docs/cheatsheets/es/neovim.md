---
reference: commands
title: "Guía rápida de Neovim: Lua, LSP y diagnóstico | LabEx"
description: "Pasa de Vim a Neovim 0.11+. Localiza init.lua, adapta opciones a Lua y usa LSP y diagnósticos sin plugins."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Guía rápida de Neovim

> [Laboratorio LabEx · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Pasa de Vim a Neovim 0.11+. Localiza init.lua, adapta opciones a Lua y usa LSP y diagnósticos sin plugins.

## De Vim a Neovim

### Inicio desde terminal

<!-- quick: nvim --clean -->

| Comando | Acción |
| --- | --- |
| `nvim --version` | Versión |
| `nvim main.c` | Abrir archivo |
| `nvim --clean` | Omitir ajustes y plugins del usuario |

### Localizar init.lua

<!-- quick: :echo stdpath('config') -->

Elige solo `init.lua` o `init.vim`. El laboratorio de Vim cubre la edición común.

| Comando | Acción |
| --- | --- |
| `:echo stdpath('config')` | Directorio de configuración |
| `:echo $MYVIMRC` | Archivo de inicio |
| `:echo stdpath('data')` | Datos |
| `:help nvim-from-vim` | Guía de migración |

## Configuración Lua

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Comando | Acción |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Ejecutar Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| Comando | Acción |
| --- | --- |
| `:lua print(vim.bo.filetype)` | Tipo de archivo |
| `:lua vim.print(vim.version())` | Detalles de versión |
| `:luafile %` | Ejecutar archivo Lua guardado |

:::quiz neovim-config
¿Qué archivo de inicio usa Lua?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## LSP integrado

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

Instala clangd aparte. Añade el ejemplo a init.lua y reabre un archivo C.

| Comando | Acción |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | Estado LSP |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Acciones del servidor

<!-- quick: :lua vim.lsp.buf.definition() -->

| Comando | Acción |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Definición |
| `:lua vim.lsp.buf.hover()` | Documentación |
| `:lua vim.lsp.buf.references()` | Referencias |
| `:lua vim.lsp.buf.rename()` | Renombrar símbolo |

:::quiz neovim-definition
¿Qué llamada de Lua va a la definición?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Diagnóstico y terminal

### Mensajes

<!-- quick: :lua vim.diagnostic.open_float() -->

| Comando | Acción |
| --- | --- |
| `]d` | Siguiente |
| `[d` | Anterior |
| `:lua vim.diagnostic.open_float()` | Ver detalles |
| `:lua vim.diagnostic.setloclist()` | Lista de ubicaciones |

### Modo terminal

| Comando | Acción |
| --- | --- |
| `:split \| terminal` | Terminal en división |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
¿Cómo comprobar LSP?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

Muestra los clientes activos.
:::

## Enlaces relacionados

[Neovim referencia](https://neovim.io/doc/user/)

- [Hoja de trucos de comandos Vim](./vim.md)
- [Guía rápida de tmux](./tmux.md)
- [Guía rápida de GDB](./gdb.md)
- [Guía rápida de Claude Code](./claude-code.md)
