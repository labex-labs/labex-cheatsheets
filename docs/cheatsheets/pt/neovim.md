---
reference: commands
title: "Guia rápido de Neovim: Lua, LSP e diagnóstico | LabEx"
description: "Migre do Vim para o Neovim 0.11+. Localize init.lua, configure opções em Lua e use LSP e diagnósticos sem plugins."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Guia rápido de Neovim

> [Laboratório LabEx · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Migre do Vim para o Neovim 0.11+. Localize init.lua, configure opções em Lua e use LSP e diagnósticos sem plugins.

## Do Vim ao Neovim

### Iniciar no terminal

<!-- quick: nvim --clean -->

| Comando | Ação |
| --- | --- |
| `nvim --version` | Versão |
| `nvim main.c` | Abrir arquivo |
| `nvim --clean` | Ignorar configuração e plugins do usuário |

### Localizar init.lua

<!-- quick: :echo stdpath('config') -->

Use só `init.lua` ou `init.vim`. O laboratório de Vim cobre a edição básica comum.

| Comando | Ação |
| --- | --- |
| `:echo stdpath('config')` | Pasta de configuração |
| `:echo $MYVIMRC` | Arquivo inicial |
| `:echo stdpath('data')` | Pasta de dados |
| `:help nvim-from-vim` | Guia de migração |

## Configuração Lua

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Comando | Ação |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Executar Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| Comando | Ação |
| --- | --- |
| `:lua print(vim.bo.filetype)` | Tipo de arquivo |
| `:lua vim.print(vim.version())` | Detalhes da versão |
| `:luafile %` | Executar arquivo Lua salvo |

:::quiz neovim-config
Qual arquivo inicial usa Lua?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## LSP integrado

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

Instale clangd separadamente, adicione o exemplo a init.lua e reabra um arquivo C.

| Comando | Ação |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | Estado do LSP |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Ações do servidor

<!-- quick: :lua vim.lsp.buf.definition() -->

| Comando | Ação |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Definição |
| `:lua vim.lsp.buf.hover()` | Documentação |
| `:lua vim.lsp.buf.references()` | Referências |
| `:lua vim.lsp.buf.rename()` | Renomear símbolo |

:::quiz neovim-definition
Qual chamada Lua abre a definição?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Diagnóstico e terminal

### Mensagens

<!-- quick: :lua vim.diagnostic.open_float() -->

| Comando | Ação |
| --- | --- |
| `]d` | Próximo |
| `[d` | Anterior |
| `:lua vim.diagnostic.open_float()` | Ver detalhes |
| `:lua vim.diagnostic.setloclist()` | Lista de locais |

### Modo terminal

| Comando | Ação |
| --- | --- |
| `:split \| terminal` | Terminal em divisão |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
Como verificar o LSP?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

Mostra os clientes ativos.
:::

## Links relacionados

[Neovim referência](https://neovim.io/doc/user/)

- [Folha de consulta de comandos Vim](./vim.md)
- [Guia rápido do tmux](./tmux.md)
- [Guia rápido de GDB](./gdb.md)
- [Guia rápido de Claude Code](./claude-code.md)
