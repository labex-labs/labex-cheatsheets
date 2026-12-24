---
reference: commands
title: "Neovim Spickzettel – Lua, LSP und Diagnose | LabEx"
description: "Von Vim zu Neovim 0.11+. init.lua finden, Optionen in Lua setzen und LSP sowie Diagnosen ohne Plugins nutzen."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Neovim Spickzettel

> [LabEx-Übung · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Von Vim zu Neovim 0.11+. init.lua finden, Optionen in Lua setzen und LSP sowie Diagnosen ohne Plugins nutzen.

## Von Vim zu Neovim

### In der Shell starten

<!-- quick: nvim --clean -->

| Befehl | Aktion |
| --- | --- |
| `nvim --version` | Version |
| `nvim main.c` | Datei öffnen |
| `nvim --clean` | Ohne Benutzerkonfiguration und eigene Plugins |

### init.lua finden

<!-- quick: :echo stdpath('config') -->

Nur `init.lua` oder `init.vim` verwenden. Die Vim-Übung behandelt gemeinsame Grundlagen.

| Befehl | Aktion |
| --- | --- |
| `:echo stdpath('config')` | Konfigurationsordner |
| `:echo $MYVIMRC` | Startdatei |
| `:echo stdpath('data')` | Datenordner |
| `:help nvim-from-vim` | Umstiegshilfe |

## Lua-Konfiguration

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Befehl | Aktion |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Lua ausführen

<!-- quick: :lua print(vim.bo.filetype) -->

| Befehl | Aktion |
| --- | --- |
| `:lua print(vim.bo.filetype)` | Dateityp |
| `:lua vim.print(vim.version())` | Versionsdetails |
| `:luafile %` | Gespeicherte Lua-Datei ausführen |

:::quiz neovim-config
Welche Startdatei nutzt Lua?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## Integriertes LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

clangd separat installieren, Beispiel in init.lua einfügen und C-Datei erneut öffnen.

| Befehl | Aktion |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | LSP-Status |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Serveraktionen

<!-- quick: :lua vim.lsp.buf.definition() -->

| Befehl | Aktion |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Definition |
| `:lua vim.lsp.buf.hover()` | Dokumentation |
| `:lua vim.lsp.buf.references()` | Verweise |
| `:lua vim.lsp.buf.rename()` | Symbol umbenennen |

:::quiz neovim-definition
Welcher Lua-Aufruf springt zur Definition?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Diagnose und Terminal

### Diagnosemeldungen

<!-- quick: :lua vim.diagnostic.open_float() -->

| Befehl | Aktion |
| --- | --- |
| `]d` | Nächste Meldung |
| `[d` | Vorige Meldung |
| `:lua vim.diagnostic.open_float()` | Details anzeigen |
| `:lua vim.diagnostic.setloclist()` | Positionsliste |

### Terminalmodus

| Befehl | Aktion |
| --- | --- |
| `:split \| terminal` | Terminal im Teilfenster |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
Wie prüft man LSP?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

Der Befehl zeigt aktive Clients.
:::

## Weiterführende Links

[Neovim Referenz](https://neovim.io/doc/user/)

- [Vim Befehle Spickzettel](./vim.md)
- [tmux Cheat Sheet](./tmux.md)
- [GDB Spickzettel](./gdb.md)
- [Claude Code Spickzettel](./claude-code.md)
