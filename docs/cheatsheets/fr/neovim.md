---
reference: commands
title: "Aide-mémoire Neovim : Lua, LSP et diagnostic | LabEx"
description: "Passez de Vim à Neovim 0.11+. Trouvez init.lua, adaptez vos options en Lua et utilisez LSP et les diagnostics sans extension."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Aide-mémoire Neovim

> [TP LabEx · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Passez de Vim à Neovim 0.11+. Trouvez init.lua, adaptez vos options en Lua et utilisez LSP et les diagnostics sans extension.

## De Vim à Neovim

### Lancer dans un terminal

<!-- quick: nvim --clean -->

| Commande | Action |
| --- | --- |
| `nvim --version` | Version |
| `nvim main.c` | Ouvrir un fichier |
| `nvim --clean` | Ignorer config et extensions utilisateur |

### Trouver init.lua

<!-- quick: :echo stdpath('config') -->

Gardez uniquement `init.lua` ou `init.vim`. Le TP Vim couvre les bases communes.

| Commande | Action |
| --- | --- |
| `:echo stdpath('config')` | Dossier de configuration |
| `:echo $MYVIMRC` | Fichier de démarrage |
| `:echo stdpath('data')` | Données |
| `:help nvim-from-vim` | Guide de migration |

## Configuration Lua

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Commande | Action |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Exécuter Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| Commande | Action |
| --- | --- |
| `:lua print(vim.bo.filetype)` | Type de fichier |
| `:lua vim.print(vim.version())` | Détails de version |
| `:luafile %` | Exécuter le fichier Lua enregistré |

:::quiz neovim-config
Quel fichier de démarrage utilise Lua ?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## LSP intégré

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

Installez clangd séparément. Ajoutez ce code à init.lua et rouvrez un fichier C.

| Commande | Action |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | État LSP |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Actions du serveur

<!-- quick: :lua vim.lsp.buf.definition() -->

| Commande | Action |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Définition |
| `:lua vim.lsp.buf.hover()` | Documentation |
| `:lua vim.lsp.buf.references()` | Références |
| `:lua vim.lsp.buf.rename()` | Renommer le symbole |

:::quiz neovim-definition
Quel appel Lua va à la définition ?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Diagnostic et terminal

### Messages

<!-- quick: :lua vim.diagnostic.open_float() -->

| Commande | Action |
| --- | --- |
| `]d` | Suivant |
| `[d` | Précédent |
| `:lua vim.diagnostic.open_float()` | Voir les détails |
| `:lua vim.diagnostic.setloclist()` | Liste de positions |

### Mode terminal

| Commande | Action |
| --- | --- |
| `:split \| terminal` | Terminal en volet |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
Comment diagnostiquer LSP ?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

La commande indique les clients actifs.
:::

## Liens utiles

[Neovim référence](https://neovim.io/doc/user/)

- [Aide-mémoire des commandes Vim](./vim.md)
- [Aide-mémoire tmux](./tmux.md)
- [Aide-mémoire GDB](./gdb.md)
- [Aide-mémoire Claude Code](./claude-code.md)
