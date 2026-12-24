---
reference: commands
title: "Шпаргалка по Neovim: Lua, LSP и диагностика | LabEx"
description: "Переход с Vim на Neovim 0.11+. Найдите init.lua, перенесите настройки на Lua и используйте LSP и диагностику без плагинов."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Шпаргалка по Neovim

> [Практика LabEx · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Переход с Vim на Neovim 0.11+. Найдите init.lua, перенесите настройки на Lua и используйте LSP и диагностику без плагинов.

## С Vim на Neovim

### Запуск в оболочке

<!-- quick: nvim --clean -->

| Команда | Действие |
| --- | --- |
| `nvim --version` | Версия |
| `nvim main.c` | Открыть файл |
| `nvim --clean` | Без настроек и плагинов пользователя |

### Поиск init.lua

<!-- quick: :echo stdpath('config') -->

Выберите один файл, `init.lua` или `init.vim`. Практика Vim охватывает общие основы.

| Команда | Действие |
| --- | --- |
| `:echo stdpath('config')` | Каталог настроек |
| `:echo $MYVIMRC` | Файл запуска |
| `:echo stdpath('data')` | Каталог данных |
| `:help nvim-from-vim` | Руководство по переходу |

## Настройка Lua

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| Команда | Действие |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Выполнение Lua

<!-- quick: :lua print(vim.bo.filetype) -->

| Команда | Действие |
| --- | --- |
| `:lua print(vim.bo.filetype)` | Тип файла |
| `:lua vim.print(vim.version())` | Сведения о версии |
| `:luafile %` | Выполнить сохранённый Lua-файл |

:::quiz neovim-config
Какой файл запуска использует Lua?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## Встроенный LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

Установите clangd отдельно, добавьте пример в init.lua и заново откройте файл C.

| Команда | Действие |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | Состояние LSP |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### Действия сервера

<!-- quick: :lua vim.lsp.buf.definition() -->

| Команда | Действие |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | Определение |
| `:lua vim.lsp.buf.hover()` | Документация |
| `:lua vim.lsp.buf.references()` | Ссылки |
| `:lua vim.lsp.buf.rename()` | Переименовать символ |

:::quiz neovim-definition
Какой вызов Lua открывает определение?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## Диагностика и терминал

### Сообщения

<!-- quick: :lua vim.diagnostic.open_float() -->

| Команда | Действие |
| --- | --- |
| `]d` | Следующее |
| `[d` | Предыдущее |
| `:lua vim.diagnostic.open_float()` | Подробности |
| `:lua vim.diagnostic.setloclist()` | Список позиций |

### Режим терминала

| Команда | Действие |
| --- | --- |
| `:split \| terminal` | Терминал в отдельном окне |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
Как проверить LSP?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

Команда показывает активные клиенты.
:::

## Полезные ссылки

[Neovim справочник](https://neovim.io/doc/user/)

- [Шпаргалка по командам Vim](./vim.md)
- [Шпаргалка по tmux](./tmux.md)
- [Шпаргалка по GDB](./gdb.md)
- [Шпаргалка по Claude Code](./claude-code.md)
