---
reference: commands
title: "Neovim 치트 시트 · Lua 설정, LSP, 진단 | LabEx"
description: "Vim에서 Neovim 0.11 이상으로 전환할 때 init.lua를 찾고 Lua 설정과 내장 LSP, 진단을 플러그인 없이 사용하세요."
pdfUrl: '/cheatsheets/pdf/neovim-cheatsheet.pdf'
---

# Neovim 치트 시트

> [LabEx 실습 · Vim](https://labex.io/tutorials/intro-to-vim-636003)
>
> Vim에서 Neovim 0.11 이상으로 전환할 때 init.lua를 찾고 Lua 설정과 내장 LSP, 진단을 플러그인 없이 사용하세요.

## Vim에서 전환

### 셸에서 시작

<!-- quick: nvim --clean -->

| 명령어 | 작업 |
| --- | --- |
| `nvim --version` | 버전 |
| `nvim main.c` | 파일 열기 |
| `nvim --clean` | 사용자 설정과 플러그인 생략 |

### init.lua 위치

<!-- quick: :echo stdpath('config') -->

`init.lua`와 `init.vim` 중 하나만 사용하세요. Vim 실습은 공통 편집 기능을 다룹니다.

| 명령어 | 작업 |
| --- | --- |
| `:echo stdpath('config')` | 설정 폴더 |
| `:echo $MYVIMRC` | 시작 파일 |
| `:echo stdpath('data')` | 데이터 폴더 |
| `:help nvim-from-vim` | 이전 안내 |

## Lua 설정

### Vimscript -> init.lua

<!-- quick: vim.opt.number = true -->

| 명령어 | 작업 |
| --- | --- |
| `vim.opt.number = true` | set number |
| `vim.opt.expandtab = true` | set expandtab |
| `vim.opt.shiftwidth = 2` | set shiftwidth=2 |
| `vim.g.mapleader = " "` | let mapleader = " " |
| `vim.keymap.set("n", "<leader>w", "<cmd>write<cr>")` | nnoremap <leader>w :write<CR> |

### Lua 실행

<!-- quick: :lua print(vim.bo.filetype) -->

| 명령어 | 작업 |
| --- | --- |
| `:lua print(vim.bo.filetype)` | 파일 형식 |
| `:lua vim.print(vim.version())` | 버전 상세 |
| `:luafile %` | 저장된 Lua 파일 실행 |

:::quiz neovim-config
Lua 시작 파일은?

- [ ] `.vimrc`
- [x] `init.lua`
- [ ] `config.json`
- [ ] `nvim.rc`

`stdpath('config') .. '/init.lua'`
:::

## 내장 LSP

### clangd (0.11+)

<!-- quick: :checkhealth vim.lsp -->

clangd를 별도로 설치하고 init.lua에 예제를 추가한 뒤 C 파일을 다시 여세요.

| 명령어 | 작업 |
| --- | --- |
| `:echo executable('clangd')` | 1 = OK |
| `:checkhealth vim.lsp` | LSP 상태 |

```lua
vim.lsp.config('clangd', {
  cmd = { 'clangd' },
  filetypes = { 'c', 'cpp' },
  root_markers = { 'compile_commands.json', '.git' },
})
vim.lsp.enable('clangd')
```

### 언어 서버 동작

<!-- quick: :lua vim.lsp.buf.definition() -->

| 명령어 | 작업 |
| --- | --- |
| `:lua vim.lsp.buf.definition()` | 정의 |
| `:lua vim.lsp.buf.hover()` | 문서 |
| `:lua vim.lsp.buf.references()` | 참조 |
| `:lua vim.lsp.buf.rename()` | 기호 이름 변경 |

:::quiz neovim-definition
정의로 이동하는 Lua 호출은?

- [ ] `vim.lsp.buf.hover()`
- [ ] `vim.lsp.buf.rename()`
- [ ] `vim.lsp.buf.references()`
- [x] `vim.lsp.buf.definition()`

`vim.lsp.buf.definition()` -> `textDocument/definition`.
:::

## 진단과 터미널

### 진단 메시지

<!-- quick: :lua vim.diagnostic.open_float() -->

| 명령어 | 작업 |
| --- | --- |
| `]d` | 다음 진단 |
| `[d` | 이전 진단 |
| `:lua vim.diagnostic.open_float()` | 상세 보기 |
| `:lua vim.diagnostic.setloclist()` | 위치 목록 |

### 터미널 모드

| 명령어 | 작업 |
| --- | --- |
| `:split \| terminal` | 분할 터미널 열기 |
| `i` | Normal -> Terminal |
| `Ctrl+\ Ctrl+n` | Terminal -> Normal |

:::quiz neovim-lsp
LSP 상태를 확인하려면?

- [ ] `:ls`
- [ ] `:messages`
- [ ] `:version`
- [x] `:checkhealth vim.lsp`

활성 클라이언트를 표시합니다.
:::

## 관련 링크

[Neovim 참조](https://neovim.io/doc/user/)

- [Vim 명령어 치트 시트](./vim.md)
- [tmux 치트시트](./tmux.md)
- [GDB 치트 시트](./gdb.md)
- [Claude Code 치트 시트](./claude-code.md)
