---
reference: keys
pdfUrl: '/cheatsheets/pdf/vim-cheatsheet.pdf'
title: 'Folha de consulta de comandos Vim | LabEx'
description: 'Abra um arquivo com vim no terminal. No Vim, pressione Esc para voltar ao modo normal antes de usar estes atalhos.'
---

# Folha de consulta de comandos Vim

> [Pratique comandos Vim no terminal](https://labex.io/tutorials/linux-how-to-change-vim-input-modes-437742)
>
> Use esta folha de consulta de comandos Vim como referência prática para editar arquivos pela linha de comando. Ela cobre modos do Vim, movimento do cursor, comandos de inserção e substituição, seleções visuais, copiar e colar, busca e substituição, buffers, janelas, abas, macros, marcas, registradores e configuração básica.

## Modes & Basic Control

### Open Vim: `vim file`

<!-- quick[Abrir arquivo]: vim notes.txt -->

| Comando | Ação |
| --- | --- |
| `vim notes.txt` | Open a file |
| `vim file1.txt file2.txt` | Open multiple files |
| `vim +25 app.py` | Open file at a specific line |
| `vim +/TODO app.py` | Open file at the first match |

### Switch Modes: `i`, `Esc`, `v`, `:`

| Teclas | Ação |
| --- | --- |
| `i` | Insert before cursor |
| `a` | Insert after cursor |
| `o` | Open a new line below and insert |
| `O` | Open a new line above and insert |
| `Esc` | Return to normal mode |
| `v` | Start visual mode |
| `V` | Start visual line mode |
| `Ctrl-v` | Start visual block mode |
| `:` | Start command-line mode |

### Save and Quit: `:w`, `:q`

<!-- quick[Salvar e sair]: :wq -->

| Teclas | Ação |
| --- | --- |
| `:w` | Save the current file |
| `:q` | Quit the current window |
| `:wq` | Save and quit |
| `:x` | Quit, writing only if changed |
| `:q!` | Quit without saving |
| `:w file` | Write a copy to another file |

## Cursor Movement

### Basic Movement: `h`, `j`, `k`, `l`

| Teclas | Ação |
| --- | --- |
| `h` | Move left |
| `j` | Move down |
| `k` | Move up |
| `l` | Move right |

### Word Movement: `w`, `b`, `e`

| Teclas | Ação |
| --- | --- |
| `w` | Move to the next word |
| `W` | Move to the next WORD separated by whitespace |
| `b` | Move back one word |
| `B` | Move back one WORD |
| `e` | Move to the end of the current or next word |
| `ge` | Move to the end of the previous word |

### Line Movement: `0`, `^`, `$`

| Teclas | Ação |
| --- | --- |
| `0` | Move to the beginning of the line |
| `^` | Move to the first non-blank character |
| `$` | Move to the end of the line |
| `g_` | Move to the last non-blank character |

### File Movement: `gg`, `G`

<!-- quick[Ir à primeira linha]: gg -->

| Teclas | Ação |
| --- | --- |
| `gg` | Go to the first line |
| `G` | Go to the last line |
| `25G` | Go to line 25 |
| `:25` | Go to line 25 |
| `Ctrl-d` | Move down half a page |
| `Ctrl-u` | Move up half a page |
| `Ctrl-f` | Move forward one page |
| `Ctrl-b` | Move backward one page |

## Editing Commands

### Delete Text: `d`

| Teclas | Ação |
| --- | --- |
| `x` | Delete character under cursor |
| `dw` | Delete to the start of the next word |
| `de` | Delete to the end of the current word |
| `dd` | Delete the current line |
| `2dd` | Delete two lines |
| `d$` | Delete to the end of the line |
| `d0` | Delete to the beginning of the line |

### Change Text: `c`

| Teclas | Ação |
| --- | --- |
| `cw` | Change word |
| `ciw` | Change inside word |
| `cc` | Change the whole line |
| `c$` | Change to the end of the line |
| `ci"` | Change inside double quotes |
| `ci)` | Change inside parentheses |

### Copy and Paste: `y`, `p`

<!-- quick[Copiar linha]: yy -->

| Teclas | Ação |
| --- | --- |
| `yy` | Yank the current line |
| `2yy` | Yank two lines |
| `yw` | Yank word |
| `y$` | Yank to the end of the line |
| `p` | Paste after cursor or below line |
| `P` | Paste before cursor or above line |

### Undo and Redo: `u`, `Ctrl-r`

<!-- quick[Desfazer última edição]: u -->

| Teclas | Ação |
| --- | --- |
| `u` | Undo the last change |
| `U` | Undo all latest changes on the current line |
| `Ctrl-r` | Redo the last undone change |
| `.` | Repeat the last change |

## Search & Replace

### Search Text: `/pattern`

<!-- quick[Pesquisar para a frente]: /TODO -->

| Teclas | Ação |
| --- | --- |
| `/error` | Search forward for error |
| `?error` | Search backward for error |
| `n` | Jump to the next match |
| `N` | Jump to the previous match |
| `*` | Search for the word under cursor |
| `#` | Search backward for the word under cursor |
| `:set hlsearch` | Highlight matches |
| `:nohlsearch` | Clear search highlighting |

### Replace Text: `:s`

| Teclas | Ação |
| --- | --- |
| `:s/old/new/` | Replace first match on current line |
| `:s/old/new/g` | Replace all matches on current line |
| `:%s/old/new/g` | Replace all matches in the file |
| `:%s/old/new/gc` | Replace all matches with confirmation |
| `:10,20s/foo/bar/g` | Replace between lines 10 and 20 |

## Visual Mode

### Select Text: `v`, `V`, `Ctrl-v`

| Teclas | Ação |
| --- | --- |
| `v` | Select by character |
| `V` | Select whole lines |
| `Ctrl-v` | Select a block |
| `o` | Move to the other end of the selection |
| `y` | Yank selected text |
| `d` | Delete selected text |
| `>` | Indent selected text |
| `<` | Unindent selected text |

### Visual Block Editing

| Teclas | Ação |
| --- | --- |
| `Ctrl-v` | Start block selection |
| `j/k` | Extend selection down or up |
| `I` | Insert before selected block |
| `A` | Append after selected block |
| `Esc` | Apply edit to all selected lines |

## Files, Buffers, Windows & Tabs

### File Commands

| Teclas | Ação |
| --- | --- |
| `:e file.txt` | Open another file |
| `:e!` | Reload current file and discard changes |
| `:r file.txt` | Read another file into current buffer |
| `:w` | Save current file |
| `:saveas new.txt` | Save current file as new.txt |

### Buffer Commands

| Teclas | Ação |
| --- | --- |
| `:ls` | List buffers |
| `:bnext` | Go to next buffer |
| `:bprev` | Go to previous buffer |
| `:b 3` | Go to buffer 3 |
| `:bd` | Delete current buffer |

### Window Commands

| Teclas | Ação |
| --- | --- |
| `:split file.txt` | Horizontal split |
| `:vsplit file.txt` | Vertical split |
| `Ctrl-w h` | Move to left window |
| `Ctrl-w j` | Move to lower window |
| `Ctrl-w k` | Move to upper window |
| `Ctrl-w l` | Move to right window |
| `Ctrl-w =` | Make windows equal size |

### Tab Commands

| Teclas | Ação |
| --- | --- |
| `:tabnew file.txt` | Open file in a new tab |
| `:tabnext` | Go to next tab |
| `:tabprev` | Go to previous tab |
| `:tabclose` | Close current tab |
| `gt` | Go to next tab |
| `gT` | Go to previous tab |

## Marks, Registers & Macros

### Marks: `m`

| Teclas | Ação |
| --- | --- |
| `ma` | Set mark a |
| `'a` | Jump to the line of mark a |
| `` `a `` | Jump to the exact position of mark a |
| `:marks` | List marks |

### Registers: `"`

| Teclas | Ação |
| --- | --- |
| `"ayy` | Yank current line into register a |
| `"ap` | Paste from register a |
| `":p` | Paste the last command-line command |
| `"0p` | Paste the last yanked text |
| `:reg` | List registers |

### Macros: `q`

| Teclas | Ação |
| --- | --- |
| `qa` | Start recording macro into register a |
| `q` | Stop recording |
| `@a` | Run macro a |
| `@@` | Repeat the last macro |
| `5@a` | Run macro a five times |

## Configuration Commands

### Useful Settings

| Teclas | Ação |
| --- | --- |
| `:set number` | Números de linha |
| `:set relativenumber` | Numeração relativa |
| `:set expandtab` | Indentar com espaços |
| `:set tabstop=2` | Largura da tabulação |
| `:set shiftwidth=2` | Largura da indentação |
| `:set ignorecase` | Ignorar maiúsculas |
| `:set smartcase` | Distinguir se houver maiúsculas |
| `:set wrap` | Quebrar linhas |
| `:set nowrap` | Desativar quebra |
| `:syntax on` | Realçar sintaxe |

### Edit Vim Configuration

| Teclas | Ação |
| --- | --- |
| `:e ~/.vimrc` | Editar configuração |
| `:source ~/.vimrc` | Recarregar configuração |

## Relevant Links

- [Bash Commands Cheat Sheet](./shell.md)
- [Guia rápido do tmux](./tmux.md)
- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Git Commands Cheat Sheet](./git.md)
- [DevOps Cheat Sheet](./devops.md)
- [Guia rápido de Neovim](./neovim.md)
