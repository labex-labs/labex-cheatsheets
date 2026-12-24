---
reference: keys
pdfUrl: '/cheatsheets/pdf/vim-cheatsheet.pdf'
title: 'Hoja de trucos de comandos Vim | LabEx'
description: 'Abre un archivo con vim desde la terminal. Dentro de Vim, pulsa Esc para volver al modo normal antes de usar estos atajos.'
---

# Hoja de trucos de comandos Vim

> [Practica comandos Vim en la terminal](https://labex.io/tutorials/linux-how-to-change-vim-input-modes-437742)
>
> Use esta hoja de trucos de comandos Vim como referencia práctica para editar archivos desde la línea de comandos. Cubre modos de Vim, movimiento del cursor, comandos de inserción y reemplazo, selección visual, copiar y pegar, búsqueda y reemplazo, buffers, ventanas, pestañas, macros, marcas, registros y configuración básica.

## Modes & Basic Control

### Open Vim: `vim file`

<!-- quick[Abrir un archivo]: vim notes.txt -->

| Comando | Acción |
| --- | --- |
| `vim notes.txt` | Open a file |
| `vim file1.txt file2.txt` | Open multiple files |
| `vim +25 app.py` | Open file at a specific line |
| `vim +/TODO app.py` | Open file at the first match |

### Switch Modes: `i`, `Esc`, `v`, `:`

| Teclas | Acción |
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

<!-- quick[Guardar y salir]: :wq -->

| Teclas | Acción |
| --- | --- |
| `:w` | Save the current file |
| `:q` | Quit the current window |
| `:wq` | Save and quit |
| `:x` | Quit, writing only if changed |
| `:q!` | Quit without saving |
| `:w file` | Write a copy to another file |

## Cursor Movement

### Basic Movement: `h`, `j`, `k`, `l`

| Teclas | Acción |
| --- | --- |
| `h` | Move left |
| `j` | Move down |
| `k` | Move up |
| `l` | Move right |

### Word Movement: `w`, `b`, `e`

| Teclas | Acción |
| --- | --- |
| `w` | Move to the next word |
| `W` | Move to the next WORD separated by whitespace |
| `b` | Move back one word |
| `B` | Move back one WORD |
| `e` | Move to the end of the current or next word |
| `ge` | Move to the end of the previous word |

### Line Movement: `0`, `^`, `$`

| Teclas | Acción |
| --- | --- |
| `0` | Move to the beginning of the line |
| `^` | Move to the first non-blank character |
| `$` | Move to the end of the line |
| `g_` | Move to the last non-blank character |

### File Movement: `gg`, `G`

<!-- quick[Ir a la primera línea]: gg -->

| Teclas | Acción |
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

| Teclas | Acción |
| --- | --- |
| `x` | Delete character under cursor |
| `dw` | Delete to the start of the next word |
| `de` | Delete to the end of the current word |
| `dd` | Delete the current line |
| `2dd` | Delete two lines |
| `d$` | Delete to the end of the line |
| `d0` | Delete to the beginning of the line |

### Change Text: `c`

| Teclas | Acción |
| --- | --- |
| `cw` | Change word |
| `ciw` | Change inside word |
| `cc` | Change the whole line |
| `c$` | Change to the end of the line |
| `ci"` | Change inside double quotes |
| `ci)` | Change inside parentheses |

### Copy and Paste: `y`, `p`

<!-- quick[Copiar la línea actual]: yy -->

| Teclas | Acción |
| --- | --- |
| `yy` | Yank the current line |
| `2yy` | Yank two lines |
| `yw` | Yank word |
| `y$` | Yank to the end of the line |
| `p` | Paste after cursor or below line |
| `P` | Paste before cursor or above line |

### Undo and Redo: `u`, `Ctrl-r`

<!-- quick[Deshacer la última edición]: u -->

| Teclas | Acción |
| --- | --- |
| `u` | Undo the last change |
| `U` | Undo all latest changes on the current line |
| `Ctrl-r` | Redo the last undone change |
| `.` | Repeat the last change |

## Search & Replace

### Search Text: `/pattern`

<!-- quick[Buscar hacia delante]: /TODO -->

| Teclas | Acción |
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

| Teclas | Acción |
| --- | --- |
| `:s/old/new/` | Replace first match on current line |
| `:s/old/new/g` | Replace all matches on current line |
| `:%s/old/new/g` | Replace all matches in the file |
| `:%s/old/new/gc` | Replace all matches with confirmation |
| `:10,20s/foo/bar/g` | Replace between lines 10 and 20 |

## Visual Mode

### Select Text: `v`, `V`, `Ctrl-v`

| Teclas | Acción |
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

| Teclas | Acción |
| --- | --- |
| `Ctrl-v` | Start block selection |
| `j/k` | Extend selection down or up |
| `I` | Insert before selected block |
| `A` | Append after selected block |
| `Esc` | Apply edit to all selected lines |

## Files, Buffers, Windows & Tabs

### File Commands

| Teclas | Acción |
| --- | --- |
| `:e file.txt` | Open another file |
| `:e!` | Reload current file and discard changes |
| `:r file.txt` | Read another file into current buffer |
| `:w` | Save current file |
| `:saveas new.txt` | Save current file as new.txt |

### Buffer Commands

| Teclas | Acción |
| --- | --- |
| `:ls` | List buffers |
| `:bnext` | Go to next buffer |
| `:bprev` | Go to previous buffer |
| `:b 3` | Go to buffer 3 |
| `:bd` | Delete current buffer |

### Window Commands

| Teclas | Acción |
| --- | --- |
| `:split file.txt` | Horizontal split |
| `:vsplit file.txt` | Vertical split |
| `Ctrl-w h` | Move to left window |
| `Ctrl-w j` | Move to lower window |
| `Ctrl-w k` | Move to upper window |
| `Ctrl-w l` | Move to right window |
| `Ctrl-w =` | Make windows equal size |

### Tab Commands

| Teclas | Acción |
| --- | --- |
| `:tabnew file.txt` | Open file in a new tab |
| `:tabnext` | Go to next tab |
| `:tabprev` | Go to previous tab |
| `:tabclose` | Close current tab |
| `gt` | Go to next tab |
| `gT` | Go to previous tab |

## Marks, Registers & Macros

### Marks: `m`

| Teclas | Acción |
| --- | --- |
| `ma` | Set mark a |
| `'a` | Jump to the line of mark a |
| `` `a `` | Jump to the exact position of mark a |
| `:marks` | List marks |

### Registers: `"`

| Teclas | Acción |
| --- | --- |
| `"ayy` | Yank current line into register a |
| `"ap` | Paste from register a |
| `":p` | Paste the last command-line command |
| `"0p` | Paste the last yanked text |
| `:reg` | List registers |

### Macros: `q`

| Teclas | Acción |
| --- | --- |
| `qa` | Start recording macro into register a |
| `q` | Stop recording |
| `@a` | Run macro a |
| `@@` | Repeat the last macro |
| `5@a` | Run macro a five times |

## Configuration Commands

### Useful Settings

| Teclas | Acción |
| --- | --- |
| `:set number` | Mostrar números de línea |
| `:set relativenumber` | Numeración relativa |
| `:set expandtab` | Sangrar con espacios |
| `:set tabstop=2` | Ancho de tabulación |
| `:set shiftwidth=2` | Ancho de sangría |
| `:set ignorecase` | Ignorar mayúsculas |
| `:set smartcase` | Distinguir si hay mayúsculas |
| `:set wrap` | Ajustar líneas |
| `:set nowrap` | Desactivar ajuste |
| `:syntax on` | Resaltar sintaxis |

### Edit Vim Configuration

| Teclas | Acción |
| --- | --- |
| `:e ~/.vimrc` | Editar configuración |
| `:source ~/.vimrc` | Recargar configuración |

## Relevant Links

- [Bash Commands Cheat Sheet](./shell.md)
- [Guía rápida de tmux](./tmux.md)
- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Git Commands Cheat Sheet](./git.md)
- [DevOps Cheat Sheet](./devops.md)
- [Guía rápida de Neovim](./neovim.md)
