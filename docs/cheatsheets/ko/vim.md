---
reference: keys
pdfUrl: '/cheatsheets/pdf/vim-cheatsheet.pdf'
title: 'Vim 명령어 치트 시트 | LabEx'
description: '터미널에서 vim으로 파일을 여세요. 편집기에서 아래 단축키를 사용하기 전에 Esc를 눌러 일반 모드로 돌아가세요.'
---

# Vim 명령어 치트 시트

> [터미널에서 Vim 명령어 연습하기](https://labex.io/tutorials/linux-how-to-change-vim-input-modes-437742)
>
> 이 Vim 명령어 치트 시트를 명령줄에서 파일을 편집하기 위한 실용적인 참고 자료로 활용하세요. Vim 모드, 커서 이동, 입력 및 치환 명령, 비주얼 선택, 복사와 붙여넣기, 검색과 치환, 버퍼, 창, 탭, 매크로, 마크, 레지스터 및 기본 설정을 다룹니다.

## Modes & Basic Control

### Open Vim: `vim file`

<!-- quick[파일 열기]: vim notes.txt -->

| 명령어 | 작업 |
| --- | --- |
| `vim notes.txt` | Open a file |
| `vim file1.txt file2.txt` | Open multiple files |
| `vim +25 app.py` | Open file at a specific line |
| `vim +/TODO app.py` | Open file at the first match |

### Switch Modes: `i`, `Esc`, `v`, `:`

| 키 | 작업 |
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

<!-- quick[저장 후 종료]: :wq -->

| 키 | 작업 |
| --- | --- |
| `:w` | Save the current file |
| `:q` | Quit the current window |
| `:wq` | Save and quit |
| `:x` | Quit, writing only if changed |
| `:q!` | Quit without saving |
| `:w file` | Write a copy to another file |

## Cursor Movement

### Basic Movement: `h`, `j`, `k`, `l`

| 키 | 작업 |
| --- | --- |
| `h` | Move left |
| `j` | Move down |
| `k` | Move up |
| `l` | Move right |

### Word Movement: `w`, `b`, `e`

| 키 | 작업 |
| --- | --- |
| `w` | Move to the next word |
| `W` | Move to the next WORD separated by whitespace |
| `b` | Move back one word |
| `B` | Move back one WORD |
| `e` | Move to the end of the current or next word |
| `ge` | Move to the end of the previous word |

### Line Movement: `0`, `^`, `$`

| 키 | 작업 |
| --- | --- |
| `0` | Move to the beginning of the line |
| `^` | Move to the first non-blank character |
| `$` | Move to the end of the line |
| `g_` | Move to the last non-blank character |

### File Movement: `gg`, `G`

<!-- quick[첫 줄로 이동]: gg -->

| 키 | 작업 |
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

| 키 | 작업 |
| --- | --- |
| `x` | Delete character under cursor |
| `dw` | Delete to the start of the next word |
| `de` | Delete to the end of the current word |
| `dd` | Delete the current line |
| `2dd` | Delete two lines |
| `d$` | Delete to the end of the line |
| `d0` | Delete to the beginning of the line |

### Change Text: `c`

| 키 | 작업 |
| --- | --- |
| `cw` | Change word |
| `ciw` | Change inside word |
| `cc` | Change the whole line |
| `c$` | Change to the end of the line |
| `ci"` | Change inside double quotes |
| `ci)` | Change inside parentheses |

### Copy and Paste: `y`, `p`

<!-- quick[현재 줄 복사]: yy -->

| 키 | 작업 |
| --- | --- |
| `yy` | Yank the current line |
| `2yy` | Yank two lines |
| `yw` | Yank word |
| `y$` | Yank to the end of the line |
| `p` | Paste after cursor or below line |
| `P` | Paste before cursor or above line |

### Undo and Redo: `u`, `Ctrl-r`

<!-- quick[마지막 편집 취소]: u -->

| 키 | 작업 |
| --- | --- |
| `u` | Undo the last change |
| `U` | Undo all latest changes on the current line |
| `Ctrl-r` | Redo the last undone change |
| `.` | Repeat the last change |

## Search & Replace

### Search Text: `/pattern`

<!-- quick[앞으로 검색]: /TODO -->

| 키 | 작업 |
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

| 키 | 작업 |
| --- | --- |
| `:s/old/new/` | Replace first match on current line |
| `:s/old/new/g` | Replace all matches on current line |
| `:%s/old/new/g` | Replace all matches in the file |
| `:%s/old/new/gc` | Replace all matches with confirmation |
| `:10,20s/foo/bar/g` | Replace between lines 10 and 20 |

## Visual Mode

### Select Text: `v`, `V`, `Ctrl-v`

| 키 | 작업 |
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

| 키 | 작업 |
| --- | --- |
| `Ctrl-v` | Start block selection |
| `j/k` | Extend selection down or up |
| `I` | Insert before selected block |
| `A` | Append after selected block |
| `Esc` | Apply edit to all selected lines |

## Files, Buffers, Windows & Tabs

### File Commands

| 키 | 작업 |
| --- | --- |
| `:e file.txt` | Open another file |
| `:e!` | Reload current file and discard changes |
| `:r file.txt` | Read another file into current buffer |
| `:w` | Save current file |
| `:saveas new.txt` | Save current file as new.txt |

### Buffer Commands

| 키 | 작업 |
| --- | --- |
| `:ls` | List buffers |
| `:bnext` | Go to next buffer |
| `:bprev` | Go to previous buffer |
| `:b 3` | Go to buffer 3 |
| `:bd` | Delete current buffer |

### Window Commands

| 키 | 작업 |
| --- | --- |
| `:split file.txt` | Horizontal split |
| `:vsplit file.txt` | Vertical split |
| `Ctrl-w h` | Move to left window |
| `Ctrl-w j` | Move to lower window |
| `Ctrl-w k` | Move to upper window |
| `Ctrl-w l` | Move to right window |
| `Ctrl-w =` | Make windows equal size |

### Tab Commands

| 키 | 작업 |
| --- | --- |
| `:tabnew file.txt` | Open file in a new tab |
| `:tabnext` | Go to next tab |
| `:tabprev` | Go to previous tab |
| `:tabclose` | Close current tab |
| `gt` | Go to next tab |
| `gT` | Go to previous tab |

## Marks, Registers & Macros

### Marks: `m`

| 키 | 작업 |
| --- | --- |
| `ma` | Set mark a |
| `'a` | Jump to the line of mark a |
| `` `a `` | Jump to the exact position of mark a |
| `:marks` | List marks |

### Registers: `"`

| 키 | 작업 |
| --- | --- |
| `"ayy` | Yank current line into register a |
| `"ap` | Paste from register a |
| `":p` | Paste the last command-line command |
| `"0p` | Paste the last yanked text |
| `:reg` | List registers |

### Macros: `q`

| 키 | 작업 |
| --- | --- |
| `qa` | Start recording macro into register a |
| `q` | Stop recording |
| `@a` | Run macro a |
| `@@` | Repeat the last macro |
| `5@a` | Run macro a five times |

## Configuration Commands

### Useful Settings

| 키 | 작업 |
| --- | --- |
| `:set number` | 줄 번호 표시 |
| `:set relativenumber` | 상대 줄 번호 |
| `:set expandtab` | 공백으로 들여쓰기 |
| `:set tabstop=2` | 탭 너비 |
| `:set shiftwidth=2` | 들여쓰기 너비 |
| `:set ignorecase` | 대소문자 무시 |
| `:set smartcase` | 대문자가 있으면 구분 |
| `:set wrap` | 자동 줄 바꿈 |
| `:set nowrap` | 줄 바꿈 해제 |
| `:syntax on` | 구문 강조 |

### Edit Vim Configuration

| 키 | 작업 |
| --- | --- |
| `:e ~/.vimrc` | 설정 편집 |
| `:source ~/.vimrc` | 설정 다시 불러오기 |

## Relevant Links

- [Bash Commands Cheat Sheet](./shell.md)
- [tmux 치트시트](./tmux.md)
- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Git Commands Cheat Sheet](./git.md)
- [DevOps Cheat Sheet](./devops.md)
- [Neovim 치트 시트](./neovim.md)
