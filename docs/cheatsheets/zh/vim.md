---
reference: keys
pdfUrl: '/cheatsheets/pdf/vim-cheatsheet.pdf'
title: 'Vim 命令速查表 | LabEx'
description: '在终端用 vim 打开文件。进入编辑器后，先按 Esc 回到普通模式，再使用下面的快捷键。'
---

# Vim 命令速查表

> [在终端中练习 Vim 命令](https://labex.io/tutorials/linux-how-to-change-vim-input-modes-437742)
>
> 将此 Vim 命令速查表作为命令行编辑文件的实用参考。内容涵盖 Vim 模式、光标移动、插入和替换命令、可视选择、复制粘贴、搜索替换、缓冲区、窗口、标签页、宏、标记、寄存器和配置基础。

## 模式与基本操作 (Modes & Basic Control)

### 打开文件 (Open Vim): `vim file`

<!-- quick[打开文件]: vim notes.txt -->

| 命令 | 操作 |
| --- | --- |
| `vim notes.txt` | 打开文件 |
| `vim file1.txt file2.txt` | 同时打开多个文件 |
| `vim +25 app.py` | 打开并定位到第 25 行 |
| `vim +/TODO app.py` | 跳到第一个 TODO |

### 切换模式 (Switch Modes): `i`, `Esc`, `v`, `:`

| 按键 | 操作 |
| --- | --- |
| `i` | 在光标前插入 |
| `a` | 在光标后插入 |
| `o` | 在下方另起一行 |
| `O` | 在上方另起一行 |
| `Esc` | 返回普通模式 |
| `v` | 按字符选择 |
| `V` | 按行选择 |
| `Ctrl-v` | 按列块选择 |
| `:` | 进入命令行模式 |

### 保存和退出 (Save and Quit): `:w`, `:q`

<!-- quick[保存并退出]: :wq -->

| 按键 | 操作 |
| --- | --- |
| `:w` | 保存文件 |
| `:q` | 退出当前窗口 |
| `:wq` | 保存并退出 |
| `:x` | 有改动则写入，然后退出 |
| `:q!` | 放弃修改并退出 |
| `:w file` | 另存一份 |

## 移动光标 (Cursor Movement)

### 基本方向 (Basic Movement): `h`, `j`, `k`, `l`

| 按键 | 操作 |
| --- | --- |
| `h` | 左移 |
| `j` | 下移 |
| `k` | 上移 |
| `l` | 右移 |

### 按单词移动 (Word Movement): `w`, `b`, `e`

| 按键 | 操作 |
| --- | --- |
| `w` | 下一个单词开头 |
| `W` | 下一个空白分隔词的开头 |
| `b` | 上一个单词开头 |
| `B` | 上一个空白分隔词的开头 |
| `e` | 当前或下一个单词末尾 |
| `ge` | 上一个单词末尾 |

### 行内移动 (Line Movement): `0`, `^`, `$`

| 按键 | 操作 |
| --- | --- |
| `0` | 行首 |
| `^` | 首个非空白字符 |
| `$` | 行尾 |
| `g_` | 最后一个非空白字符 |

### 文件内跳转 (File Movement): `gg`, `G`

<!-- quick[跳到首行]: gg -->

| 按键 | 操作 |
| --- | --- |
| `gg` | 文件开头 |
| `G` | 最后一行 |
| `25G` | 跳到第 25 行 |
| `:25` | 跳到第 25 行 |
| `Ctrl-d` | 下翻半页 |
| `Ctrl-u` | 上翻半页 |
| `Ctrl-f` | 下翻一页 |
| `Ctrl-b` | 上翻一页 |

## 编辑命令 (Editing Commands)

### 删除 (Delete Text): `d`

| 按键 | 操作 |
| --- | --- |
| `x` | 删除光标处字符 |
| `dw` | 删除至下一单词开头 |
| `de` | 删除至单词末尾 |
| `dd` | 删除当前行 |
| `2dd` | 删除两行 |
| `d$` | 删除至行尾 |
| `d0` | 删除至行首 |

### 修改 (Change Text): `c`

| 按键 | 操作 |
| --- | --- |
| `cw` | 改写至词尾 |
| `ciw` | 改写整个单词 |
| `cc` | 改写整行 |
| `c$` | 改写至行尾 |
| `ci"` | 改写双引号内的文本 |
| `ci)` | 改写圆括号内的文本 |

### 复制和粘贴 (Copy and Paste): `y`, `p`

<!-- quick[复制当前行]: yy -->

| 按键 | 操作 |
| --- | --- |
| `yy` | 复制当前行 |
| `2yy` | 复制两行 |
| `yw` | 复制至下一单词开头 |
| `y$` | 复制至行尾 |
| `p` | 粘贴到光标后或下一行 |
| `P` | 粘贴到光标前或上一行 |

### 撤销和重做 (Undo and Redo): `u`, `Ctrl-r`

<!-- quick[撤销上次编辑]: u -->

| 按键 | 操作 |
| --- | --- |
| `u` | 撤销上一步 |
| `U` | 撤销当前行的最近改动 |
| `Ctrl-r` | 重做 |
| `.` | 重复上次修改 |

## 搜索和替换 (Search & Replace)

### 查找文本 (Search Text): `/pattern`

<!-- quick[向下查找 TODO]: /TODO -->

| 按键 | 操作 |
| --- | --- |
| `/error` | 向后查找 error |
| `?error` | 向前查找 error |
| `n` | 下一个匹配 |
| `N` | 上一个匹配 |
| `*` | 向后查找光标处的词 |
| `#` | 向前查找光标处的词 |
| `:set hlsearch` | 高亮匹配项 |
| `:nohlsearch` | 清除本次高亮 |

### 替换文本 (Replace Text): `:s`

| 按键 | 操作 |
| --- | --- |
| `:s/old/new/` | 替换本行第一处 |
| `:s/old/new/g` | 替换本行全部 |
| `:%s/old/new/g` | 替换全文 |
| `:%s/old/new/gc` | 逐个确认后替换全文 |
| `:10,20s/foo/bar/g` | 替换第 10 到 20 行 |

## 可视模式 (Visual Mode)

### 选择文本 (Select Text): `v`, `V`, `Ctrl-v`

| 按键 | 操作 |
| --- | --- |
| `v` | 按字符选择 |
| `V` | 选择整行 |
| `Ctrl-v` | 选择矩形区域 |
| `o` | 跳到选区另一端 |
| `y` | 复制选区 |
| `d` | 删除选区 |
| `>` | 增加缩进 |
| `<` | 减少缩进 |

### 列块编辑 (Visual Block Editing)

| 按键 | 操作 |
| --- | --- |
| `Ctrl-v` | 开始列块选择 |
| `j/k` | 向下或向上扩展选区 |
| `I` | 在列块前插入 |
| `A` | 在列块后追加 |
| `Esc` | 将编辑应用到每一行 |

## 文件、缓冲区、窗口和标签页 (Files, Buffers, Windows & Tabs)

### 文件操作 (File Commands)

| 按键 | 操作 |
| --- | --- |
| `:e file.txt` | 打开另一个文件 |
| `:e!` | 放弃修改并重新加载 |
| `:r file.txt` | 读入文件内容 |
| `:w` | 保存当前文件 |
| `:saveas new.txt` | 另存为新文件并切换 |

### 缓冲区 (Buffer Commands)

| 按键 | 操作 |
| --- | --- |
| `:ls` | 列出缓冲区 |
| `:bnext` | 下一个缓冲区 |
| `:bprev` | 上一个缓冲区 |
| `:b 3` | 切换到 3 号缓冲区 |
| `:bd` | 删除当前缓冲区 |

### 窗口 (Window Commands)

| 按键 | 操作 |
| --- | --- |
| `:split file.txt` | 上下分屏 |
| `:vsplit file.txt` | 左右分屏 |
| `Ctrl-w h` | 切换到左侧窗口 |
| `Ctrl-w j` | 切换到下方窗口 |
| `Ctrl-w k` | 切换到上方窗口 |
| `Ctrl-w l` | 切换到右侧窗口 |
| `Ctrl-w =` | 均分窗口大小 |

### 标签页 (Tab Commands)

| 按键 | 操作 |
| --- | --- |
| `:tabnew file.txt` | 在新标签页中打开 |
| `:tabnext` | 下一个标签页 |
| `:tabprev` | 上一个标签页 |
| `:tabclose` | 关闭当前标签页 |
| `gt` | 下一个标签页 |
| `gT` | 上一个标签页 |

## 标记、寄存器和宏 (Marks, Registers & Macros)

### 标记 (Marks): `m`

| 按键 | 操作 |
| --- | --- |
| `ma` | 设置标记 a |
| `'a` | 跳到标记 a 所在行 |
| `` `a `` | 跳到标记 a 的准确位置 |
| `:marks` | 列出所有标记 |

### 寄存器 (Registers): `"`

| 按键 | 操作 |
| --- | --- |
| `"ayy` | 复制当前行到寄存器 a |
| `"ap` | 从寄存器 a 粘贴 |
| `":p` | 粘贴上次执行的命令 |
| `"0p` | 粘贴上次复制的内容 |
| `:reg` | 列出寄存器 |

### 宏 (Macros): `q`

| 按键 | 操作 |
| --- | --- |
| `qa` | 录制宏到寄存器 a |
| `q` | 停止录制 |
| `@a` | 执行宏 a |
| `@@` | 重复上次执行的宏 |
| `5@a` | 执行宏 a 五次 |

## 配置命令 (Configuration Commands)

### 常用设置 (Useful Settings)

| 按键 | 操作 |
| --- | --- |
| `:set number` | 显示行号 |
| `:set relativenumber` | 显示相对行号 |
| `:set expandtab` | 缩进使用空格 |
| `:set tabstop=2` | 制表符宽度 |
| `:set shiftwidth=2` | 缩进宽度 |
| `:set ignorecase` | 忽略大小写 |
| `:set smartcase` | 含大写时区分大小写 |
| `:set wrap` | 长行折行显示 |
| `:set nowrap` | 不折行 |
| `:syntax on` | 语法高亮 |

### 编辑配置 (Edit Vim Configuration)

| 按键 | 操作 |
| --- | --- |
| `:e ~/.vimrc` | 编辑配置 |
| `:source ~/.vimrc` | 重新加载配置 |

## 相关链接 (Relevant Links)

- [Bash Commands Cheat Sheet](./shell.md)
- [tmux 速查表](./tmux.md)
- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Git Commands Cheat Sheet](./git.md)
- [DevOps Cheat Sheet](./devops.md)
- [Neovim 速查表](./neovim.md)
