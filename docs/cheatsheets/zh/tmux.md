---
reference: keys
title: "tmux 速查表：常用快捷键与命令 | LabEx"
description: "快速查找 tmux 分屏、切换窗口、分离与恢复会话的快捷键和命令。先按 Ctrl+b，松开后再按下一个键。可下载打印版 PDF。"
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# tmux 速查表

> [在 LabEx 练习 tmux](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> 断开 SSH 连接后，让远程终端里的任务继续运行。

## tmux 常用快捷键

### 前缀键怎么按

在 tmux 中，同时按下 `Ctrl+b`，松开两个键，再按 `%` 就能左右分屏。下表中的快捷键都按这个顺序操作。以 `tmux` 开头的命令在 Shell 中执行。

| 快捷键 | 操作 |
| --- | --- |
| `Ctrl+b %` | 左右分屏 |
| `Ctrl+b "` | 上下分屏 |
| `Ctrl+b Arrow` | 切换到方向键所指的窗格 |
| `Ctrl+b z` | 放大当前窗格或恢复布局 |
| `Ctrl+b c` | 新建窗口 |
| `Ctrl+b w` | 从列表中选择窗口 |
| `Ctrl+b d` | 分离会话，让程序继续运行 |
| `Ctrl+b s` | 切换会话 |
| `Ctrl+b [` | 进入复制模式，查看历史输出 |
| `Ctrl+b ]` | 粘贴最近一次复制到 tmux 缓冲区的内容 |
| `Ctrl+b :` | 打开 tmux 命令提示符 |
| `Ctrl+b ?` | 查看快捷键列表 |

## 会话管理

### 新建命名会话

<!-- quick[新建会话]: tmux new -s work -->

| 命令 | 操作 |
| --- | --- |
| `tmux new -s work` | 在 tmux 外执行，把 work 换成项目名。一个会话可包含多个窗口，每个窗口又能分成多个窗格。 |

### 分离并列出会话

<!-- quick[列出会话]: tmux ls -->

| 命令 | 操作 |
| --- | --- |
| `tmux ls` | 按 Ctrl+b，再按 d 分离会话。用同一账号在同一台主机上查看会话列表。 |

### SSH 断开后恢复会话

<!-- quick[恢复会话]: tmux attach -t work -->

| 命令 | 操作 |
| --- | --- |
| `tmux attach -t work` | 重新登录 SSH 后，在远程终端执行下方命令。会话可以在断线后继续运行，但主机重启后会结束。 |

### 用一条命令新建或连接会话

| 命令 | 操作 |
| --- | --- |
| `tmux new -As work` | 加上 -A，已有 work 会话时直接连接，否则新建。在 tmux 内部按 Ctrl+b 再按 s 切换会话。 |

### 重命名或结束会话

按 `Ctrl+b` 再按 `$` 重命名。`tmux kill-session -t work` 会结束该会话并关闭未与其他会话共享的窗口，执行前请保存工作。

## 窗口管理

### 切换、重命名和关闭窗口

窗口类似于标签页。状态栏中的 `*` 标记当前窗口。

| 快捷键 | 操作 |
| --- | --- |
| `Ctrl+b n` | 下一个窗口 |
| `Ctrl+b p` | 上一个窗口 |
| `Ctrl+b l` | 回到上次使用的窗口 |
| `Ctrl+b 0–9` | 按编号选择窗口 |
| `Ctrl+b ,` | 重命名当前窗口 |
| `Ctrl+b &` | 确认后关闭整个窗口及其所有窗格 |

## 分屏与调整窗格大小

### 左右分屏与上下分屏

在 tmux 窗格内依次执行。`-h` 在右侧打开新终端，`-v` 将右侧再分为上下两部分，左侧保持整列。

```bash
tmux split-window -h
tmux split-window -v
```

### 切换、调整和关闭窗格

按 `Ctrl+b` 再按 `:`，输入 `resize-pane -R 5` 并回车，将分隔线向右移动五列。

| 快捷键 | 操作 |
| --- | --- |
| `Ctrl+b o` | 切换到下一个窗格 |
| `Ctrl+b q` | 显示窗格编号，再按数字跳转 |
| `Ctrl+b Ctrl+Arrow` | 按方向调整一行或一列 |
| `Ctrl+b Space` | 循环切换布局 |
| `Ctrl+b !` | 把当前窗格移到新窗口 |
| `Ctrl+b x` | 确认后关闭当前窗格 |

## 滚屏、搜索、复制与粘贴

### 在复制模式中向上滚动

| 命令 | 操作 |
| --- | --- |
| `tmux show-options -Awv mode-keys` | 按 Ctrl+b 再按 [，用方向键或 Page Up、Page Down 滚动，按 q 退出。用下方命令查看当前按键模式。 |

### 用 Emacs 或 vi 快捷键复制文本

进入复制模式后无需前缀键。开始选择，移动光标，再复制。按 `Ctrl+b` 再按 `]` 可从 tmux 缓冲区粘贴。能否同步到系统剪贴板取决于终端和配置。

| 操作 | Emacs | vi |
| --- | --- | --- |
| 向上搜索 | `Ctrl+r` | `?` |
| 开始选择 | `Ctrl+Space` | `Space` |
| 复制并退出 | `Alt+w` | `Enter` |

## 配置与故障排查

### 启用鼠标和 vi 按键

将以下两行加入 `~/.tmux.conf`，就能用鼠标滚动、选择窗格，并在复制模式下使用 vi 按键。

```text
set -g mouse on
setw -g mode-keys vi
```

### 重新加载 ~/.tmux.conf

| 命令 | 操作 |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | 保存后在窗格中执行，无需重启 tmux。 |

### Ctrl+b 没反应怎么办？

查看当前前缀键和按键绑定。如果第一条命令输出 `C-a`，请改用 `Ctrl+a`。

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
你通过 SSH 在 tmux 窗格中启动了构建。如何离开并让构建继续运行？

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

按 `Ctrl+b` 再按 `d` 分离会话。重新登录同一台主机后，用 `tmux ls` 查看会话。如果会话名是 `work`，用 `tmux attach -t work` 恢复。
:::

## 相关链接

[tmux 使用手册](https://man.openbsd.org/tmux.1)

- [Ubuntu 命令速查表](./linux.md)
- [Bash 命令速查表](./shell.md)
- [Vim 命令速查表](./vim.md)
- [Neovim 速查表](./neovim.md)
