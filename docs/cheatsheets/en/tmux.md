---
reference: keys
title: 'tmux Cheat Sheet: Keyboard Shortcuts and Commands | LabEx'
description: 'Find tmux shortcuts and commands to split panes, switch windows, detach and reattach sessions, or copy text. Includes a printable two-page PDF.'
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# tmux Cheat Sheet

> [Practice tmux on LabEx](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> Keep a shell running over SSH and return to it later.

## tmux keyboard shortcuts

### The default prefix key

In tmux, press `Ctrl+b`, release both keys, then press `%` to split left and right. Use the same sequence for each shortcut below. Run commands starting with `tmux` at a shell prompt.

| Shortcut | Action |
| --- | --- |
| `Ctrl+b %` | Split into left and right panes |
| `Ctrl+b "` | Split into top and bottom panes |
| `Ctrl+b Arrow` | Move to the pane in that direction |
| `Ctrl+b z` | Zoom a pane or restore the layout |
| `Ctrl+b c` | Create a window |
| `Ctrl+b w` | Pick a window from the tree |
| `Ctrl+b d` | Detach and keep programs running |
| `Ctrl+b s` | Switch sessions |
| `Ctrl+b [` | Enter copy mode to scroll |
| `Ctrl+b ]` | Paste the latest tmux buffer |
| `Ctrl+b :` | Open the tmux command prompt |
| `Ctrl+b ?` | List key bindings |

## Session commands

### Start a named session

<!-- quick[New session]: tmux new -s work -->

| Command | Task |
| --- | --- |
| `tmux new -s work` | Outside tmux, choose a name like work. A session holds windows. Each window holds panes. |

### Detach and list sessions

<!-- quick[List sessions]: tmux ls -->

| Command | Task |
| --- | --- |
| `tmux ls` | Press Ctrl+b then d. List sessions under the same account on the same host. |

### Reattach after SSH drops

<!-- quick[Reattach]: tmux attach -t work -->

| Command | Task |
| --- | --- |
| `tmux attach -t work` | Log back in over SSH, then attach. Rebooting the host ends the session. |

### Create or attach

| Command | Task |
| --- | --- |
| `tmux new -As work` | -A joins work or creates it. Inside tmux, switch with Ctrl+b then s. |

### Rename or kill a session

Press `Ctrl+b` then `$` to rename. Only run `tmux kill-session -t work` if you intend to close the session and its unshared windows. Save your work first.

## Windows

### Switch, rename or close windows

Windows work like tabs. Look for `*` next to the active window in the status line.

| Shortcut | Action |
| --- | --- |
| `Ctrl+b n` | Next window |
| `Ctrl+b p` | Previous window |
| `Ctrl+b l` | Last active window |
| `Ctrl+b 0–9` | Select a window by number |
| `Ctrl+b ,` | Rename this window |
| `Ctrl+b &` | Confirm to close this window and all its panes |

## Split and resize panes

### Split a window horizontally or vertically

Run both commands in a pane. `-h` opens a shell on the right. Then `-v` splits that side into two rows.

```bash
tmux split-window -h
tmux split-window -v
```

### Move, resize and close panes

Press `Ctrl+b` then `:`, type `resize-pane -R 5` and press Enter to move the divider five columns right.

| Shortcut | Action |
| --- | --- |
| `Ctrl+b o` | Focus the next pane |
| `Ctrl+b q` | Show pane numbers, then press a number to jump |
| `Ctrl+b Ctrl+Arrow` | Resize by one row or column |
| `Ctrl+b Space` | Cycle through layouts |
| `Ctrl+b !` | Move the pane into a new window |
| `Ctrl+b x` | Close this pane after confirmation |

## Scroll, search, copy and paste

### Scroll back in copy mode

| Command | Task |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Press Ctrl+b then [. Scroll with the arrows or Page Up/Down. Press q to quit. Run this in the shell to check your key set. |

### Copy text with Emacs or vi keys

Skip the prefix in copy mode. Select, move and copy. Use `Ctrl+b` then `]` to paste from the tmux buffer. System clipboard access depends on your terminal and settings.

| Action | Emacs | vi |
| --- | --- | --- |
| Search backward | `Ctrl+r` | `?` |
| Start selection | `Ctrl+Space` | `Space` |
| Copy and exit | `Alt+w` | `Enter` |

## Configuration and troubleshooting

### Mouse and vi keys

Add these lines to `~/.tmux.conf` to scroll and select panes with the mouse and use vi keys in copy mode.

```text
set -g mouse on
setw -g mode-keys vi
```

### Reload ~/.tmux.conf

| Command | Task |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | After saving, run this in a pane to apply changes without restarting tmux. |

### Why does Ctrl+b do nothing?

Check your prefix and bindings. If the first command prints `C-a`, use `Ctrl+a`.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
A build is running over SSH in a tmux pane. How do you leave it running while you disconnect?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

Detach with `Ctrl+b` then `d`. After reconnecting to the same host, use `tmux ls` to find the session and `tmux attach -t work` to resume it if it is named `work`.
:::

## Relevant Links

[tmux manual](https://man.openbsd.org/tmux.1)

- [Ubuntu Commands Cheat Sheet](./linux.md)
- [Bash Commands Cheat Sheet](./shell.md)
- [Vim Commands Cheat Sheet](./vim.md)
- [Neovim Cheat Sheet](./neovim.md)
