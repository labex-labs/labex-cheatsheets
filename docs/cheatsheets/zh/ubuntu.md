---
reference: commands
title: "Ubuntu 命令速查表 | LabEx"
description: "查看 Ubuntu 版本、预览 APT 升级、管理 Snap 软件包，在终端排查 systemd、Netplan、SSH 和 UFW 问题。"
pdfUrl: '/cheatsheets/pdf/zh/ubuntu-cheatsheet.pdf'
---

# Ubuntu 命令速查表

> [Linux 命令速查表](https://linux-commands.labex.io/zh)
>
> 查看 Ubuntu 版本、预览 APT 升级、管理 Snap 软件包，在终端排查 systemd、Netplan、SSH 和 UFW 问题。

## Ubuntu 版本与升级

<!-- anchors: 系统信息与状态 系统安装与设置 ubuntu-centos-debian -->

### 发行版与内核

<!-- quick[Ubuntu 版本]: cat /etc/os-release -->

<!-- anchors: uname lscpu-lsblk uptime date-timedatectl -->

| 命令 | 用途 |
| --- | --- |
| `cat /etc/os-release` | 版本号和代号 |
| `uname -a` | 正在运行的内核及架构 |
| `dpkg --print-architecture` | 系统的 DEB 包架构 |
| `uptime -s` | 上次启动时间 |

### 发行版升级前

<!-- anchors: 系统更新：安全补丁 -->

| 命令 | 用途 |
| --- | --- |
| `sudo apt update` | 刷新软件包索引 |
| `apt list --upgradable` | 列出可升级的软件包 |
| `sudo apt -s full-upgrade` | 模拟升级，检查将移除的包 |
| `sudo apt full-upgrade` | 确认前核对要移除的包 |
| `sudo do-release-upgrade -c` | 检查是否有新版 Ubuntu |
| `sudo do-release-upgrade` | 更新并备份后再开始升级 |

:::quiz ubuntu-release-1
哪条命令只检查 Ubuntu 新版本而不开始升级？

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

-c 只检查发行版更新。APT 列出当前发行版中的软件包更新。
:::

## 软件包与软件源

<!-- anchors: 包管理 yumdnf-rhelfedora-yum-dnf -->

### APT：版本与来源

<!-- quick[APT 候选版本]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| 命令 | 用途 |
| --- | --- |
| `apt-cache policy curl` | 已安装版本与候选版本 |
| `apt show curl` | 依赖与说明 |
| `sudo apt install curl` | 安装或更新 curl |
| `apt-mark showhold` | 列出锁定版本的包 |
| `ls /etc/apt/sources.list.d/` | 查找 .sources 和 .list 文件 |

### dpkg：追溯已安装的文件

| 命令 | 用途 |
| --- | --- |
| `dpkg -S /usr/bin/apt` | 路径属于哪个包？ |
| `dpkg -L coreutils` | 列出 coreutils 安装的文件 |
| `dpkg -s openssh-server` | 检查本机安装状态 |

### Snap 软件包

<!-- quick[待更新的 Snap 包]: snap refresh --list -->

<!-- anchors: snap-snap flatpak-flatpak -->

| 命令 | 用途 |
| --- | --- |
| `snap list` | 已安装的 Snap 与跟踪频道 |
| `snap refresh --list` | 预览 Snap 更新 |
| `sudo snap refresh firefox` | 更新 Firefox 的 Snap 包 |
| `snap changes` | 查看近期变更记录 |

:::quiz ubuntu-dpkg-1
如何查找某个文件所属的已安装软件包？

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

-S 按路径查包，-L 按包名列出文件。
:::

## 用户、sudo 与 SSH

<!-- anchors: 用户与权限管理 -->

### 账户与权限

<!-- anchors: who-w useradd-usermod-userdel groupadd-groups su-sudo passwd-chage -->

| 命令 | 用途 |
| --- | --- |
| `id` | 当前 UID 与用户组 |
| `getent group sudo` | 查询 sudo 组记录 |
| `sudo -l` | 查看获准执行的命令 |
| `sudo adduser devuser` | 交互式创建 devuser 账户 |

### SSH 密钥与文件权限

<!-- anchors: 文件与目录操作 ls cd-pwd mkdir-rmdir-rm cat-less-head-tail cp-mv find-locate chmod-chown scp-rsync shell history alias 输入/输出重定向 bashrc-profile env -->

| 命令 | 用途 |
| --- | --- |
| `pwd` | 确认当前工作目录 |
| `ls -ld ~/.ssh` | 查看属主和权限 |
| `chmod 700 ~/.ssh` | 仅允许所有者访问目录 |
| `chmod 600 ~/.ssh/authorized_keys` | 仅所有者可读写 |

:::quiz linux-cd-pwd-1
哪个命令显示当前工作目录？

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` 命令（print working directory）显示您当前所在目录的完整路径。
:::

:::quiz linux-chmod-1
`chmod 755 filename` 设置的权限是什么？

- [ ] 所有者读、写、执行；组和其他人读
- [ ] 所有者读、写；组和其他人读、执行
- [x] 所有者读、写、执行；组和其他人读、执行
- [ ] 所有者读、写；组和其他人读

`chmod 755` 设置为：所有者 = 7 (rwx)，组 = 5 (r-x)，其他人 = 5 (r-x)。这是可执行文件和目录的常见权限设置。
:::

### 重载前验证 OpenSSH

| 命令 | 用途 |
| --- | --- |
| `sudo sshd -t` | 检查语法和主机密钥 |
| `sudo sshd -T` | 查看服务端有效配置 |
| `sudo sshd -t && sudo systemctl reload ssh` | 保留当前会话，另开连接验证登录 |

## 服务与进程

<!-- anchors: 进程管理 htop-systemctl systemctl -->

### systemd：失败的单元

<!-- quick[失败的服务与单元]: systemctl --failed -->

| 命令 | 用途 |
| --- | --- |
| `systemctl --failed` | 列出失败的单元 |
| `systemctl status cron` | 状态与近期消息 |
| `systemctl is-enabled cron` | 是否开机自启？ |
| `systemctl cat cron` | 查看单元文件及覆盖配置 |

### 应用服务变更

| 命令 | 用途 |
| --- | --- |
| `sudo systemctl daemon-reload` | 重新读取改过的单元文件 |
| `sudo systemctl restart cron` | 立即重启调度服务 |
| `sudo systemctl enable --now cron` | 启动并设置开机自启 |
| `systemctl list-timers --all` | 查看 APT 等定时任务 |

### 排查进程

<!-- anchors: ps kill-killall jobs-bg-fg top-htop -->

| 命令 | 用途 |
| --- | --- |
| `pgrep -a -x cron` | 精确查找 cron 进程 |
| `ps -C cron -o pid,user,etime,cmd` | 查看所有者与运行时长 |
| `kill -l 9` | 查询信号 9，不发送信号 |

:::quiz linux-kill-1
`kill -9` 向进程发送什么信号？

- [ ] SIGTERM (优雅终止)
- [ ] SIGHUP (挂断)
- [ ] SIGINT (中断)
- [x] SIGKILL (强制终止，不可忽略)

`kill -9` 发送 SIGKILL 信号，它会立即强制终止进程。该信号不能被进程捕获或忽略，因此可用于终止无响应的进程。
:::

## Netplan、IP 与 DNS

<!-- anchors: 网络操作 -->

### Netplan 配置

<!-- anchors: ip-ifconfig -->

| 命令 | 用途 |
| --- | --- |
| `ls /etc/netplan/` | 查找本地 YAML 文件 |
| `sudo netplan get ethernets` | 查看合并后的以太网配置 |
| `sudo netplan generate` | 生成后端配置，暂不应用 |
| `sudo netplan try --timeout 120` | 在控制台操作，验证网络连通后再于 120 秒内确认 |

### 路由与 DNS 解析

<!-- quick[接口 IP 地址]: ip -br addr -->

<!-- anchors: ping-traceroute -->

| 命令 | 用途 |
| --- | --- |
| `ip -br addr` | 各接口的地址 |
| `ip route show default` | 默认 IPv4 路由 |
| `resolvectl status` | 各接口的 DNS 服务器 |
| `resolvectl query ubuntu.com` | 测试域名解析 |
| `ping -c 4 127.0.0.1` | 仅测试本机回环地址 |

:::quiz linux-ping-1
`ping -c 4` 命令的作用是什么？

- [ ] 以 4 秒为间隔 Ping
- [x] 发送 4 个 Ping 数据包后停止
- [ ] Ping 4 个不同的主机
- [ ] 在每次 Ping 之间等待 4 秒

`-c` 选项指定要发送的数据包数量。`ping -c 4` 将发送 4 个 ICMP 回显请求数据包，然后停止并显示结果。
:::

## UFW 防火墙

<!-- anchors: 安全与最佳实践 ufw-iptables -->

### 检查端口和规则

<!-- quick[UFW 防火墙状态]: sudo ufw status verbose -->

<!-- anchors: netstat-ss -->

| 命令 | 用途 |
| --- | --- |
| `sudo ss -lntp` | 监听 TCP 的套接字和进程 |
| `sudo ufw status verbose` | 状态及启用后的默认策略 |
| `sudo ufw status numbered` | 启用后查看规则编号 |

### 先预览 SSH 放行规则

| 命令 | 用途 |
| --- | --- |
| `sudo ufw app info OpenSSH` | 核对已安装配置中的端口 |
| `sudo ufw --dry-run allow OpenSSH` | 仅预览，核实实际 SSH 端口 |
| `sudo ufw show added` | 未启用时也能查看已添加规则 |

:::quiz ubuntu-ufw-1
哪个选项可以预览 UFW 规则变更而不生效？

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

试运行仅显示拟议的更改，不修改防火墙。
:::

## 日志与故障恢复

<!-- anchors: 文本处理与搜索 journalctl-dmesg 日志监控：安全事件 -->

### 启动与 SSH 日志

<!-- quick[开机以来的错误]: sudo journalctl -b -p err -->

<!-- anchors: usb grub -->

| 命令 | 用途 |
| --- | --- |
| `sudo journalctl -b -p err` | 本次启动以来的错误及更高级别日志 |
| `sudo journalctl --list-boots` | 列出仍有日志的启动记录 |
| `sudo journalctl -b -1 -e` | 上次启动日志末尾，需有留存 |
| `sudo journalctl -u ssh -n 50 --no-pager` | SSH 服务最近 50 条日志 |

### APT 历史与修复

<!-- anchors: grep sed-awk sort-uniq-wc cut-paste -->

| 命令 | 用途 |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | 在当前日志中查找升级记录 |
| `sudo dpkg --audit` | 检查未完成的安装 |
| `sudo dpkg --configure -a` | APT 空闲后继续配置未完成的包 |
| `sudo apt-get -s --fix-broken install` | 先模拟修复依赖 |

:::quiz linux-grep-1
哪个 `grep` 选项执行不区分大小写的搜索？

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` 选项使 grep 不区分大小写，因此它会匹配大写和小写字母。例如，`grep -i "error" file.txt` 会匹配 "Error", "ERROR" 和 "error"。
:::

## 存储与内存

<!-- anchors: 系统监视与性能 故障排除与恢复 性能问题：资源分析 -->

### 排查空间或内存不足

<!-- quick[磁盘剩余空间]: df -h / /boot -->

<!-- anchors: du free-vmstat io-iostat-iotop fsck -->

| 命令 | 用途 |
| --- | --- |
| `df -h / /boot` | 内核更新前检查可用空间 |
| `df -i /` | 检查 inode 是否耗尽 |
| `sudo du -xhd1 /var` | 同一文件系统内比较各子目录 |
| `sudo journalctl --disk-usage` | 系统日志占用空间 |
| `free -h` | 查看可用内存和交换空间 |

### 备份 APT 配置

<!-- anchors: 归档与压缩 tar gzip-zip tar-1 checksums -->

| 命令 | 用途 |
| --- | --- |
| `umask 077` | 本会话新文件仅限所有者访问 |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | 私密保存，请使用未占用的文件名 |
| `tar -tzf apt.tgz` | 不解压查看内容 |

## 相关链接

- [Shell 速查表](./shell.md)
- [tmux 速查表](./tmux.md)
- [Docker 速查表](./docker.md)
- [Ansible 速查表](./ansible.md)
- [DevOps 速查表](./devops.md)
