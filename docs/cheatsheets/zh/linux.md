---
reference: commands
title: 'Ubuntu 命令速查表 | LabEx'
description: '在 Ubuntu 上查找文件、检查磁盘和内存占用，定位正在运行的进程，查看最近的系统日志。'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Ubuntu 命令速查表

> [探索更多 Ubuntu 和 Linux 命令](https://linux-commands.labex.io/)
>
> 将此 Ubuntu 命令速查表作为实用的 Linux 管理参考。内容涵盖系统信息、文件、权限、用户、apt 软件包、systemd 服务、进程、网络、存储、日志、防火墙基础和 Ubuntu 及兼容 Linux 环境中的安全更新。

## 系统信息与状态

### 系统信息：`uname`

<!-- quick: uname -a -->

| 命令 | 操作 |
| --- | --- |
| `uname` | 显示内核名称 |
| `uname -a` | 显示所有系统信息 |
| `uname -r` | 显示内核版本 |
| `uname -m` | 显示架构 |
| `uname -o` | 显示操作系统 |

### 硬件信息：`lscpu`, `lsblk`

| 命令 | 操作 |
| --- | --- |
| `lscpu` | CPU 信息 |
| `lsblk` | 块设备（磁盘、分区） |
| `free -h` | 内存信息 |
| `df -h` | 按文件系统划分的磁盘使用情况 |

### 系统运行时间：`uptime`

<!-- quick: uptime -->

| 命令 | 操作 |
| --- | --- |
| `uptime` | 系统运行时间与负载 |
| `uptime -p` | 更详细的运行时间信息 |
| `uptime -s` | 显示自特定日期以来的运行时间 |

### 当前用户：`who`, `w`

| 命令 | 操作 |
| --- | --- |
| `who` | 显示已登录用户 |
| `w` | 包含活动的详细用户信息 |
| `whoami` | 显示当前用户名 |
| `last` | 显示登录历史 |

### 环境变量：`env`

| 命令 | 操作 |
| --- | --- |
| `env` | 显示所有环境变量 |
| `echo $HOME` | 显示特定变量 |
| `export PATH=$PATH:/new/path` | 设置环境变量 |
| `echo $PATH` | 显示 PATH 变量 |

### 日期与时间：`date`, `timedatectl`

| 命令 | 操作 |
| --- | --- |
| `date` | 当前日期和时间 |
| `date MMddhhmmyyyy` | 设置系统时间（需要 root 权限） |
| `timedatectl` | 时区信息 |
| `timedatectl set-timezone America/New_York` | 设置时区 |

## 文件与目录操作

### 列出文件：`ls`

<!-- quick: ls -lah -->

| 命令 | 操作 |
| --- | --- |
| `ls` | 在当前目录列出文件 |
| `ls -l` | 详细列表及权限 |
| `ls -la` | 显示隐藏文件 |
| `ls -lh` | 人类可读的文件大小 |
| `ls -lt` | 按修改时间排序 |

### 导航目录：`cd`, `pwd`

| 命令 | 操作 |
| --- | --- |
| `cd` | 进入主目录 |
| `cd /path/to/directory` | 进入特定目录 |
| `cd ..` | 上移一级目录 |
| `pwd` | 显示当前目录 |
| `cd -` | 返回上一个目录 |

:::quiz linux-cd-pwd-1
哪个命令显示当前工作目录？

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` 命令（print working directory）显示您当前所在目录的完整路径。
:::

### 创建与删除：`mkdir`, `rmdir`, `rm`

| 命令 | 操作 |
| --- | --- |
| `mkdir newdir` | 创建目录 |
| `mkdir -p path/to/nested/dir` | 创建嵌套目录 |
| `rmdir dirname` | 删除空目录 |
| `rm filename` | 删除文件 |
| `rm -rf dirname` | 递归删除目录 |

### 查看文件内容：`cat`, `less`, `head`, `tail`

| 命令 | 操作 |
| --- | --- |
| `cat filename` | 显示整个文件 |
| `less filename` | 带分页查看文件 |
| `head filename` | 显示前 10 行 |
| `tail filename` | 显示后 10 行 |
| `tail -f logfile` | 实时跟踪文件变化 |

### 复制与移动：`cp`, `mv`

| 命令 | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | 复制文件 |
| `cp -r sourcedir/ destdir/` | 递归复制目录 |
| `mv oldname.txt newname.txt` | 移动/重命名文件 |
| `mv file.txt /path/to/destination/` | 移动到不同目录 |
| `cp -p file.txt backup.txt` | 复制并保留属性 |

### 查找文件：`find`, `locate`

<!-- quick: find . -name '*.log' -->

| 命令 | 操作 |
| --- | --- |
| `find /path -name "filename"` | 按名称查找 |
| `find /path -mtime -7` | 查找过去 7 天内修改过的文件 |
| `find /path -type f -name "*.txt"` | 按文件类型查找 |
| `locate filename` | 快速定位文件（需要更新数据库） |
| `find /path -name "*.log" -exec rm {} \;` | 查找并执行命令 |

### 文件权限：`chmod`, `chown`

| 命令 | 操作 |
| --- | --- |
| `chmod 755 filename` | 更改权限（数字模式） |
| `chmod +x script.sh` | 添加执行权限 |
| `chown user:group filename` | 更改所有权 |
| `chown -R user:group directory/` | 递归更改所有权 |
| `ls -l filename` | 查看文件权限 |

:::quiz linux-chmod-1
`chmod 755 filename` 设置的权限是什么？

- [ ] 所有者读、写、执行；组和其他人读
- [ ] 所有者读、写；组和其他人读、执行
- [x] 所有者读、写、执行；组和其他人读、执行
- [ ] 所有者读、写；组和其他人读

`chmod 755` 设置为：所有者 = 7 (rwx)，组 = 5 (r-x)，其他人 = 5 (r-x)。这是可执行文件和目录的常见权限设置。
:::

## 进程管理

### 进程列表：`ps`

<!-- quick: ps aux -->

| 命令 | 操作 |
| --- | --- |
| `ps` | 显示用户进程 |
| `ps aux` | 显示所有进程及详细信息 |
| `ps -ef --forest` | 显示进程树 |
| `ps -u username` | 按用户显示进程 |

### 终止进程：`kill`, `killall`

| 命令 | 操作 |
| --- | --- |
| `top` | 实时进程监视器 |
| `kill 1234` | 通过 PID 终止进程 |
| `kill -9 1234` | 强制终止进程 |
| `killall processname` | 通过进程名称终止 |
| `kill -l` | 列出所有信号 |
| `kill -HUP 1234` | 发送特定信号 |

:::quiz linux-kill-1
`kill -9` 向进程发送什么信号？

- [ ] SIGTERM (优雅终止)
- [ ] SIGHUP (挂断)
- [ ] SIGINT (中断)
- [x] SIGKILL (强制终止，不可忽略)

`kill -9` 发送 SIGKILL 信号，它会立即强制终止进程。该信号不能被进程捕获或忽略，因此可用于终止无响应的进程。
:::

### 后台作业：`jobs`, `bg`, `fg`

| 命令 | 操作 |
| --- | --- |
| `jobs` | 列出活动作业 |
| `bg %1` | 将作业发送到后台 |
| `fg %1` | 将作业带到前台 |
| `command &` | 在后台运行命令 |
| `nohup command &` | 从终端分离 |

### 系统监视器：`htop`, `systemctl`

| 命令 | 操作 |
| --- | --- |
| `htop` | 增强型进程查看器（如果已安装） |
| `systemctl status servicename` | 检查服务状态 |
| `systemctl start servicename` | 启动服务 |
| `systemctl enable servicename` | 在启动时启用服务 |
| `journalctl -f` | 查看系统日志 |

## 网络操作

### 网络配置：`ip`, `ifconfig`

| 命令 | 操作 |
| --- | --- |
| `ip addr show` | 显示网络接口 |
| `ip route show` | 显示路由表 |
| `ip addr add 192.168.1.10/24 dev eth0` | 配置接口（临时） |
| `ip link set eth0 up` | 启用/禁用接口 |
| `ifconfig` | 传统接口配置 |

### 网络测试：`ping`, `traceroute`

| 命令 | 操作 |
| --- | --- |
| `ping google.com` | 测试连通性 |
| `ping -c 4 192.168.1.1` | 带计数限制的 Ping |
| `traceroute google.com` | 跟踪到目标的路由 |
| `mtr google.com` | MTR - 网络诊断工具 |

:::quiz linux-ping-1
`ping -c 4` 命令的作用是什么？

- [ ] 以 4 秒为间隔 Ping
- [x] 发送 4 个 Ping 数据包后停止
- [ ] Ping 4 个不同的主机
- [ ] 在每次 Ping 之间等待 4 秒

`-c` 选项指定要发送的数据包数量。`ping -c 4` 将发送 4 个 ICMP 回显请求数据包，然后停止并显示结果。
:::

### 端口与连接分析：`netstat`, `ss`

| 命令 | 操作 |
| --- | --- |
| `netstat -tuln` | 显示所有连接 |
| `netstat -tuln \| grep LISTEN` | 显示监听端口 |
| `ss -tuln` | netstat 的现代替代品 |
| `netstat -tulnp` | 显示使用端口的进程 |
| `netstat -tuln \| grep :80` | 检查特定端口 |

### 文件传输：`scp`, `rsync`

| 命令 | 操作 |
| --- | --- |
| `scp file.txt user@host:/path/` | 将文件复制到远程主机 |
| `scp user@host:/path/file.txt ./` | 从远程主机复制 |
| `rsync -avz localdir/ user@host:/remotedir/` | 同步目录 |
| `rsync -avz --progress src/ dest/` | 带进度的 Rsync |

## 文本处理与搜索

### 文本搜索：`grep`

| 命令 | 操作 |
| --- | --- |
| `grep "pattern" filename` | 在文件中搜索模式 |
| `grep -i "pattern" filename` | 忽略大小写搜索 |
| `grep -r "pattern" /path/` | 在目录中递归搜索 |
| `grep -n "pattern" filename` | 显示行号 |
| `grep -c "pattern" filename` | 统计匹配的行数 |

:::quiz linux-grep-1
哪个 `grep` 选项执行不区分大小写的搜索？

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` 选项使 grep 不区分大小写，因此它会匹配大写和小写字母。例如，`grep -i "error" file.txt` 会匹配 "Error", "ERROR" 和 "error"。
:::

### 文本操作：`sed`, `awk`

| 命令 | 操作 |
| --- | --- |
| `sed 's/old/new/g' filename` | 在文件中替换文本 |
| `sed '/pattern/d' filename` | 删除包含模式的行 |
| `awk '{print $1, $3}' filename` | 打印特定字段 |
| `awk '{sum += $1} END {print sum}' filename` | 计算列中的值总和 |

### 排序与计数：`sort`, `uniq`, `wc`

| 命令 | 操作 |
| --- | --- |
| `sort filename` | 排序文件内容 |
| `sort -n numbers.txt` | 数字排序 |
| `uniq filename` | 删除重复行 |
| `sort filename \| uniq` | 排序并删除重复项 |
| `wc filename` | 计算行数、单词数、字符数 |
| `wc -l filename` | 只计算行数 |

### 提取与粘贴：`cut`, `paste`

| 命令 | 操作 |
| --- | --- |
| `cut -d',' -f1 file.csv` | 提取第一列 |
| `cut -c1-10 filename` | 提取字符范围 |
| `paste file1.txt file2.txt` | 并排合并文件 |
| `cut -d':' -f1,3 /etc/passwd` | 使用自定义分隔符 |

## 归档与压缩

### 创建归档：`tar`

| 命令 | 操作 |
| --- | --- |
| `tar -cf archive.tar files/` | 创建 tar 归档 |
| `tar -czf archive.tar.gz files/` | 创建压缩归档 |
| `tar -xf archive.tar` | 提取归档 |
| `tar -xzf archive.tar.gz` | 提取压缩归档 |
| `tar -tf archive.tar` | 列出归档内容 |

### 压缩：`gzip`, `zip`

| 命令 | 操作 |
| --- | --- |
| `gzip filename` | 用 gzip 压缩文件 |
| `gunzip filename.gz` | 解压缩 gzip 文件 |
| `zip archive.zip file1 file2` | 创建 zip 归档 |
| `unzip archive.zip` | 解压 zip 归档 |
| `unzip -l archive.zip` | 列出 zip 内容 |

### 高级归档：`tar` 选项

| 命令 | 操作 |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | 创建带压缩的归档 |
| `tar -xzf archive.tar.gz -C /destination/` | 提取到特定目录 |
| `tar -rf archive.tar newfile.txt` | 向现有归档添加文件 |
| `tar -uf archive.tar files/` | 用更新的文件替换归档中的文件 |

### 磁盘空间：`du`

<!-- quick: df -h -->

| 命令 | 操作 |
| --- | --- |
| `du -h /path/` | 显示目录大小 |
| `du -sh /path/` | 显示总大小 |
| `du -h --max-depth=1 /path/` | 显示所有子目录的大小 |
| `du -h \| sort -hr \| head -10` | 按大小排序（最大的在前） |

## 系统监视与性能

### 内存使用：`free`, `vmstat`

<!-- quick: free -h -->

| 命令 | 操作 |
| --- | --- |
| `free -h` | 内存使用摘要 |
| `cat /proc/meminfo` | 详细内存统计 |
| `vmstat` | 虚拟内存统计 |
| `vmstat 2` | 每 2 秒内存使用情况 |
| `swapon --show` | 显示交换空间使用情况 |

### 磁盘 I/O: `iostat`, `iotop`

| 命令 | 操作 |
| --- | --- |
| `iostat` | I/O 统计信息（需要 sysstat） |
| `iostat 2` | 每 2 秒 I/O 统计信息 |
| `iotop` | 按进程监视磁盘 I/O |
| `iostat -x /dev/sda` | 显示特定设备的 I/O 使用情况 |

### 系统负载：`top`, `htop`

| 命令 | 操作 |
| --- | --- |
| `top` | 实时进程监视器 |
| `htop` | 增强型进程查看器 |
| `uptime` | 显示负载平均值 |
| `lscpu` | 显示 CPU 信息 |
| `top -p PID` | 监视特定进程 |

### 日志文件：`journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| 命令 | 操作 |
| --- | --- |
| `journalctl` | 查看系统日志 |
| `journalctl -f` | 实时跟踪日志 |
| `journalctl -u servicename` | 显示特定服务的日志 |
| `dmesg` | 内核消息 |
| `dmesg \| tail` | 上次启动的消息 |

## 用户与权限管理

### 用户操作：`useradd`, `usermod`, `userdel`

| 命令 | 操作 |
| --- | --- |
| `useradd username` | 添加新用户 |
| `useradd -m username` | 添加带主目录的用户 |
| `usermod -aG groupname username` | 修改用户账户 |
| `userdel username` | 删除用户账户 |
| `userdel -r username` | 删除带主目录的用户 |

### 组管理：`groupadd`, `groups`

| 命令 | 操作 |
| --- | --- |
| `groupadd groupname` | 创建新组 |
| `groups username` | 显示用户的组 |
| `cat /etc/group` | 显示所有组 |
| `usermod -aG groupname username` | 将用户添加到组 |
| `usermod -g groupname username` | 更改用户的主组 |

### 切换用户：`su`, `sudo`

| 命令 | 操作 |
| --- | --- |
| `su -` | 切换到 root 用户 |
| `su - username` | 切换到特定用户 |
| `sudo command` | 以 root 权限执行命令 |
| `sudo -u username command` | 以特定用户身份执行命令 |
| `visudo` | 编辑 sudoers 文件 |

### 密码管理：`passwd`, `chage`

| 命令 | 操作 |
| --- | --- |
| `passwd` | 更改密码 |
| `passwd username` | 更改其他用户的密码（需要 root 权限） |
| `chage -l username` | 显示密码过期信息 |
| `chage -M 90 username` | 设置密码有效期为 90 天 |
| `passwd -e username` | 强制下次登录时更改密码 |

## 包管理

### APT (Debian/Ubuntu): `apt`, `apt-get`

| 命令 | 操作 |
| --- | --- |
| `apt update` | 更新软件包列表 |
| `apt upgrade` | 升级所有软件包 |
| `apt install packagename` | 安装软件包 |
| `apt remove packagename` | 移除软件包 |
| `apt search packagename` | 搜索软件包 |
| `apt show packagename` | 显示软件包信息 |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| 命令 | 操作 |
| --- | --- |
| `yum install packagename` | 安装软件包 |
| `yum update` | 更新所有软件包 |
| `yum remove packagename` | 移除软件包 |
| `yum search packagename` | 搜索软件包 |
| `yum list installed` | 列出已安装的软件包 |

### Snap 包：`snap`

| 命令 | 操作 |
| --- | --- |
| `snap install packagename` | 安装 snap 包 |
| `snap list` | 列出已安装的 snap |
| `snap refresh` | 更新 snap 包 |
| `snap remove packagename` | 移除 snap 包 |
| `snap find packagename` | 搜索 snap 包 |

### Flatpak 包：`flatpak`

| 命令 | 操作 |
| --- | --- |
| `flatpak install packagename` | 安装 flatpak |
| `flatpak list` | 列出已安装的 flatpak |
| `flatpak update` | 更新 flatpak 包 |
| `flatpak uninstall packagename` | 卸载 flatpak |
| `flatpak search packagename` | 搜索 flatpak 包 |

## Shell 与脚本

### 命令历史：`history`

| 命令 | 操作 |
| --- | --- |
| `history` | 显示命令历史 |
| `history 10` | 显示最后 10 条命令 |
| `!!` | 执行上一条命令 |
| `!123` | 按编号执行命令 |
| `Ctrl+R` | 交互式搜索历史记录 |

### 别名与函数：`alias`

| 命令 | 操作 |
| --- | --- |
| `alias ll='ls -la'` | 创建别名 |
| `alias` | 显示所有别名 |
| `unalias ll` | 移除别名 |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | 使别名永久化（添加到 .bashrc） |

### 输入/输出重定向

| 命令 | 操作 |
| --- | --- |
| `command > output.txt` | 将输出重定向到文件 |
| `command >> output.txt` | 将输出追加到文件 |
| `command &> output.txt` | 重定向 stdout 和 stderr |
| `command1 \| command2` | 将输出管道传输到另一个命令 |

```bash
# 将输出重定向到文件
command > output.txt
# 将输出追加到文件
command >> output.txt
# 从文件重定向输入
command < input.txt
# 重定向 stdout 和 stderr
command &> output.txt
# 将输出管道传输到另一个命令
command1 | command2
```

### 环境设置：`.bashrc`, `.profile`

| 命令 | 操作 |
| --- | --- |
| `nano ~/.bashrc` | 编辑 bash 配置 |
| `source ~/.bashrc` | 重新加载配置 |
| `export VARIABLE=value` | 设置环境变量 |
| `export PATH=$PATH:/new/path` | 添加到 PATH |
| `printenv` | 显示环境变量 |

## 系统安装与设置

### 发行版选项：Ubuntu, CentOS, Debian

| 命令 | 操作 |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu 服务器 |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian 稳定版 |
| `sha256sum linux.iso` | 验证 ISO 完整性 |

### 启动与安装：USB, 网络

| 命令 | 操作 |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | 创建可启动 USB (Linux) |

```bash
# 创建可启动 USB (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# 创建可启动 USB (跨平台)
# 使用 Rufus, Etcher 或 UNetbootin 等工具
# 网络安装
# 配置 PXE 启动以进行网络安装
```

### 初始配置：用户、网络、SSH

| 命令 | 操作 |
| --- | --- |
| `hostnamectl set-hostname newname` | 设置主机名 |

```bash
# 设置主机名
hostnamectl set-hostname newname
# 配置静态 IP
# 编辑 /etc/netplan/ (Ubuntu) 或 /etc/network/interfaces
# 启用 SSH 服务
systemctl enable ssh
systemctl start ssh
# 配置防火墙
ufw enable
ufw allow ssh
```

## 安全与最佳实践

### 防火墙配置：`ufw`, `iptables`

| 命令 | 操作 |
| --- | --- |
| `ufw enable` | 启用 UFW 防火墙 |
| `ufw allow 22/tcp` | 允许特定端口 |
| `ufw allow ssh` | 按名称允许服务 |
| `ufw deny 23` | 拒绝访问 |
| `ufw status verbose` | 查看防火墙状态 |
| `iptables -L` | 高级规则使用 iptables |

### 文件完整性：`checksums`

| 命令 | 操作 |
| --- | --- |
| `md5sum filename` | 生成 MD5 校验和 |
| `sha256sum filename` | 生成 SHA256 校验和 |
| `sha256sum -c checksums.txt` | 验证校验和 |
| `sha256sum *.txt > checksums.txt` | 创建校验和文件 |

### 系统更新：安全补丁

| 命令 | 操作 |
| --- | --- |
| `apt update && apt upgrade` | Ubuntu 安全更新 |
| `unattended-upgrades` | 自动安全更新 |
| `yum update --security` | CentOS/RHEL 更新 |
| `apt list --upgradable` | 列出可用更新 |

### 日志监控：安全事件

| 命令 | 操作 |
| --- | --- |
| `tail -f /var/log/auth.log` | 监视身份验证日志 |
| `grep "Failed password" /var/log/auth.log` | 检查失败的登录尝试 |
| `tail -f /var/log/syslog` | 监视系统日志 |
| `last` | 查看登录历史 |
| `journalctl -p err` | 检查可疑活动 |

## 故障排除与恢复

### 启动问题：GRUB 恢复

| 命令 | 操作 |
| --- | --- |
| `mount /dev/sda1 /mnt` | 挂载根文件系统 |
| `chroot /mnt` | Chroot 进入系统 |
| `grub-install /dev/sda` | 重新安装 GRUB |
| `update-grub` | 更新 GRUB 配置 |

```bash
# 从救援模式启动
# 启动时访问 GRUB 菜单
# 挂载根文件系统
mount /dev/sda1 /mnt
# Chroot 进入系统
chroot /mnt
# 重新安装 GRUB
grub-install /dev/sda
# 更新 GRUB 配置
update-grub
```

### 文件系统修复：`fsck`

| 命令 | 操作 |
| --- | --- |
| `fsck /dev/sda1` | 检查文件系统 |
| `fsck -f /dev/sda1` | 强制文件系统检查 |
| `fsck -y /dev/sda1` | 自动修复 |
| `fsck -A` | 检查所有挂载的文件系统 |

### 服务问题：`systemctl`

| 命令 | 操作 |
| --- | --- |
| `systemctl status servicename` | 检查服务状态 |
| `journalctl -u servicename` | 查看服务日志 |
| `systemctl restart servicename` | 重启失败的服务 |
| `systemctl enable servicename` | 在启动时启用服务 |
| `systemctl --failed` | 列出失败的服务 |

### 性能问题：资源分析

| 命令 | 操作 |
| --- | --- |
| `df -h` | 检查磁盘空间 |
| `iotop` | 监视 I/O 使用情况 |
| `free -h` | 检查内存使用情况 |
| `top` | 识别 CPU 使用率 |
| `lsof` | 列出打开的文件 |

## 相关链接

- [Shell 速查表](./shell.md)
- [tmux 速查表](./tmux.md)
- [Red Hat 企业 Linux 速查表](./rhel.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Git 速查表](./git.md)
- [Ansible 速查表](./ansible.md)
- [DevOps 速查表](./devops.md)
- [网络安全速查表](./cybersecurity.md)
- [OpenSSL 速查表](./openssl.md)
