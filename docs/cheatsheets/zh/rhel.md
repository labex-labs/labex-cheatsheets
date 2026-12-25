---
reference: commands
title: '红帽企业版 Linux 速查表 | LabEx'
description: '确认 RHEL 版本，用 dnf 查询软件包，查看 systemd 服务状态和本次启动以来的错误日志。'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Red Hat Enterprise Linux 速查表

> [通过动手实验学习 Red Hat Enterprise Linux](https://labex.io/zh/learn/rhel)
>
> 通过动手实验和真实场景学习 Red Hat Enterprise Linux。LabEx 提供全面的 RHEL 课程，涵盖基本的系统管理、包管理、服务管理、网络配置、存储管理和安全。掌握企业级 Linux 操作和系统管理技术。

## 系统信息与监控

### 系统版本：`cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| 命令 | 操作 |
| --- | --- |
| `cat /etc/redhat-release` | 显示 RHEL 版本 |
| `cat /etc/os-release` | 替代方法 |
| `uname -r` | 显示内核版本 |
| `uname -m` | 显示系统架构 |

### 系统性能：`top` / `htop`

| 命令 | 操作 |
| --- | --- |
| `top` | 实时进程监视器 |
| `htop` | 增强型进程查看器 (如果已安装) |
| `pstree` | 显示进程树 |
| `ps aux` | 显示所有进程 |

### 内存信息：`free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| 命令 | 操作 |
| --- | --- |
| `free -h` | 以人类可读的格式显示内存使用情况 |
| `cat /proc/meminfo` | 显示详细内存信息 |
| `swapon --show` | 显示交换空间使用情况 |

### 磁盘使用率：`df` / `du`

<!-- quick: df -h -->

| 命令 | 操作 |
| --- | --- |
| `df -h` | 显示文件系统使用情况 |
| `du -sh /var/log/*` | 显示目录大小 |
| `du -h --max-depth=1 / \| sort -hr` | 显示最大的目录 |

### 系统正常运行时间：`uptime` / `who`

| 命令 | 操作 |
| --- | --- |
| `uptime` | 显示系统运行时间和负载 |
| `who` | 显示已登录用户 |
| `whoami` | 显示当前用户 |
| `last` | 显示最近登录 |

### 硬件信息：`lscpu` / `lsblk`

| 命令 | 操作 |
| --- | --- |
| `lscpu` | 显示 CPU 信息 |
| `lsblk` | 显示块设备 |
| `lspci` | 显示 PCI 设备 |
| `lsusb` | 显示 USB 设备 |

## 包管理

### 包安装：`dnf install` / `yum install`

| 命令 | 操作 |
| --- | --- |
| `sudo dnf install package-name` | 安装一个包 (RHEL 8+) |
| `sudo yum install package-name` | 安装一个包 (RHEL 7) |
| `sudo rpm -i package.rpm` | 安装本地 RPM 文件 |

```bash
# 安装一个包 (RHEL 8+)
sudo dnf install package-name
# 安装一个包 (RHEL 7)
sudo yum install package-name
# 安装本地 RPM 文件
sudo rpm -i package.rpm
# 从特定仓库安装
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
`dnf` 和 `yum` 在 RHEL 中有什么区别？

- [x] dnf 是 RHEL 8+ 的较新包管理器，yum 用于 RHEL 7
- [ ] dnf 用于开发包，yum 用于生产环境
- [ ] 没有区别，它们是相同的
- [ ] dnf 已弃用，应始终使用 yum

DNF (Dandified YUM) 是 YUM 的下一代版本，是 RHEL 8 及更高版本中的默认包管理器。YUM 仍用于 RHEL 7。DNF 提供更好的性能和依赖项解析。
:::

### 包更新：`dnf update` / `yum update`

| 命令 | 操作 |
| --- | --- |
| `sudo dnf update` | 更新所有包 |
| `sudo dnf update package-name` | 更新特定包 |
| `dnf check-update` | 检查可用更新 |
| `sudo dnf update --security` | 仅更新安全补丁 |

### 包信息：`dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| 命令 | 操作 |
| --- | --- |
| `dnf info package-name` | 显示包信息 |
| `rpm -qa` | 列出已安装的包 |
| `dnf search keyword` | 搜索包 |
| `dnf deplist package-name` | 显示包依赖项 |

## 文件和目录操作

### 导航：`cd` / `pwd` / `ls`

| 命令 | 操作 |
| --- | --- |
| `cd /path/to/directory` | 更改目录 |
| `pwd` | 显示当前目录 |
| `ls -la` | 列出文件和目录 |
| `ls -lh` | 带文件大小列表 |
| `ls -a` | 显示隐藏文件 |

### 文件操作：`cp` / `mv` / `rm`

| 命令 | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | 复制文件 |
| `cp -r /source/dir/ /dest/dir/` | 递归复制目录 |
| `mv oldname.txt newname.txt` | 移动/重命名文件 |
| `rm filename.txt` | 删除文件 |
| `rm -rf directory/` | 递归删除目录 |

:::quiz rhel-file-ops-1
`cp -r` 的作用是什么？

- [ ] 仅复制文件
- [x] 递归复制目录，包括所有子目录和文件
- [ ] 删除文件
- [ ] 重命名文件

`-r` 标志（递归）允许 `cp` 复制目录及其内容，包括其中所有的子目录和文件。没有 `-r`，`cp` 无法复制目录。
:::

### 文件内容：`cat` / `less` / `head` / `tail`

| 命令 | 操作 |
| --- | --- |
| `cat filename.txt` | 显示文件内容 |
| `less filename.txt` | 分页查看文件 |
| `head filename.txt` | 显示前 10 行 |
| `tail filename.txt` | 显示后 10 行 |
| `tail -f /var/log/messages` | 实时跟踪日志文件 |

:::quiz rhel-tail-1
`tail -f /var/log/messages` 的作用是什么？

- [ ] 仅显示前 10 行
- [ ] 删除日志文件
- [x] 显示最后 10 行并实时跟踪新条目
- [ ] 归档日志文件

`-f` 标志使 `tail` 跟踪文件，在写入新日志条目时显示它们。这对于实时日志监控和故障排除至关重要。
:::

### 文件权限：`chmod` / `chown` / `chgrp`

| 命令 | 操作 |
| --- | --- |
| `chmod 755 script.sh` | 更改文件权限 |
| `sudo chown user:group filename.txt` | 更改文件所有权 |
| `sudo chgrp newgroup filename.txt` | 更改组所有权 |
| `sudo chmod -R 644 /path/to/directory/` | 递归更改权限 |

### 文件搜索：`find` / `locate` / `grep`

| 命令 | 操作 |
| --- | --- |
| `find /path -name "*.txt"` | 按名称查找文件 |
| `find /path -size +100M` | 按大小查找文件 |
| `grep "pattern" filename.txt` | 在文件中搜索文本 |
| `grep -r "pattern" /path/to/directory/` | 递归文本搜索 |

### 归档与压缩：`tar` / `gzip`

| 命令 | 操作 |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | 创建 tar 归档 |
| `tar -xzf archive.tar.gz` | 提取 tar 归档 |
| `zip -r archive.zip /path/to/directory/` | 创建 zip 归档 |
| `unzip archive.zip` | 提取 zip 归档 |

## 服务管理

### 服务控制：`systemctl`

| 命令 | 操作 |
| --- | --- |
| `sudo systemctl start service-name` | 启动一个服务 |
| `sudo systemctl stop service-name` | 停止一个服务 |
| `sudo systemctl restart service-name` | 重启一个服务 |
| `systemctl status service-name` | 检查服务状态 |
| `sudo systemctl enable service-name` | 在启动时启用服务 |
| `sudo systemctl disable service-name` | 在启动时禁用服务 |

### 服务信息：`systemctl list-units`

<!-- quick: systemctl status sshd -->

| 命令 | 操作 |
| --- | --- |
| `systemctl list-units --type=service` | 列出所有活动服务 |
| `systemctl list-unit-files --type=service --state=enabled` | 列出所有已启用的服务 |
| `systemctl list-dependencies service-name` | 显示服务依赖项 |

### 系统日志：`journalctl`

<!-- quick: journalctl -b -p err -->

| 命令 | 操作 |
| --- | --- |
| `journalctl` | 查看所有日志 |
| `journalctl -u service-name` | 查看特定服务的日志 |
| `journalctl -f` | 实时跟踪日志 |
| `journalctl -b` | 查看上次启动的日志 |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | 按时间范围查看日志 |

### 进程管理：`ps` / `kill` / `killall`

| 命令 | 操作 |
| --- | --- |
| `ps aux` | 显示正在运行的进程 |
| `kill 1234` | 按 PID 终止进程 |
| `killall process-name` | 按名称终止进程 |
| `kill -9 1234` | 强制终止进程 |
| `pstree` | 显示进程层次结构 |

## 用户与组管理

### 用户管理：`useradd` / `usermod` / `userdel`

| 命令 | 操作 |
| --- | --- |
| `sudo useradd -m username` | 添加新用户 |
| `sudo passwd username` | 设置用户密码 |
| `sudo userdel -r username` | 删除用户账户 |
| `sudo usermod -L username` | 锁定用户账户 |

```bash
# 添加新用户
sudo useradd -m username
# 设置用户密码
sudo passwd username
# 修改用户账户
sudo usermod -aG groupname
username
# 删除用户账户
sudo userdel -r username
# 锁定用户账户
sudo usermod -L username
```

### 组管理：`groupadd` / `groupmod` / `groupdel`

| 命令 | 操作 |
| --- | --- |
| `sudo groupadd groupname` | 添加新组 |
| `sudo groupdel groupname` | 删除组 |
| `groups username` | 列出用户所属的组 |

```bash
# 添加新组
sudo groupadd groupname
# 将用户添加到组
sudo usermod -aG groupname
username
# 从组中删除用户
sudo gpasswd -d username
groupname
# 删除组
sudo groupdel groupname
# 列出用户所属的组
groups username
```

### 访问控制：`su` / `sudo`

| 命令 | 操作 |
| --- | --- |
| `su -` | 切换到 root 用户 |
| `su - username` | 切换到特定用户 |
| `sudo command` | 以 root 身份执行命令 |
| `sudo visudo` | 编辑 sudoers 文件 |
| `sudo -l` | 检查 sudo 权限 |

## 网络配置

### 网络信息：`ip` / `nmcli`

| 命令 | 操作 |
| --- | --- |
| `ip addr show` | 显示网络接口 |
| `ip route show` | 显示路由表 |
| `nmcli connection show` | 显示网络管理器连接 |
| `nmcli device status` | 显示设备状态 |

### 网络配置：`nmtui` / `nmcli`

| 命令 | 操作 |
| --- | --- |
| `sudo nmtui` | 基于文本的网络配置 |
| `sudo nmcli connection up "eth0"` | 激活连接 |

```bash
# 基于文本的网络配置
sudo nmtui
# 添加新连接
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# 修改连接
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# 激活连接
sudo nmcli connection up "eth0"
```

### 网络测试：`ping` / `curl` / `wget`

| 命令 | 操作 |
| --- | --- |
| `ping google.com` | 测试连通性 |
| `telnet hostname 80` | 测试特定端口 |
| `wget http://example.com/file.txt` | 下载文件 |
| `curl -I http://example.com` | 测试 HTTP 请求 |

### 防火墙管理：`firewall-cmd`

| 命令 | 操作 |
| --- | --- |
| `sudo firewall-cmd --state` | 显示防火墙状态 |
| `sudo firewall-cmd --get-active-zones` | 列出活动区域 |
| `sudo firewall-cmd --permanent --add-service=http` | 向防火墙添加服务 |
| `sudo firewall-cmd --reload` | 重新加载防火墙规则 |

## 存储管理

### 磁盘管理：`fdisk` / `parted`

| 命令 | 操作 |
| --- | --- |
| `sudo fdisk -l` | 列出磁盘分区 |
| `sudo fdisk /dev/sda` | 交互式分区编辑器 |
| `sudo parted /dev/sda mklabel gpt` | 创建分区表 |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | 创建新分区 |

### 文件系统管理：`mkfs` / `mount`

| 命令 | 操作 |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | 创建 ext4 文件系统 |
| `sudo mount /dev/sda1 /mnt/data` | 挂载文件系统 |
| `sudo umount /mnt/data` | 卸载文件系统 |
| `sudo fsck /dev/sda1` | 检查文件系统 |

### LVM 管理：`pvcreate` / `vgcreate` / `lvcreate`

| 命令 | 操作 |
| --- | --- |
| `sudo pvcreate /dev/sdb` | 创建物理卷 |
| `sudo vgcreate vg_data /dev/sdb` | 创建卷组 |
| `sudo lvcreate -L 10G -n lv_data vg_data` | 创建逻辑卷 |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | 扩展逻辑卷 |

### 挂载配置：`/etc/fstab`

| 命令 | 操作 |
| --- | --- |
| `sudo vi /etc/fstab` | 编辑 fstab 文件 |
| `sudo mount -a` | 测试 fstab 条目 |
| `mount \| column -t` | 显示已挂载的文件系统 |

## 安全与 SELinux

### SELinux 管理：`getenforce` / `setenforce`

| 命令 | 操作 |
| --- | --- |
| `getenforce` | 检查 SELinux 状态 |
| `sudo setenforce 0` | 将 SELinux 设置为宽容模式 |
| `sudo setenforce 1` | 将 SELinux 设置为强制模式 |
| `ls -Z filename` | 检查 SELinux 上下文 |
| `sudo chcon -t httpd_exec_t /path/to/file` | 更改 SELinux 上下文 |

### SELinux 工具：`sealert` / `ausearch`

| 命令 | 操作 |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | 检查 SELinux 警报 |
| `sudo ausearch -m avc -ts recent` | 搜索审计日志 |

```bash
# 检查 SELinux 警报
sudo sealert -a /var/log/audit/audit.log
# 搜索审计日志
sudo ausearch -m avc -ts recent
# 生成 SELinux 策略
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### SSH 配置：`/etc/ssh/sshd_config`

| 命令 | 操作 |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | 编辑 SSH 配置文件 |
| `sudo systemctl restart sshd` | 重启 SSH 服务 |
| `ssh user@hostname` | 测试 SSH 连接 |
| `ssh-copy-id user@hostname` | 复制 SSH 密钥 |

### 系统更新：`dnf update`

| 命令 | 操作 |
| --- | --- |
| `sudo dnf update` | 更新所有包 |
| `sudo dnf update --security` | 仅更新安全补丁 |
| `dnf check-update --security` | 检查可用更新 |
| `sudo systemctl enable dnf-automatic.timer` | 启用自动更新 |

## 性能监控

### 系统监控：`iostat` / `vmstat`

| 命令 | 操作 |
| --- | --- |
| `iostat -x 1` | 显示 I/O 统计信息 |
| `vmstat 1` | 显示虚拟内存统计信息 |
| `ss -tuln` | 显示网络统计信息 |
| `iotop` | 显示磁盘 I/O |

### 资源使用：`sar` / `top`

| 命令 | 操作 |
| --- | --- |
| `sar -u 1 3` | 系统活动报告 |
| `sar -r` | 内存使用报告 |
| `sar -n DEV` | 网络活动报告 |
| `uptime` | 负载平均监控 |

### 进程分析：`strace` / `lsof`

| 命令 | 操作 |
| --- | --- |
| `strace -p 1234` | 跟踪系统调用 |
| `lsof` | 列出打开的文件 |
| `lsof -p 1234` | 显示进程打开的文件 |
| `lsof -i` | 显示网络连接 |

### 性能调优：`tuned`

| 命令 | 操作 |
| --- | --- |
| `tuned-adm list` | 列出可用配置文件 |
| `tuned-adm active` | 显示活动配置文件 |
| `sudo tuned-adm profile throughput-performance` | 设置性能配置文件 |
| `sudo tuned-adm profile_mode` | 创建自定义配置文件 |

## RHEL 安装与设置

### 系统注册：`subscription-manager`

| 命令 | 操作 |
| --- | --- |
| `subscription-manager status` | 将系统注册到 Red Hat 客户门户。 |

```bash
# 注册系统
sudo subscription-manager
register --username
your_username
# 自动附加订阅
sudo subscription-manager
attach --auto
# 列出可用订阅
subscription-manager list --
available
# 显示系统状态
subscription-manager status
```

### 仓库管理：`dnf config-manager`

| 命令 | 操作 |
| --- | --- |
| `dnf repolist` | 管理软件仓库。 |

```bash
# 列出已启用的仓库
dnf repolist
# 启用仓库
sudo dnf config-manager --
enable repository-name
# 禁用仓库
sudo dnf config-manager --
disable repository-name
# 添加新仓库
sudo dnf config-manager --add-
repo https://example.com/repo
```

### 系统配置：`hostnamectl` / `timedatectl`

| 命令 | 操作 |
| --- | --- |
| `hostnamectl` | 显示系统信息 |
| `timedatectl` | 显示时间设置 |

```bash
# 设置主机名
sudo hostnamectl set-hostname
new-hostname
# 显示系统信息
hostnamectl
# 设置时区
sudo timedatectl set-timezone
America/New_York
# 显示时间设置
timedatectl
```

## 故障排除与诊断

### 系统日志：`/var/log/`

| 命令 | 操作 |
| --- | --- |
| `sudo tail -f /var/log/messages` | 查看系统消息 |
| `sudo tail -f /var/log/secure` | 查看认证日志 |
| `sudo journalctl -b` | 查看启动日志 |
| `dmesg \| tail` | 查看内核消息 |

### 硬件诊断：`dmidecode` / `lshw`

| 命令 | 操作 |
| --- | --- |
| `sudo dmidecode -t system` | 显示硬件信息 |
| `sudo lshw -short` | 列出硬件组件 |
| `sudo dmidecode -t memory` | 检查内存信息 |
| `lscpu` | 显示 CPU 信息 |

### 网络故障排除：`netstat` / `ss`

| 命令 | 操作 |
| --- | --- |
| `ss -tuln` | 显示网络连接 |
| `ip route show` | 显示路由表 |
| `nslookup google.com` | 测试 DNS 解析 |
| `traceroute google.com` | 跟踪网络路径 |

### 恢复与救援：`systemctl rescue`

| 命令 | 操作 |
| --- | --- |
| `sudo systemctl rescue` | 进入救援模式 |
| `sudo systemctl emergency` | 进入紧急模式 |
| `sudo systemctl reset-failed` | 重置失败的服务 |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | 重新配置引导加载程序 |

## 自动化与脚本编写

### Cron 作业：`crontab`

| 命令 | 操作 |
| --- | --- |
| `crontab -e` | 编辑用户 crontab |
| `crontab -l` | 列出用户 crontab |
| `crontab -r` | 删除用户 crontab |
| `0 2 * * * /path/to/script.sh` | 示例：每天凌晨 2 点运行脚本 |

### Shell 脚本编写：`bash`

| 命令 | 操作 |
| --- | --- |
| `bash -n script.sh` | 创建和执行 shell 脚本以实现自动化。 |

```bash
#!/bin/bash
# 简单备份脚本
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup completed: backup_$DATE.tar.gz"
```

### 环境变量：`export` / `env`

| 命令 | 操作 |
| --- | --- |
| `export MY_VAR="value"` | 设置环境变量 |
| `env` | 显示所有环境变量 |
| `echo $PATH` | 显示特定变量 |
| `export PATH=$PATH:/new/directory` | 添加到 PATH |

### 系统自动化：`systemd timers`

| 命令 | 操作 |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | 创建 timer 单元文件 |
| `systemctl list-timers` | 列出活动 timer |

```bash
# 创建 timer 单元文件
sudo vi /etc/systemd/system/backup.timer
# 启用并启动 timer
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# 列出活动 timer
systemctl list-timers
```

## 相关链接

- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [Git 速查表](./git.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Ansible 速查表](./ansible.md)
- [DevOps 速查表](./devops.md)
- [网络安全速查表](./cybersecurity.md)
