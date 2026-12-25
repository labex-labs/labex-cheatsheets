---
reference: commands
title: 'Bash 命令速查表 | LabEx'
description: '用 Bash 切换目录、按文件名或内容查找文件，再用管道和重定向组合命令、保存结果。'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Bash 命令速查表

> [通过动手实验练习 Bash 命令](https://labex.io/zh/learn/shell)
>
> 将此 Bash 命令速查表作为 Shell 工作的快速参考：文件和目录、路径导航、权限、搜索、文本处理、管道、重定向、进程管理、历史记录、别名、变量、循环、函数和自动化脚本。

## 文件和目录操作

### 列出文件：`ls`

<!-- quick: ls -la -->

| 命令 | 操作 |
| --- | --- |
| `ls` | 列出当前目录中的文件 |
| `ls -l` | 列出并显示详细信息 |
| `ls -a` | 显示隐藏文件 |
| `ls -lh` | 以人类可读的文件大小列出 |
| `ls -lt` | 按修改时间排序 |

### 创建文件：`touch`

| 命令 | 操作 |
| --- | --- |
| `touch newfile.txt` | 创建一个新文件 |
| `touch file1.txt file2.txt file3.txt` | 创建多个文件 |
| `touch existing_file.txt` | 更新现有文件的时间戳 |

### 创建目录：`mkdir`

| 命令 | 操作 |
| --- | --- |
| `mkdir my_directory` | 创建一个目录 |
| `mkdir -p parent/child/grandchild` | 创建嵌套目录 |
| `mkdir dir1 dir2 dir3` | 创建多个目录 |

### 复制文件：`cp`

| 命令 | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | 复制一个文件 |
| `cp -r source_dir dest_dir` | 递归复制目录 |
| `cp -i file1.txt file2.txt` | 复制时提示确认 |
| `cp -p original.txt copy.txt` | 保持文件属性 |

### 移动/重命名：`mv`

| 命令 | 操作 |
| --- | --- |
| `mv oldname.txt newname.txt` | 重命名一个文件 |
| `mv file.txt /path/to/directory/` | 将文件移动到目录 |
| `mv file1 file2 file3 target_directory/` | 移动多个文件 |

### 删除文件：`rm`

| 命令 | 操作 |
| --- | --- |
| `rm file.txt` | 删除一个文件 |
| `rm -r directory/` | 删除目录及其内容 |
| `rm -f file.txt` | 强制删除，不确认 |
| `rm -i *.txt` | 交互式删除（确认每一个） |

## 导航和路径管理

### 当前目录：`pwd`

<!-- quick: pwd -->

| 命令 | 操作 |
| --- | --- |
| `pwd` | 打印当前工作目录的路径。 |

```bash
# 显示当前目录
pwd
# 示例输出:
/home/user/documents
```

### 更改目录：`cd`

<!-- quick: cd - -->

| 命令 | 操作 |
| --- | --- |
| `cd ~` | 进入主目录 |
| `cd ..` | 进入父目录 |
| `cd -` | 进入上一个目录 |
| `cd /path/to/directory` | 进入特定目录 |

:::quiz shell-cd-1
`cd ~` 的作用是什么？

- [x] 更改到主目录
- [ ] 更改到根目录
- [ ] 更改到父目录
- [ ] 创建一个新目录

`~` 符号是主目录的快捷方式。`cd ~` 导航到你的主目录，等同于 `cd $HOME` 或 `cd /home/username`。
:::

### 目录树：`tree`

| 命令 | 操作 |
| --- | --- |
| `tree` | 显示目录树 |
| `tree -L 2` | 限制深度为 2 层 |
| `tree -d` | 只显示目录 |

## 文本处理和搜索

### 查看文件：`cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| 命令 | 操作 |
| --- | --- |
| `cat file.txt` | 显示整个文件 |
| `less file.txt` | 分页查看文件 |
| `head file.txt` | 显示前 10 行 |
| `tail file.txt` | 显示最后 10 行 |
| `tail -n 20 file.txt` | 显示最后 20 行 |
| `tail -f logfile.txt` | 跟踪文件变化（对日志文件有用） |

### 在文件中搜索：`grep`

<!-- quick: grep -n 'TODO' README.md -->

| 命令 | 操作 |
| --- | --- |
| `grep "pattern" file.txt` | 在文件中搜索 "pattern" |
| `grep -i "pattern" file.txt` | 忽略大小写搜索 |
| `grep -r "pattern" directory/` | 在目录中递归搜索 |
| `grep -n "pattern" file.txt` | 显示行号 |
| `grep -c "pattern" file.txt` | 统计匹配的行数 |

:::quiz shell-grep-1
`grep -r "pattern" directory/` 的作用是什么？

- [ ] 只在当前文件中搜索
- [x] 在目录中的所有文件中递归搜索
- [ ] 替换文件中的模式
- [ ] 删除包含该模式的文件

`-r` 标志使 grep 递归搜索所有文件和子目录。这在跨整个目录树查找文本模式时非常有用。
:::

### 查找文件：`find`

<!-- quick: find . -type f -name '*.sh' -->

| 命令 | 操作 |
| --- | --- |
| `find . -name "*.txt"` | 按名称查找文件 |
| `find . -type f -name "config*"` | 按类型查找文件 |
| `find . -type d -name "backup"` | 查找目录 |
| `find . -mtime -7` | 查找最近 7 天修改的文件 |
| `find . -name "*.log" -delete` | 查找并执行命令 |

### 文本操作：`sed` / `awk` / `sort`

| 命令 | 操作 |
| --- | --- |
| `sed 's/old/new/g' file.txt` | 在文件中替换文本 |
| `awk '{print $1, $3}' file.txt` | 提取特定列 |
| `sort file.txt` | 排序文件内容 |
| `sort file.txt \| uniq` | 删除重复行 |
| `cat file.txt \| tr ' ' '\n' \| sort \| uniq -c` | 计算词频 |

## 文件权限和所有权

### 查看权限：`ls -l`

| 命令 | 操作 |
| --- | --- |
| `ls -l` | 显示详细的文件权限和所有权信息。 |

```bash
# 显示详细文件信息
ls -l
# 示例输出:
# -rw-r--r-- 1 user group 1024 Jan 1 12:00 file.txt
# d = 目录, r = 读取, w = 写入, x = 执行
```

### 更改权限：`chmod`

| 命令 | 操作 |
| --- | --- |
| `chmod +x script.sh` | 赋予所有者执行权限 |
| `chmod 755 file.txt` | 设置特定权限 (755) |
| `chmod go-w file.txt` | 移除组和其他用户的写权限 |
| `chmod -R 644 directory/` | 递归更改权限 |

:::quiz shell-chmod-1
`chmod 755 file.txt` 设置了什么权限？

- [ ] 所有用户都具有读、写、执行权限
- [ ] 所有者具有读写权限，其他用户具有读权限
- [x] 所有者具有读、写、执行权限；组和其他用户具有读、执行权限
- [ ] 所有用户都只有读取权限

`chmod 755` 设置的权限是：所有者 = 7 (rwx)，组 = 5 (r-x)，其他用户 = 5 (r-x)。这是可执行文件和目录的常见权限设置。
:::

### 更改所有权：`chown` / `chgrp`

| 命令 | 操作 |
| --- | --- |
| `chown newowner file.txt` | 更改所有者 |
| `chown newowner:newgroup file.txt` | 更改所有者和组 |
| `chgrp newgroup file.txt` | 只更改组 |
| `chown -R user:group directory/` | 递归更改所有权 |

### 权限数字

| 命令 | 操作 |
| --- | --- |
| `755 = rwxr-xr-x` | 理解数字权限表示法。 |

```text
# 权限计算：
# 4 = 读取 (r), 2 = 写入 (w), 1 = 执行 (x)
# 755 = rwxr-xr-x (所有者：rwx, 组：r-x, 其他用户：r-x)
# 644 = rw-r--r-- (所有者：rw-, 组：r--, 其他用户：r--)
# 777 = rwxrwxrwx (所有权限给所有人)
# 600 = rw------- (所有者：rw-, 组：---, 其他用户：---)
```

## 进程管理

### 查看进程：`ps` / `top` / `htop`

| 命令 | 操作 |
| --- | --- |
| `ps` | 显示当前用户的进程 |
| `ps aux` | 显示所有进程及其详细信息 |
| `ps -ef --forest` | 以树状格式显示进程 |
| `top` | 交互式进程查看器 |
| `htop` | 增强型进程查看器 (如果可用) |

### 后台作业：`&` / `jobs` / `fg` / `bg`

| 命令 | 操作 |
| --- | --- |
| `command &` | 在后台运行命令 |
| `jobs` | 列出活动作业 |
| `fg %1` | 将作业调到前台 |
| `bg %1` | 将作业发送到后台 |
| `Ctrl+Z` | 暂停当前进程 |

### 终止进程：`kill` / `killall`

| 命令 | 操作 |
| --- | --- |
| `kill 1234` | 通过 PID 终止进程 |
| `kill -9 1234` | 强制终止进程 |
| `killall firefox` | 终止所有名为 firefox 的进程 |
| `kill -TERM 1234` | 发送特定信号 |

### 系统监控：`free` / `df` / `du`

| 命令 | 操作 |
| --- | --- |
| `free -h` | 显示内存使用情况 |
| `df -h` | 显示磁盘空间 |
| `du -sh directory/` | 显示目录大小 |
| `du -h --max-depth=1 \| sort -hr` | 显示最大的目录 |

## 输入/输出重定向

### 重定向：`>` / `>>` / `<`

| 命令 | 操作 |
| --- | --- |
| `command > output.txt` | 将输出重定向到文件 (覆盖) |
| `command >> output.txt` | 将输出追加到文件 |
| `command > output.txt 2>&1` | 重定向输出和错误 |
| `command > /dev/null` | 丢弃输出 |

```bash
# 将输出重定向到文件 (覆盖)
command > output.txt
# 将输出追加到文件
command >> output.txt
# 从文件重定向输入
command < input.txt
# 重定向输出和错误
command > output.txt 2>&1
# 丢弃输出
command > /dev/null
```

:::quiz shell-redirect-1
Shell 重定向中的 `>` 和 `>>` 有什么区别？

- [ ] `>` 追加，`>>` 覆盖
- [x] `>` 覆盖文件，`>>` 追加到文件
- [ ] `>` 重定向 stdout，`>>` 重定向 stderr
- [ ] 没有区别

`>` 运算符如果目标文件存在则会覆盖它，而 `>>` 会将输出追加到文件末尾。当你希望保留现有内容时，应使用 `>>`。
:::

### 管道：`|`

| 命令 | 操作 |
| --- | --- |
| `command1 \| command2` | 基本管道用法 |
| `cat file.txt \| grep "pattern" \| sort \| uniq` | 多重管道 |
| `ps aux \| wc -l` | 统计输出的行数 |
| `ls -la \| less` | 分页查看长输出 |

### Tee: `tee`

| 命令 | 操作 |
| --- | --- |
| `command \| tee output.txt` | 保存输出并显示它 |
| `command \| tee -a output.txt` | 追加到文件 |
| `command \| tee file1.txt file2.txt` | 多个输出目标 |

### Here Documents: `<<`

向命令提供多行输入。

```bash
# 使用 here document 创建文件
cat << EOF > file.txt
Line 1
Line 2
Line 3
EOF
# 使用 here document 发送邮件
mail user@example.com << EOF
Subject: Test
This is a test message.
EOF
```

## 变量和环境

### 变量：赋值和使用

| 命令 | 操作 |
| --- | --- |
| `name="Alice"` | 创建和使用 Shell 变量。 |

```bash
# 赋值（= 符号两侧无空格）
name="John"
count=42
# 使用变量
echo $name
echo "Hello, $name"
echo "Count: ${count}"
# 命令替换
current_dir=$(pwd)
date_today=$(date +%Y-%m-%d)
```

### 环境变量：`export` / `env`

| 命令 | 操作 |
| --- | --- |
| `env` | 查看所有环境变量 |
| `unset MY_VAR` | 取消设置变量 |

```bash
# 将变量导出到环境
export PATH="/new/path:$PATH"
export MY_VAR="value"
# 查看所有环境变量
env
# 查看特定变量
echo $HOME
echo $PATH
# 取消设置变量
unset MY_VAR
```

### 特殊变量

| 命令 | 操作 |
| --- | --- |
| `$0` | 脚本名称 |
| `$1, $2, $3...` | 第一个、第二个、第三个参数 |
| `$#` | 参数数量 |
| `$@` | 所有参数（作为单独的词） |
| `$*` | 所有参数（作为单个词） |
| `$?` | 上一个命令的退出状态 |
| `$$` | 当前 Shell 的 PID |
| `$!` | 上一个后台命令的 PID |

### 参数扩展

| 命令 | 操作 |
| --- | --- |
| `${name:-Guest}` | 高级变量操作技术。 |

```bash
# 默认值
${var:-default}  # 如果 var 为空则使用默认值
${var:=default}  # 如果 var 为空则将 var 设置为默认值
# 字符串操作
${var#pattern}   # 从开头删除最短匹配的 pattern
${var##pattern}  # 从开头删除最长匹配的 pattern
${var%pattern}   # 从结尾删除最短匹配的 pattern
${var%%pattern}  # 从结尾删除最长匹配的 pattern
```

## 脚本基础

### 脚本结构

| 命令 | 操作 |
| --- | --- |
| `chmod +x script.sh` | 使脚本可执行 |
| `./script.sh` | 运行脚本 |

```bash
#!/bin/bash
# 这是一个注释
# 变量
greeting="Hello, World!"
user=$(whoami)
# 输出
echo $greeting
echo "Current user: $user"
# 使脚本可执行:
chmod +x script.sh
# 运行脚本:
./script.sh
```

### 条件语句：`if`

| 命令 | 操作 |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | 使用条件控制脚本流程。 |

```bash
#!/bin/bash
if [ -f "file.txt" ]; then
    echo "文件存在"
elif [ -d "directory" ]; then
    echo "目录存在"
else
    echo "两者都不存在"
fi
# 字符串比较
if [ "$USER" = "root" ]; then
    echo "以 root 身份运行"
fi
# 数字比较
if [ $count -gt 10 ]; then
    echo "Count 大于 10"
fi
```

### 循环：`for` / `while`

| 命令 | 操作 |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | 使用循环重复执行命令。 |

```bash
#!/bin/bash
# 带有范围的 for 循环
for i in {1..5}; do
    echo "数字: $i"
done
# 带有文件的 for 循环
for file in *.txt; do
    echo "正在处理: $file"
done
# While 循环
count=1
while [ $count -le 5 ]; do
    echo "Count: $count"
    count=$((count + 1))
done
```

### 函数

| 命令 | 操作 |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | 创建可重用的代码块。 |

```bash
#!/bin/bash
# 定义函数
greet() {
    local name=$1
    echo "你好, $name!"
}
# 带有返回值的函数
add_numbers() {
    local sum=$(($1 + $2))
    echo $sum
}
# 调用函数
greet "Alice"
result=$(add_numbers 5 3)
echo "和: $result"
```

## 网络和系统命令

### 网络命令

| 命令 | 操作 |
| --- | --- |
| `ping -c 4 google.com` | 只发送 4 个包 |
| `dig google.com` | 网络配置 |
| `ip addr show` | 显示 IP 地址 |
| `ip route show` | 显示路由表 |

```bash
# 测试网络连通性
ping google.com
ping -c 4 google.com  # 只发送 4 个包
# DNS 查询
nslookup google.com
dig google.com
# 网络配置
ip addr show  # 显示 IP 地址
ip route show # 显示路由表
# 下载文件
wget https://example.com/file.txt
curl -O https://example.com/file.txt
```

### 系统信息：`uname` / `whoami` / `date`

| 命令 | 操作 |
| --- | --- |
| `uname -a` | 所有系统信息 |
| `uname -r` | 内核版本 |
| `hostname` | 计算机名称 |
| `whoami` | 当前用户名 |
| `id` | 用户ID和组 |
| `date` | 当前日期/时间 |
| `date +%Y-%m-%d` | 自定义格式 |
| `uptime` | 系统运行时间 |

### 归档和压缩：`tar` / `zip`

| 命令 | 操作 |
| --- | --- |
| `tar -czf archive.tar.gz directory/` | 创建 tar 归档 |
| `tar -xzf archive.tar.gz` | 解压 tar 归档 |
| `zip -r archive.zip directory/` | 创建 zip 归档 |
| `unzip archive.zip` | 解压 zip 归档 |

```bash
# 创建 tar 归档
tar -czf archive.tar.gz directory/
# 解压 tar 归档
tar -xzf archive.tar.gz
# 创建 zip 归档
zip -r archive.zip directory/
# 解压 zip 归档
unzip archive.zip
# 查看归档内容
tar -tzf archive.tar.gz
unzip -l archive.zip
```

### 文件传输：`scp` / `rsync`

| 命令 | 操作 |
| --- | --- |
| `scp file.txt user@server:/path/to/destination` | 将文件复制到远程服务器 |
| `scp user@server:/path/to/file.txt .` | 从远程服务器复制文件 |
| `rsync -avz local_dir/ user@server:/remote_dir/` | 同步目录 (本地到远程) |
| `rsync -avz --delete local_dir/ user@server:/remote_dir/` | 带删除同步 (镜像) |

## 命令历史和快捷键

### 命令历史：`history`

| 命令 | 操作 |
| --- | --- |
| `history` | 显示命令历史 |
| `history 10` | 显示最后 10 条命令 |
| `!!` | 执行上一条命令 |
| `!123` | 按编号执行命令 |
| `!ls` | 执行以 'ls' 开头的最后一条命令 |
| `Ctrl+R` | 交互式历史搜索 |

### 历史扩展

| 命令 | 操作 |
| --- | --- |
| `!$` | 上一个命令的最后一个参数 |
| `!^` | 上一个命令的第一个参数 |
| `!*` | 上一个命令的所有参数 |
| `cd !$` | 进入 /very/long/path/to/file.txt |

```bash
# 上一个命令的参数
!$    # 上一个命令的最后一个参数
!^    # 上一个命令的第一个参数
!*    # 上一个命令的所有参数
# 示例用法:
ls /very/long/path/to/file.txt
cd !$  # 进入 /very/long/path/to/file.txt
```

### 键盘快捷键

| 命令 | 操作 |
| --- | --- |
| `Ctrl+A` | 移动到行首 |
| `Ctrl+E` | 移动到行尾 |
| `Ctrl+F` | 向前移动一个字符 |
| `Ctrl+B` | 向后移动一个字符 |
| `Alt+F` | 向前移动一个单词 |
| `Alt+B` | 向后移动一个单词 |
| `Ctrl+U` | 清除光标前所有内容 |
| `Ctrl+K` | 清除光标后所有内容 |
| `Ctrl+W` | 删除光标前的一个单词 |
| `Ctrl+Y` | 粘贴最后删除的文本 |
| `Ctrl+C` | 中断当前命令 |
| `Ctrl+Z` | 暂停当前命令 |
| `Ctrl+D` | 退出 Shell 或 EOF |

## 命令组合和技巧

### 有用的命令组合

| 命令 | 操作 |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/old/new/g' {} \;` | 在多个文件中查找和替换文本 |
| `du -ah . \| sort -rh \| head -10` | 查找当前目录中最大的文件 |
| `tail -f /var/log/syslog \| grep "ERROR"` | 实时监控日志文件中特定的模式 |
| `ls -1 \| wc -l` | 统计目录中的文件数 |
| `cp file.txt file.txt.backup.$(date +%Y%m%d-%H%M%S)` | 创建带时间戳的备份 |

### 别名和函数

| 命令 | 操作 |
| --- | --- |
| `alias ll='ls -la'` | 为常用命令创建快捷方式。 |

```bash
# 创建别名 (添加到 ~/.bashrc)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# 查看所有别名
alias
# 在 ~/.bashrc 中创建持久别名:
echo "alias mycommand='long command here'" >>
~/.bashrc
source ~/.bashrc
```

### 作业控制和 Screen 会话

| 命令 | 操作 |
| --- | --- |
| `nohup long_running_command &` | 在后台启动命令 |
| `screen -S mysession` | 启动 screen 会话 |
| `screen -r mysession` | 重新连接到 screen |
| `screen -ls` | 列出 screen 会话 |
| `tmux new -s mysession` | 替代方案: tmux |

```bash
# 在后台启动命令
nohup long_running_command &
# 启动 screen 会话
screen -S mysession
# 从 screen 分离: Ctrl+A 然后 D
# 重新连接到 screen
screen -r mysession
# 列出 screen 会话
screen -ls
# 替代方案: tmux
tmux new -s mysession
# 分离: Ctrl+B 然后 D
tmux attach -t mysession
```

### 系统维护

| 命令 | 操作 |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | 更新软件包列表 (Ubuntu/Debian) |
| `dpkg -l \| grep package_name` | 搜索已安装的软件包 |

```bash
# 检查磁盘使用情况
df -h
du -sh /*
# 检查内存使用情况
free -h
cat /proc/meminfo
# 检查运行的服务
systemctl status service_name
systemctl list-units --type=service
# 更新软件包列表 (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# 搜索已安装的软件包
dpkg -l | grep package_name
```

## 相关链接

- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [tmux 速查表](./tmux.md)
- [Red Hat Enterprise Linux 速查表](./rhel.md)
- [Git 速查表](./git.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Ansible 速查表](./ansible.md)
- [DevOps 速查表](./devops.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [PowerShell 命令速查表](./powershell.md)
- [jq 速查表](./jq.md)
