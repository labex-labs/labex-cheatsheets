---
reference: commands
title: 'Ubuntu Commands Cheat Sheet | LabEx'
description: 'Find files, check disk and memory usage, and inspect running processes and system logs on Ubuntu Linux.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Ubuntu Commands Cheat Sheet

> [Explore More Ubuntu and Linux Commands](https://linux-commands.labex.io/)
>
> Use this Ubuntu commands cheat sheet as a practical Linux administration reference. It covers system information, files, permissions, users, apt packages, systemd services, processes, networking, storage, logs, firewall basics, and security updates for Ubuntu and compatible Linux environments.

## System Information & Status

### System Information: `uname`

<!-- quick: uname -a -->

| Command | Task |
| --- | --- |
| `uname` | Show kernel name |
| `uname -a` | Show all system information |
| `uname -r` | Show kernel version |
| `uname -m` | Show architecture |
| `uname -o` | Show operating system |

### Hardware Information: `lscpu`, `lsblk`

| Command | Task |
| --- | --- |
| `lscpu` | CPU information |
| `lsblk` | Block devices (disks, partitions) |
| `free -h` | Memory information |
| `df -h` | Disk usage by filesystem |

### System Uptime: `uptime`

<!-- quick: uptime -->

| Command | Task |
| --- | --- |
| `uptime` | System uptime and load |
| `uptime -p` | More detailed uptime information |
| `uptime -s` | Show uptime since specific date |

### Current Users: `who`, `w`

| Command | Task |
| --- | --- |
| `who` | Show logged-in users |
| `w` | Detailed user information with activities |
| `whoami` | Show current username |
| `last` | Show login history |

### Environment Variables: `env`

| Command | Task |
| --- | --- |
| `env` | Show all environment variables |
| `echo $HOME` | Show specific variable |
| `export PATH=$PATH:/new/path` | Set environment variable |
| `echo $PATH` | Show PATH variable |

### Date & Time: `date`, `timedatectl`

| Command | Task |
| --- | --- |
| `date` | Current date and time |
| `date MMddhhmmyyyy` | Set system time (as root) |
| `timedatectl` | Time zone information |
| `timedatectl set-timezone America/New_York` | Set timezone |

## File & Directory Operations

### List Files: `ls`

<!-- quick: ls -lah -->

| Command | Task |
| --- | --- |
| `ls` | List files in current directory |
| `ls -l` | Detailed listing with permissions |
| `ls -la` | Show hidden files |
| `ls -lh` | Human-readable file sizes |
| `ls -lt` | Sort by modification time |

### Navigate Directories: `cd`, `pwd`

| Command | Task |
| --- | --- |
| `cd` | Go to home directory |
| `cd /path/to/directory` | Go to specific directory |
| `cd ..` | Go up one level |
| `pwd` | Show current directory |
| `cd -` | Go to previous directory |

:::quiz linux-cd-pwd-1
Which command shows the current working directory?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

The `pwd` command (print working directory) displays the full path of the current directory you are in.
:::

### Create & Remove: `mkdir`, `rmdir`, `rm`

| Command | Task |
| --- | --- |
| `mkdir newdir` | Create directory |
| `mkdir -p path/to/nested/dir` | Create nested directories |
| `rmdir dirname` | Remove empty directory |
| `rm filename` | Remove file |
| `rm -rf dirname` | Remove directory recursively |

### View File Contents: `cat`, `less`, `head`, `tail`

| Command | Task |
| --- | --- |
| `cat filename` | Display entire file |
| `less filename` | View file with pagination |
| `head filename` | Show first 10 lines |
| `tail filename` | Show last 10 lines |
| `tail -f logfile` | Follow file changes in real-time |

### Copy & Move: `cp`, `mv`

| Command | Task |
| --- | --- |
| `cp source.txt destination.txt` | Copy file |
| `cp -r sourcedir/ destdir/` | Copy directory recursively |
| `mv oldname.txt newname.txt` | Move/rename file |
| `mv file.txt /path/to/destination/` | Move to different directory |
| `cp -p file.txt backup.txt` | Copy with preservation of attributes |

### Find Files: `find`, `locate`

<!-- quick: find . -name '*.log' -->

| Command | Task |
| --- | --- |
| `find /path -name "filename"` | Find by name |
| `find /path -mtime -7` | Find files modified in last 7 days |
| `find /path -type f -name "*.txt"` | Find by file type |
| `locate filename` | Locate files quickly (requires updatedb) |
| `find /path -name "*.log" -exec rm {} \;` | Find and execute command |

### File Permissions: `chmod`, `chown`

| Command | Task |
| --- | --- |
| `chmod 755 filename` | Change permissions (numeric) |
| `chmod +x script.sh` | Add execute permission |
| `chown user:group filename` | Change ownership |
| `chown -R user:group directory/` | Change ownership recursively |
| `ls -l filename` | View file permissions |

:::quiz linux-chmod-1
What does `chmod 755 filename` set for permissions?

- [ ] Read, write, execute for owner; read for group and others
- [ ] Read, write for owner; read, execute for group and others
- [x] Read, write, execute for owner; read, execute for group and others
- [ ] Read, write for owner; read for group and others

`chmod 755` sets: owner = 7 (rwx), group = 5 (r-x), others = 5 (r-x). This is a common permission set for executable files and directories.
:::

## Process Management

### Process Listing: `ps`

<!-- quick: ps aux -->

| Command | Task |
| --- | --- |
| `ps` | Show user processes |
| `ps aux` | Show all processes with details |
| `ps -ef --forest` | Show process tree |
| `ps -u username` | Show processes by user |

### Kill Processes: `kill`, `killall`

| Command | Task |
| --- | --- |
| `top` | Real-time process monitor |
| `kill 1234` | Kill process by PID |
| `kill -9 1234` | Force kill process |
| `killall processname` | Kill by process name |
| `kill -l` | List all signals |
| `kill -HUP 1234` | Send specific signal |

:::quiz linux-kill-1
What signal does `kill -9` send to a process?

- [ ] SIGTERM (terminate gracefully)
- [ ] SIGHUP (hang up)
- [ ] SIGINT (interrupt)
- [x] SIGKILL (force kill, cannot be ignored)

`kill -9` sends SIGKILL, which forcefully terminates a process immediately. This signal cannot be caught or ignored by the process, making it useful for killing unresponsive processes.
:::

### Background Jobs: `jobs`, `bg`, `fg`

| Command | Task |
| --- | --- |
| `jobs` | List active jobs |
| `bg %1` | Send job to background |
| `fg %1` | Bring job to foreground |
| `command &` | Run command in background |
| `nohup command &` | Detach from terminal |

### System Monitor: `htop`, `systemctl`

| Command | Task |
| --- | --- |
| `htop` | Enhanced process viewer (if installed) |
| `systemctl status servicename` | Check service status |
| `systemctl start servicename` | Start service |
| `systemctl enable servicename` | Enable service at boot |
| `journalctl -f` | View system logs |

## Network Operations

### Network Configuration: `ip`, `ifconfig`

| Command | Task |
| --- | --- |
| `ip addr show` | Show network interfaces |
| `ip route show` | Show routing table |
| `ip addr add 192.168.1.10/24 dev eth0` | Configure interface (temporary) |
| `ip link set eth0 up` | Bring interface up/down |
| `ifconfig` | Legacy interface configuration |

### Network Testing: `ping`, `traceroute`

| Command | Task |
| --- | --- |
| `ping google.com` | Test connectivity |
| `ping -c 4 192.168.1.1` | Ping with count limit |
| `traceroute google.com` | Trace route to destination |
| `mtr google.com` | MTR - network diagnostic tool |

:::quiz linux-ping-1
What does the `ping -c 4` command do?

- [ ] Ping with 4-second timeout
- [x] Send 4 ping packets and stop
- [ ] Ping 4 different hosts
- [ ] Wait 4 seconds between pings

The `-c` option specifies the count of packets to send. `ping -c 4` will send exactly 4 ICMP echo request packets and then stop, displaying the results.
:::

### Port & Connection Analysis: `netstat`, `ss`

| Command | Task |
| --- | --- |
| `netstat -tuln` | Show all connections |
| `netstat -tuln \| grep LISTEN` | Show listening ports |
| `ss -tuln` | Modern replacement for netstat |
| `netstat -tulnp` | Show processes using ports |
| `netstat -tuln \| grep :80` | Check specific port |

### File Transfer: `scp`, `rsync`

| Command | Task |
| --- | --- |
| `scp file.txt user@host:/path/` | Copy file to remote host |
| `scp user@host:/path/file.txt ./` | Copy from remote host |
| `rsync -avz localdir/ user@host:/remotedir/` | Synchronize directories |
| `rsync -avz --progress src/ dest/` | Rsync with progress |

## Text Processing & Search

### Text Search: `grep`

| Command | Task |
| --- | --- |
| `grep "pattern" filename` | Search for pattern in file |
| `grep -i "pattern" filename` | Case-insensitive search |
| `grep -r "pattern" /path/` | Recursive search in directories |
| `grep -n "pattern" filename` | Show line numbers |
| `grep -c "pattern" filename` | Count matching lines |

:::quiz linux-grep-1
Which `grep` option performs a case-insensitive search?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

The `-i` option makes grep case-insensitive, so it will match both uppercase and lowercase letters. For example, `grep -i "error" file.txt` will match "Error", "ERROR", and "error".
:::

### Text Manipulation: `sed`, `awk`

| Command | Task |
| --- | --- |
| `sed 's/old/new/g' filename` | Replace text in file |
| `sed '/pattern/d' filename` | Delete lines containing pattern |
| `awk '{print $1, $3}' filename` | Print specific fields |
| `awk '{sum += $1} END {print sum}' filename` | Sum values in column |

### Sort & Count: `sort`, `uniq`, `wc`

| Command | Task |
| --- | --- |
| `sort filename` | Sort file contents |
| `sort -n numbers.txt` | Sort numerically |
| `uniq filename` | Remove duplicate lines |
| `sort filename \| uniq` | Sort and remove duplicates |
| `wc filename` | Count lines, words, characters |
| `wc -l filename` | Count only lines |

### Cut & Paste: `cut`, `paste`

| Command | Task |
| --- | --- |
| `cut -d',' -f1 file.csv` | Extract first column |
| `cut -c1-10 filename` | Extract character range |
| `paste file1.txt file2.txt` | Combine files side by side |
| `cut -d':' -f1,3 /etc/passwd` | Use custom delimiter |

## Archive & Compression

### Create Archives: `tar`

| Command | Task |
| --- | --- |
| `tar -cf archive.tar files/` | Create tar archive |
| `tar -czf archive.tar.gz files/` | Create compressed archive |
| `tar -xf archive.tar` | Extract archive |
| `tar -xzf archive.tar.gz` | Extract compressed archive |
| `tar -tf archive.tar` | List archive contents |

### Compression: `gzip`, `zip`

| Command | Task |
| --- | --- |
| `gzip filename` | Compress file with gzip |
| `gunzip filename.gz` | Decompress gzip file |
| `zip archive.zip file1 file2` | Create zip archive |
| `unzip archive.zip` | Extract zip archive |
| `unzip -l archive.zip` | List zip contents |

### Advanced Archives: `tar` Options

| Command | Task |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | Create archive with compression |
| `tar -xzf archive.tar.gz -C /destination/` | Extract to specific directory |
| `tar -rf archive.tar newfile.txt` | Add files to existing archive |
| `tar -uf archive.tar files/` | Update archive with newer files |

### Disk Space: `du`

<!-- quick: df -h -->

| Command | Task |
| --- | --- |
| `du -h /path/` | Show directory sizes |
| `du -sh /path/` | Summary of total size |
| `du -h --max-depth=1 /path/` | Show sizes of all subdirectories |
| `du -h \| sort -hr \| head -10` | Largest directories first |

## System Monitoring & Performance

### Memory Usage: `free`, `vmstat`

<!-- quick: free -h -->

| Command | Task |
| --- | --- |
| `free -h` | Memory usage summary |
| `cat /proc/meminfo` | Detailed memory stats |
| `vmstat` | Virtual memory statistics |
| `vmstat 2` | Memory usage every 2 seconds |
| `swapon --show` | Show swap usage |

### Disk I/O: `iostat`, `iotop`

| Command | Task |
| --- | --- |
| `iostat` | I/O statistics (requires sysstat) |
| `iostat 2` | I/O stats every 2 seconds |
| `iotop` | Monitor disk I/O by process |
| `iostat -x /dev/sda` | Show I/O usage for specific device |

### System Load: `top`, `htop`

| Command | Task |
| --- | --- |
| `top` | Real-time process monitor |
| `htop` | Enhanced process viewer |
| `uptime` | Show load averages |
| `lscpu` | Show CPU information |
| `top -p PID` | Monitor specific process |

### Log Files: `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| Command | Task |
| --- | --- |
| `journalctl` | View system logs |
| `journalctl -f` | Follow logs in real-time |
| `journalctl -u servicename` | Show logs for specific service |
| `dmesg` | Kernel messages |
| `dmesg \| tail` | Last boot messages |

## User & Permission Management

### User Operations: `useradd`, `usermod`, `userdel`

| Command | Task |
| --- | --- |
| `useradd username` | Add new user |
| `useradd -m username` | Add user with home directory |
| `usermod -aG groupname username` | Modify user account |
| `userdel username` | Delete user account |
| `userdel -r username` | Delete user with home directory |

### Group Management: `groupadd`, `groups`

| Command | Task |
| --- | --- |
| `groupadd groupname` | Create new group |
| `groups username` | Show user's groups |
| `cat /etc/group` | Show all groups |
| `usermod -aG groupname username` | Add user to group |
| `usermod -g groupname username` | Change user's primary group |

### Switch Users: `su`, `sudo`

| Command | Task |
| --- | --- |
| `su -` | Switch to root user |
| `su - username` | Switch to specific user |
| `sudo command` | Execute command as root |
| `sudo -u username command` | Execute command as specific user |
| `visudo` | Edit sudoers file |

### Password Management: `passwd`, `chage`

| Command | Task |
| --- | --- |
| `passwd` | Change password |
| `passwd username` | Change another user's password (as root) |
| `chage -l username` | Show password aging info |
| `chage -M 90 username` | Set password expiry |
| `passwd -e username` | Force password change on next login |

## Package Management

### APT (Debian/Ubuntu): `apt`, `apt-get`

| Command | Task |
| --- | --- |
| `apt update` | Update package list |
| `apt upgrade` | Upgrade all packages |
| `apt install packagename` | Install package |
| `apt remove packagename` | Remove package |
| `apt search packagename` | Search for packages |
| `apt show packagename` | Show package information |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| Command | Task |
| --- | --- |
| `yum install packagename` | Install package |
| `yum update` | Update all packages |
| `yum remove packagename` | Remove package |
| `yum search packagename` | Search for packages |
| `yum list installed` | List installed packages |

### Snap Packages: `snap`

| Command | Task |
| --- | --- |
| `snap install packagename` | Install snap package |
| `snap list` | List installed snaps |
| `snap refresh` | Update snap packages |
| `snap remove packagename` | Remove snap package |
| `snap find packagename` | Search for snap packages |

### Flatpak Packages: `flatpak`

| Command | Task |
| --- | --- |
| `flatpak install packagename` | Install flatpak |
| `flatpak list` | List installed flatpaks |
| `flatpak update` | Update flatpak packages |
| `flatpak uninstall packagename` | Remove flatpak |
| `flatpak search packagename` | Search flatpak packages |

## Shell & Scripting

### Command History: `history`

| Command | Task |
| --- | --- |
| `history` | Show command history |
| `history 10` | Show last 10 commands |
| `!!` | Execute previous command |
| `!123` | Execute command by number |
| `Ctrl+R` | Search history interactively |

### Aliases & Functions: `alias`

| Command | Task |
| --- | --- |
| `alias ll='ls -la'` | Create alias |
| `alias` | Show all aliases |
| `unalias ll` | Remove alias |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | Make alias permanent (add to .bashrc) |

### Input/Output Redirection

| Command | Task |
| --- | --- |
| `command > output.txt` | Redirect output to file |
| `command >> output.txt` | Append output to file |
| `command &> output.txt` | Redirect both stdout and stderr |
| `command1 \| command2` | Pipe output to another command |

```bash
# Redirect output to file
command > output.txt
# Append output to file
command >> output.txt
# Redirect input from file
command < input.txt
# Redirect both stdout and stderr
command &> output.txt
# Pipe output to another command
command1 | command2
```

### Environment Setup: `.bashrc`, `.profile`

| Command | Task |
| --- | --- |
| `nano ~/.bashrc` | Edit bash configuration |
| `source ~/.bashrc` | Reload configuration |
| `export VARIABLE=value` | Set environment variable |
| `export PATH=$PATH:/new/path` | Add to PATH |
| `printenv` | Show environment variables |

## System Installation & Setup

### Distribution Options: Ubuntu, CentOS, Debian

| Command | Task |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Stable |
| `sha256sum linux.iso` | Verify ISO integrity |

### Boot & Installation: USB, Network

| Command | Task |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | Create bootable USB (Linux) |

```bash
# Create bootable USB (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# Create bootable USB (cross-platform)
# Use tools like Rufus, Etcher, or UNetbootin
# Network installation
# Configure PXE boot for network installs
```

### Initial Configuration: Users, Network, SSH

| Command | Task |
| --- | --- |
| `hostnamectl set-hostname newname` | Set hostname |

```bash
# Set hostname
hostnamectl set-hostname newname
# Configure static IP
# Edit /etc/netplan/ (Ubuntu) or /etc/network/interfaces
# Enable SSH service
systemctl enable ssh
systemctl start ssh
# Configure firewall
ufw enable
ufw allow ssh
```

## Security & Best Practices

### Firewall Configuration: `ufw`, `iptables`

| Command | Task |
| --- | --- |
| `ufw enable` | Enable UFW firewall |
| `ufw allow 22/tcp` | Allow specific port |
| `ufw allow ssh` | Allow service by name |
| `ufw deny 23` | Deny access |
| `ufw status verbose` | Show firewall status |
| `iptables -L` | Advanced rules with iptables |

### File Integrity: `checksums`

| Command | Task |
| --- | --- |
| `md5sum filename` | Generate MD5 checksum |
| `sha256sum filename` | Generate SHA256 checksum |
| `sha256sum -c checksums.txt` | Verify checksum |
| `sha256sum *.txt > checksums.txt` | Create checksum file |

### System Updates: Security Patches

| Command | Task |
| --- | --- |
| `apt update && apt upgrade` | Ubuntu security updates |
| `unattended-upgrades` | Automatic security updates |
| `yum update --security` | CentOS/RHEL updates |
| `apt list --upgradable` | List available updates |

### Log Monitoring: Security Events

| Command | Task |
| --- | --- |
| `tail -f /var/log/auth.log` | Monitor authentication logs |
| `grep "Failed password" /var/log/auth.log` | Check failed login attempts |
| `tail -f /var/log/syslog` | Monitor system logs |
| `last` | View login history |
| `journalctl -p err` | Check for suspicious activities |

## Troubleshooting & Recovery

### Boot Issues: GRUB Recovery

| Command | Task |
| --- | --- |
| `mount /dev/sda1 /mnt` | Mount root filesystem |
| `chroot /mnt` | Chroot into system |
| `grub-install /dev/sda` | Reinstall GRUB |
| `update-grub` | Update GRUB configuration |

```bash
# Boot from rescue mode
# Access GRUB menu during boot
# Mount root filesystem
mount /dev/sda1 /mnt
# Chroot into system
chroot /mnt
# Reinstall GRUB
grub-install /dev/sda
# Update GRUB configuration
update-grub
```

### File System Repair: `fsck`

| Command | Task |
| --- | --- |
| `fsck /dev/sda1` | Check file system |
| `fsck -f /dev/sda1` | Force file system check |
| `fsck -y /dev/sda1` | Automatic repair |
| `fsck -A` | Check all mounted filesystems |

### Service Issues: `systemctl`

| Command | Task |
| --- | --- |
| `systemctl status servicename` | Check service status |
| `journalctl -u servicename` | View service logs |
| `systemctl restart servicename` | Restart failed service |
| `systemctl enable servicename` | Enable service at boot |
| `systemctl --failed` | List failed services |

### Performance Issues: Resource Analysis

| Command | Task |
| --- | --- |
| `df -h` | Check disk space |
| `iotop` | Monitor I/O usage |
| `free -h` | Check memory usage |
| `top` | Identify CPU usage |
| `lsof` | List open files |

## Relevant Links

- [Bash Commands Cheat Sheet](./shell.md)
- [tmux Cheat Sheet](./tmux.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Vim Commands Cheat Sheet](./vim.md)
- [Docker Commands Cheat Sheet](./docker.md)
- [Kubernetes Commands Cheat Sheet](./kubernetes.md)
- [Git Commands Cheat Sheet](./git.md)
- [Ansible Cheat Sheet](./ansible.md)
- [DevOps Cheat Sheet](./devops.md)
- [Cybersecurity Cheat Sheet](./cybersecurity.md)
- [OpenSSL Cheat Sheet](./openssl.md)
