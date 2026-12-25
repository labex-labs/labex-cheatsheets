---
reference: commands
title: 'Red Hat Enterprise Linux Cheat Sheet | LabEx'
description: 'Identify the RHEL release, look up a package with dnf and check a systemd service or the error log for the current boot.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Red Hat Enterprise Linux Cheat Sheet

> [Learn Red Hat Enterprise Linux with Hands-On Labs](https://labex.io/learn/rhel)
>
> Learn Red Hat Enterprise Linux through hands-on labs and real-world scenarios. LabEx provides comprehensive RHEL courses covering essential system administration, package management, service management, network configuration, storage management, and security. Master enterprise Linux operations and system management techniques.

## System Information & Monitoring

### System Version: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Command | Task |
| --- | --- |
| `cat /etc/redhat-release` | Show RHEL version |
| `cat /etc/os-release` | Alternative method |
| `uname -r` | Show kernel version |
| `uname -m` | Show system architecture |

### System Performance: `top` / `htop`

| Command | Task |
| --- | --- |
| `top` | Real-time process monitor |
| `htop` | Enhanced process viewer (if installed) |
| `pstree` | Show process tree |
| `ps aux` | Show all processes |

### Memory Information: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Command | Task |
| --- | --- |
| `free -h` | Show memory usage in human-readable format |
| `cat /proc/meminfo` | Show detailed memory information |
| `swapon --show` | Show swap usage |

### Disk Usage: `df` / `du`

<!-- quick: df -h -->

| Command | Task |
| --- | --- |
| `df -h` | Show filesystem usage |
| `du -sh /var/log/*` | Show directory sizes |
| `du -h --max-depth=1 / \| sort -hr` | Show largest directories |

### System Uptime: `uptime` / `who`

| Command | Task |
| --- | --- |
| `uptime` | Show system uptime and load |
| `who` | Show logged-in users |
| `whoami` | Show current user |
| `last` | Show last logins |

### Hardware Information: `lscpu` / `lsblk`

| Command | Task |
| --- | --- |
| `lscpu` | Show CPU information |
| `lsblk` | Show block devices |
| `lspci` | Show PCI devices |
| `lsusb` | Show USB devices |

## Package Management

### Package Installation: `dnf install` / `yum install`

| Command | Task |
| --- | --- |
| `sudo dnf install package-name` | Install a package (RHEL 8+) |
| `sudo yum install package-name` | Install a package (RHEL 7) |
| `sudo rpm -i package.rpm` | Install local RPM file |

```bash
# Install a package (RHEL 8+)
sudo dnf install package-name
# Install a package (RHEL 7)
sudo yum install package-name
# Install local RPM file
sudo rpm -i package.rpm
# Install from specific repository
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
What is the difference between `dnf` and `yum` in RHEL?

- [x] dnf is the newer package manager for RHEL 8+, yum is used in RHEL 7
- [ ] dnf is for development packages, yum is for production
- [ ] There is no difference, they are the same
- [ ] dnf is deprecated, yum should always be used

DNF (Dandified YUM) is the next-generation version of YUM and is the default package manager in RHEL 8 and later. YUM is still used in RHEL 7. DNF provides better performance and dependency resolution.
:::

### Package Updates: `dnf update` / `yum update`

| Command | Task |
| --- | --- |
| `sudo dnf update` | Update all packages |
| `sudo dnf update package-name` | Update specific package |
| `dnf check-update` | Check for available updates |
| `sudo dnf update --security` | Update security patches only |

### Package Information: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Command | Task |
| --- | --- |
| `dnf info package-name` | Show package information |
| `rpm -qa` | List installed packages |
| `dnf search keyword` | Search for packages |
| `dnf deplist package-name` | Show package dependencies |

## File & Directory Operations

### Navigation: `cd` / `pwd` / `ls`

| Command | Task |
| --- | --- |
| `cd /path/to/directory` | Change directory |
| `pwd` | Show current directory |
| `ls -la` | List files and directories |
| `ls -lh` | List with file sizes |
| `ls -a` | Show hidden files |

### File Operations: `cp` / `mv` / `rm`

| Command | Task |
| --- | --- |
| `cp source.txt destination.txt` | Copy file |
| `cp -r /source/dir/ /dest/dir/` | Copy directory recursively |
| `mv oldname.txt newname.txt` | Move/rename file |
| `rm filename.txt` | Remove file |
| `rm -rf directory/` | Remove directory recursively |

:::quiz rhel-file-ops-1
What does `cp -r` do?

- [ ] Copies files only
- [x] Copies directories recursively, including all subdirectories and files
- [ ] Removes files
- [ ] Renames files

The `-r` flag (recursive) allows `cp` to copy directories and their contents, including all subdirectories and files within them. Without `-r`, `cp` cannot copy directories.
:::

### File Content: `cat` / `less` / `head` / `tail`

| Command | Task |
| --- | --- |
| `cat filename.txt` | Display file content |
| `less filename.txt` | View file page by page |
| `head filename.txt` | Show first 10 lines |
| `tail filename.txt` | Show last 10 lines |
| `tail -f /var/log/messages` | Follow log file in real-time |

:::quiz rhel-tail-1
What does `tail -f /var/log/messages` do?

- [ ] Shows only the first 10 lines
- [ ] Deletes the log file
- [x] Displays the last 10 lines and follows new entries in real-time
- [ ] Archives the log file

The `-f` flag makes `tail` follow the file, displaying new log entries as they are written. This is essential for real-time log monitoring and troubleshooting.
:::

### File Permissions: `chmod` / `chown` / `chgrp`

| Command | Task |
| --- | --- |
| `chmod 755 script.sh` | Change file permissions |
| `sudo chown user:group filename.txt` | Change file ownership |
| `sudo chgrp newgroup filename.txt` | Change group ownership |
| `sudo chmod -R 644 /path/to/directory/` | Recursive permission change |

### File Search: `find` / `locate` / `grep`

| Command | Task |
| --- | --- |
| `find /path -name "*.txt"` | Find files by name |
| `find /path -size +100M` | Find files by size |
| `grep "pattern" filename.txt` | Search text in files |
| `grep -r "pattern" /path/to/directory/` | Recursive text search |

### Archive & Compression: `tar` / `gzip`

| Command | Task |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Create tar archive |
| `tar -xzf archive.tar.gz` | Extract tar archive |
| `zip -r archive.zip /path/to/directory/` | Create zip archive |
| `unzip archive.zip` | Extract zip archive |

## Service Management

### Service Control: `systemctl`

| Command | Task |
| --- | --- |
| `sudo systemctl start service-name` | Start a service |
| `sudo systemctl stop service-name` | Stop a service |
| `sudo systemctl restart service-name` | Restart a service |
| `systemctl status service-name` | Check service status |
| `sudo systemctl enable service-name` | Enable service at boot |
| `sudo systemctl disable service-name` | Disable service at boot |

### Service Information: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Command | Task |
| --- | --- |
| `systemctl list-units --type=service` | List all active services |
| `systemctl list-unit-files --type=service --state=enabled` | List all enabled services |
| `systemctl list-dependencies service-name` | Show service dependencies |

### System Logs: `journalctl`

<!-- quick: journalctl -b -p err -->

| Command | Task |
| --- | --- |
| `journalctl` | View all logs |
| `journalctl -u service-name` | View logs for specific service |
| `journalctl -f` | Follow logs in real-time |
| `journalctl -b` | View logs from last boot |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | View logs by time range |

### Process Management: `ps` / `kill` / `killall`

| Command | Task |
| --- | --- |
| `ps aux` | Show running processes |
| `kill 1234` | Kill process by PID |
| `killall process-name` | Kill process by name |
| `kill -9 1234` | Force kill process |
| `pstree` | Show process hierarchy |

## User & Group Management

### User Management: `useradd` / `usermod` / `userdel`

| Command | Task |
| --- | --- |
| `sudo useradd -m username` | Add new user |
| `sudo passwd username` | Set user password |
| `sudo userdel -r username` | Delete user account |
| `sudo usermod -L username` | Lock user account |

```bash
# Add new user
sudo useradd -m username
# Set user password
sudo passwd username
# Modify user account
sudo usermod -aG groupname
username
# Delete user account
sudo userdel -r username
# Lock user account
sudo usermod -L username
```

### Group Management: `groupadd` / `groupmod` / `groupdel`

| Command | Task |
| --- | --- |
| `sudo groupadd groupname` | Add new group |
| `sudo groupdel groupname` | Delete group |
| `groups username` | List user groups |

```bash
# Add new group
sudo groupadd groupname
# Add user to group
sudo usermod -aG groupname
username
# Remove user from group
sudo gpasswd -d username
groupname
# Delete group
sudo groupdel groupname
# List user groups
groups username
```

### Access Control: `su` / `sudo`

| Command | Task |
| --- | --- |
| `su -` | Switch to root user |
| `su - username` | Switch to specific user |
| `sudo command` | Execute command as root |
| `sudo visudo` | Edit sudoers file |
| `sudo -l` | Check sudo permissions |

## Network Configuration

### Network Information: `ip` / `nmcli`

| Command | Task |
| --- | --- |
| `ip addr show` | Show network interfaces |
| `ip route show` | Show routing table |
| `nmcli connection show` | Show network manager connections |
| `nmcli device status` | Show interface status |

### Network Configuration: `nmtui` / `nmcli`

| Command | Task |
| --- | --- |
| `sudo nmtui` | Text-based network configuration |
| `sudo nmcli connection up "eth0"` | Activate connection |

```bash
# Text-based network configuration
sudo nmtui
# Add new connection
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Modify connection
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Activate connection
sudo nmcli connection up "eth0"
```

### Network Testing: `ping` / `curl` / `wget`

| Command | Task |
| --- | --- |
| `ping google.com` | Test connectivity |
| `telnet hostname 80` | Test specific port |
| `wget http://example.com/file.txt` | Download file |
| `curl -I http://example.com` | Test HTTP requests |

### Firewall Management: `firewall-cmd`

| Command | Task |
| --- | --- |
| `sudo firewall-cmd --state` | Show firewall status |
| `sudo firewall-cmd --get-active-zones` | List active zones |
| `sudo firewall-cmd --permanent --add-service=http` | Add service to firewall |
| `sudo firewall-cmd --reload` | Reload firewall rules |

## Storage Management

### Disk Management: `fdisk` / `parted`

| Command | Task |
| --- | --- |
| `sudo fdisk -l` | List disk partitions |
| `sudo fdisk /dev/sda` | Interactive partition editor |
| `sudo parted /dev/sda mklabel gpt` | Create partition table |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Create new partition |

### Filesystem Management: `mkfs` / `mount`

| Command | Task |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Create ext4 filesystem |
| `sudo mount /dev/sda1 /mnt/data` | Mount filesystem |
| `sudo umount /mnt/data` | Unmount filesystem |
| `sudo fsck /dev/sda1` | Check filesystem |

### LVM Management: `pvcreate` / `vgcreate` / `lvcreate`

| Command | Task |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Create physical volume |
| `sudo vgcreate vg_data /dev/sdb` | Create volume group |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Create logical volume |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Extend logical volume |

### Mount Configuration: `/etc/fstab`

| Command | Task |
| --- | --- |
| `sudo vi /etc/fstab` | Edit fstab file |
| `sudo mount -a` | Test fstab entries |
| `mount \| column -t` | Show mounted filesystems |

## Security & SELinux

### SELinux Management: `getenforce` / `setenforce`

| Command | Task |
| --- | --- |
| `getenforce` | Check SELinux status |
| `sudo setenforce 0` | Set SELinux to permissive |
| `sudo setenforce 1` | Set SELinux to enforcing |
| `ls -Z filename` | Check SELinux context |
| `sudo chcon -t httpd_exec_t /path/to/file` | Change SELinux context |

### SELinux Tools: `sealert` / `ausearch`

| Command | Task |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | Check SELinux alerts |
| `sudo ausearch -m avc -ts recent` | Search audit logs |

```bash
# Check SELinux alerts
sudo sealert -a /var/log/audit/audit.log
# Search audit logs
sudo ausearch -m avc -ts recent
# Generate SELinux policy
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### SSH Configuration: `/etc/ssh/sshd_config`

| Command | Task |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | Edit SSH configuration |
| `sudo systemctl restart sshd` | Restart SSH service |
| `ssh user@hostname` | Test SSH connection |
| `ssh-copy-id user@hostname` | Copy SSH key |

### System Updates: `dnf update`

| Command | Task |
| --- | --- |
| `sudo dnf update` | Update all packages |
| `sudo dnf update --security` | Update security patches only |
| `dnf check-update --security` | Check for available updates |
| `sudo systemctl enable dnf-automatic.timer` | Enable automatic updates |

## Performance Monitoring

### System Monitoring: `iostat` / `vmstat`

| Command | Task |
| --- | --- |
| `iostat -x 1` | Show I/O statistics |
| `vmstat 1` | Show virtual memory statistics |
| `ss -tuln` | Show network statistics |
| `iotop` | Show disk I/O |

### Resource Usage: `sar` / `top`

| Command | Task |
| --- | --- |
| `sar -u 1 3` | System activity report |
| `sar -r` | Memory usage report |
| `sar -n DEV` | Network activity report |
| `uptime` | Load average monitoring |

### Process Analysis: `strace` / `lsof`

| Command | Task |
| --- | --- |
| `strace -p 1234` | Trace system calls |
| `lsof` | List open files |
| `lsof -p 1234` | Show files opened by process |
| `lsof -i` | Show network connections |

### Performance Tuning: `tuned`

| Command | Task |
| --- | --- |
| `tuned-adm list` | List available profiles |
| `tuned-adm active` | Show active profile |
| `sudo tuned-adm profile throughput-performance` | Set performance profile |
| `sudo tuned-adm profile_mode` | Create custom profile |

## RHEL Installation & Setup

### System Registration: `subscription-manager`

| Command | Task |
| --- | --- |
| `subscription-manager status` | Register system with Red Hat Customer Portal. |

```bash
# Register system
sudo subscription-manager
register --username
your_username
# Auto-attach subscriptions
sudo subscription-manager
attach --auto
# List available subscriptions
subscription-manager list --
available
# Show system status
subscription-manager status
```

### Repository Management: `dnf config-manager`

| Command | Task |
| --- | --- |
| `dnf repolist` | Manage software repositories. |

```bash
# List enabled repositories
dnf repolist
# Enable repository
sudo dnf config-manager --
enable repository-name
# Disable repository
sudo dnf config-manager --
disable repository-name
# Add new repository
sudo dnf config-manager --add-
repo https://example.com/repo
```

### System Configuration: `hostnamectl` / `timedatectl`

| Command | Task |
| --- | --- |
| `hostnamectl` | Show system information |
| `timedatectl` | Show time settings |

```bash
# Set hostname
sudo hostnamectl set-hostname
new-hostname
# Show system information
hostnamectl
# Set timezone
sudo timedatectl set-timezone
America/New_York
# Show time settings
timedatectl
```

## Troubleshooting & Diagnostics

### System Logs: `/var/log/`

| Command | Task |
| --- | --- |
| `sudo tail -f /var/log/messages` | View system messages |
| `sudo tail -f /var/log/secure` | View authentication logs |
| `sudo journalctl -b` | View boot logs |
| `dmesg \| tail` | View kernel messages |

### Hardware Diagnostics: `dmidecode` / `lshw`

| Command | Task |
| --- | --- |
| `sudo dmidecode -t system` | Show hardware information |
| `sudo lshw -short` | List hardware components |
| `sudo dmidecode -t memory` | Check memory information |
| `lscpu` | Show CPU information |

### Network Troubleshooting: `netstat` / `ss`

| Command | Task |
| --- | --- |
| `ss -tuln` | Show network connections |
| `ip route show` | Show routing table |
| `nslookup google.com` | Test DNS resolution |
| `traceroute google.com` | Trace network path |

### Recovery & Rescue: `systemctl rescue`

| Command | Task |
| --- | --- |
| `sudo systemctl rescue` | Enter rescue mode |
| `sudo systemctl emergency` | Enter emergency mode |
| `sudo systemctl reset-failed` | Reset failed services |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Reconfigure boot loader |

## Automation & Scripting

### Cron Jobs: `crontab`

| Command | Task |
| --- | --- |
| `crontab -e` | Edit user crontab |
| `crontab -l` | List user crontab |
| `crontab -r` | Remove user crontab |
| `0 2 * * * /path/to/script.sh` | Example: Run script daily at 2 AM |

### Shell Scripting: `bash`

| Command | Task |
| --- | --- |
| `bash -n script.sh` | Create and execute shell scripts for automation. |

```bash
#!/bin/bash
# Simple backup script
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup completed: backup_$DATE.tar.gz"
```

### Environment Variables: `export` / `env`

| Command | Task |
| --- | --- |
| `export MY_VAR="value"` | Set environment variable |
| `env` | Show all environment variables |
| `echo $PATH` | Show specific variable |
| `export PATH=$PATH:/new/directory` | Add to PATH |

### System Automation: `systemd timers`

| Command | Task |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Create timer unit file |
| `systemctl list-timers` | List active timers |

```bash
# Create timer unit file
sudo vi /etc/systemd/system/backup.timer
# Enable and start timer
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# List active timers
systemctl list-timers
```

## Relevant Links

- [Linux Commands Cheat Sheet](https://linux-commands.labex.io/)
- [Shell Cheat Sheet](./shell.md)
- [Git Cheat Sheet](./git.md)
- [Docker Cheat Sheet](./docker.md)
- [Kubernetes Cheat Sheet](./kubernetes.md)
- [Ansible Cheat Sheet](./ansible.md)
- [DevOps Cheat Sheet](./devops.md)
- [Cybersecurity Cheat Sheet](./cybersecurity.md)
