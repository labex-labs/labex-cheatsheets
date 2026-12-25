---
reference: commands
title: "Ubuntu Commands Cheat Sheet | LabEx"
description: "Check your Ubuntu release, preview APT upgrades, manage Snap packages and troubleshoot systemd, Netplan, SSH and UFW from the terminal."
pdfUrl: '/cheatsheets/pdf/ubuntu-cheatsheet.pdf'
---

# Ubuntu Commands Cheat Sheet

> [Linux Commands Cheat Sheet](https://linux-commands.labex.io/)
>
> Check your Ubuntu release, preview APT upgrades, manage Snap packages and troubleshoot systemd, Netplan, SSH and UFW from the terminal.

## Ubuntu release and upgrades

<!-- anchors: system-information-status system-installation-setup distribution-options-ubuntu-centos-debian -->

### Release and kernel

<!-- quick[Ubuntu version]: cat /etc/os-release -->

<!-- anchors: system-information-uname hardware-information-lscpu-lsblk system-uptime-uptime date-time-date-timedatectl -->

| Command | Task |
| --- | --- |
| `cat /etc/os-release` | Ubuntu version and codename |
| `uname -a` | Running kernel and architecture |
| `dpkg --print-architecture` | Native package architecture |
| `uptime -s` | Last boot time |

### Before a release upgrade

<!-- anchors: system-updates-security-patches -->

| Command | Task |
| --- | --- |
| `sudo apt update` | Refresh the package index |
| `apt list --upgradable` | List available package updates |
| `sudo apt -s full-upgrade` | Preview changes, including removals |
| `sudo apt full-upgrade` | Review removals before confirming |
| `sudo do-release-upgrade -c` | Check for a new Ubuntu release |
| `sudo do-release-upgrade` | Start after updates and a backup |

:::quiz ubuntu-release-1
Which command checks for a new Ubuntu release without starting the upgrade?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

The -c option only checks for a release. APT lists package updates within your release.
:::

## Packages and repositories

<!-- anchors: package-management yumdnf-rhelfedora-yum-dnf -->

### APT: versions and sources

<!-- quick[APT candidate version]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Command | Task |
| --- | --- |
| `apt-cache policy curl` | Installed version and candidate |
| `apt show curl` | Dependencies and description |
| `sudo apt install curl` | Install or update curl |
| `apt-mark showhold` | List packages on hold |
| `ls /etc/apt/sources.list.d/` | Find .sources and .list files |

### Find files with dpkg

| Command | Task |
| --- | --- |
| `dpkg -S /usr/bin/apt` | Which package owns this path? |
| `dpkg -L coreutils` | List files from coreutils |
| `dpkg -s openssh-server` | Check local installation status |

### Snap packages

<!-- quick[Pending Snap updates]: snap refresh --list -->

<!-- anchors: snap-packages-snap flatpak-packages-flatpak -->

| Command | Task |
| --- | --- |
| `snap list` | Installed snaps and channels |
| `snap refresh --list` | Preview Snap updates |
| `sudo snap refresh firefox` | Update the Firefox snap |
| `snap changes` | Review recent transactions |

:::quiz ubuntu-dpkg-1
Which command identifies the installed package that provides a file?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

Use -S to search by path and -L to list files by package.
:::

## Users, sudo and SSH

<!-- anchors: user-permission-management initial-configuration-users-network-ssh -->

### Accounts and privileges

<!-- anchors: current-users-who-w user-operations-useradd-usermod-userdel group-management-groupadd-groups switch-users-su-sudo password-management-passwd-chage -->

| Command | Task |
| --- | --- |
| `id` | Current UID and groups |
| `getent group sudo` | Read the sudo group entry |
| `sudo -l` | List your allowed commands |
| `sudo adduser devuser` | Create an account named devuser |

### SSH keys and file permissions

<!-- anchors: file-directory-operations list-files-ls navigate-directories-cd-pwd create-remove-mkdir-rmdir-rm view-file-contents-cat-less-head-tail copy-move-cp-mv find-files-find-locate file-permissions-chmod-chown file-transfer-scp-rsync shell-scripting command-history-history aliases-functions-alias inputoutput-redirection environment-setup-bashrc-profile environment-variables-env -->

| Command | Task |
| --- | --- |
| `pwd` | Check your working directory |
| `ls -ld ~/.ssh` | Check owner and permissions |
| `chmod 700 ~/.ssh` | Restrict the directory to its owner |
| `chmod 600 ~/.ssh/authorized_keys` | Owner may read and write |

:::quiz linux-cd-pwd-1
Which command shows the current working directory?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

The `pwd` command (print working directory) displays the full path of the current directory you are in.
:::

:::quiz linux-chmod-1
What does `chmod 755 filename` set for permissions?

- [ ] Read, write, execute for owner; read for group and others
- [ ] Read, write for owner; read, execute for group and others
- [x] Read, write, execute for owner; read, execute for group and others
- [ ] Read, write for owner; read for group and others

`chmod 755` sets: owner = 7 (rwx), group = 5 (r-x), others = 5 (r-x). This is a common permission set for executable files and directories.
:::

### Validate OpenSSH before reloading

| Command | Task |
| --- | --- |
| `sudo sshd -t` | Check syntax and host keys |
| `sudo sshd -T` | Show effective server settings |
| `sudo sshd -t && sudo systemctl reload ssh` | Keep this session open and test a second login |

## Services and processes

<!-- anchors: process-management system-monitor-htop-systemctl service-issues-systemctl -->

### systemd: failed units

<!-- quick[Failed units]: systemctl --failed -->

| Command | Task |
| --- | --- |
| `systemctl --failed` | List failed units |
| `systemctl status cron` | Status and recent messages |
| `systemctl is-enabled cron` | Is startup enabled? |
| `systemctl cat cron` | Read the unit and overrides |

### Apply service changes

| Command | Task |
| --- | --- |
| `sudo systemctl daemon-reload` | Reread edited unit files |
| `sudo systemctl restart cron` | Restart the scheduler now |
| `sudo systemctl enable --now cron` | Start now and enable at boot |
| `systemctl list-timers --all` | Check scheduled APT runs |

### Inspect a process

<!-- anchors: process-listing-ps kill-processes-kill-killall background-jobs-jobs-bg-fg system-load-top-htop -->

| Command | Task |
| --- | --- |
| `pgrep -a -x cron` | Find cron by exact name |
| `ps -C cron -o pid,user,etime,cmd` | Check the owner and elapsed time |
| `kill -l 9` | Identify signal 9 without sending it |

:::quiz linux-kill-1
What signal does `kill -9` send to a process?

- [ ] SIGTERM (terminate gracefully)
- [ ] SIGHUP (hang up)
- [ ] SIGINT (interrupt)
- [x] SIGKILL (force kill, cannot be ignored)

`kill -9` sends SIGKILL, which forcefully terminates a process immediately. This signal cannot be caught or ignored by the process, making it useful for killing unresponsive processes.
:::

## Netplan, IP and DNS

<!-- anchors: network-operations -->

### Netplan configuration

<!-- anchors: network-configuration-ip-ifconfig -->

| Command | Task |
| --- | --- |
| `ls /etc/netplan/` | Find local YAML files |
| `sudo netplan get ethernets` | Read merged Ethernet settings |
| `sudo netplan generate` | Generate backend files without applying |
| `sudo netplan try --timeout 120` | From the console, check connectivity before confirming within 120 s |

### Routes and DNS resolution

<!-- quick[IP addresses]: ip -br addr -->

<!-- anchors: network-testing-ping-traceroute -->

| Command | Task |
| --- | --- |
| `ip -br addr` | Addresses by interface |
| `ip route show default` | Default IPv4 gateway or route |
| `resolvectl status` | DNS servers by interface |
| `resolvectl query ubuntu.com` | Test name resolution |
| `ping -c 4 127.0.0.1` | Check local loopback only |

:::quiz linux-ping-1
What does the `ping -c 4` command do?

- [ ] Ping with 4-second timeout
- [x] Send 4 ping packets and stop
- [ ] Ping 4 different hosts
- [ ] Wait 4 seconds between pings

The `-c` option specifies the count of packets to send. `ping -c 4` will send exactly 4 ICMP echo request packets and then stop, displaying the results.
:::

## UFW firewall

<!-- anchors: security-best-practices firewall-configuration-ufw-iptables -->

### Check ports and rules

<!-- quick[UFW status]: sudo ufw status verbose -->

<!-- anchors: port-connection-analysis-netstat-ss -->

| Command | Task |
| --- | --- |
| `sudo ss -lntp` | Listening TCP sockets and processes |
| `sudo ufw status verbose` | Status and default policies if active |
| `sudo ufw status numbered` | Show rule numbers when active |

### Preview before allowing SSH

| Command | Task |
| --- | --- |
| `sudo ufw app info OpenSSH` | Check the installed profile’s port |
| `sudo ufw --dry-run allow OpenSSH` | Preview only. Match your actual SSH port |
| `sudo ufw show added` | Review saved rules even when inactive |

:::quiz ubuntu-ufw-1
Which option previews a UFW change without applying it?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

A dry run prints the proposed changes and leaves the firewall unchanged.
:::

## Logs and recovery

<!-- anchors: text-processing-search log-files-journalctl-dmesg log-monitoring-security-events -->

### Boot and SSH logs

<!-- quick[Errors since boot]: sudo journalctl -b -p err -->

<!-- anchors: boot-installation-usb-network boot-issues-grub-recovery -->

| Command | Task |
| --- | --- |
| `sudo journalctl -b -p err` | Errors or higher since boot |
| `sudo journalctl --list-boots` | List retained boots |
| `sudo journalctl -b -1 -e` | End of previous boot log, if retained |
| `sudo journalctl -u ssh -n 50 --no-pager` | Last 50 SSH service messages |

### APT history and repair

<!-- anchors: text-search-grep text-manipulation-sed-awk sort-count-sort-uniq-wc cut-paste-cut-paste -->

| Command | Task |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Find upgrades in the current log |
| `sudo dpkg --audit` | Find incomplete installations |
| `sudo dpkg --configure -a` | Resume pending configuration once APT is idle |
| `sudo apt-get -s --fix-broken install` | Simulate dependency repair first |

:::quiz linux-grep-1
Which `grep` option performs a case-insensitive search?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

The `-i` option makes grep case-insensitive, so it will match both uppercase and lowercase letters. For example, `grep -i "error" file.txt` will match "Error", "ERROR", and "error".
:::

## Storage and memory

<!-- anchors: system-monitoring-performance troubleshooting-recovery performance-issues-resource-analysis -->

### Low space or memory

<!-- quick[Free disk space]: df -h / /boot -->

<!-- anchors: disk-space-du memory-usage-free-vmstat disk-io-iostat-iotop file-system-repair-fsck -->

| Command | Task |
| --- | --- |
| `df -h / /boot` | Free space before kernel updates |
| `df -i /` | Check for exhausted inodes |
| `sudo du -xhd1 /var` | Compare directories on this filesystem |
| `sudo journalctl --disk-usage` | Space used by the journal |
| `free -h` | Check available RAM and swap |

### Back up APT settings

<!-- anchors: archive-compression create-archives-tar compression-gzip-zip advanced-archives-tar-options file-integrity-checksums -->

| Command | Task |
| --- | --- |
| `umask 077` | Limit new files in this shell to the owner |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Save privately. Use a fresh filename |
| `tar -tzf apt.tgz` | Inspect without extracting |

## Relevant Links

- [Bash Commands Cheat Sheet](./shell.md)
- [tmux Cheat Sheet](./tmux.md)
- [Vim Commands Cheat Sheet](./vim.md)
- [Docker Commands Cheat Sheet](./docker.md)
- [Ansible Cheat Sheet](./ansible.md)
- [DevOps Cheat Sheet](./devops.md)
