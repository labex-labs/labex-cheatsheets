---
reference: commands
title: 'Bash Commands Cheat Sheet | LabEx'
description: 'Navigate directories, find files by name and search their contents. Combine Bash commands with pipes and redirection.'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Bash Commands Cheat Sheet

> [Practice Bash Commands with Hands-On Labs](https://labex.io/learn/shell)
>
> Use this Bash commands cheat sheet as a quick reference for shell work: files and directories, navigation, permissions, search, text processing, pipes, redirection, process management, history, aliases, variables, loops, functions, and automation scripts.

## File & Directory Operations

### List Files: `ls`

<!-- quick: ls -la -->

| Command | Task |
| --- | --- |
| `ls` | List files in current directory |
| `ls -l` | List with detailed information |
| `ls -a` | Show hidden files |
| `ls -lh` | List with human-readable file sizes |
| `ls -lt` | Sort by modification time |

### Create Files: `touch`

| Command | Task |
| --- | --- |
| `touch newfile.txt` | Create a new file |
| `touch file1.txt file2.txt file3.txt` | Create multiple files |
| `touch existing_file.txt` | Update timestamp of existing file |

### Create Directories: `mkdir`

| Command | Task |
| --- | --- |
| `mkdir my_directory` | Create a directory |
| `mkdir -p parent/child/grandchild` | Create nested directories |
| `mkdir dir1 dir2 dir3` | Create multiple directories |

### Copy Files: `cp`

| Command | Task |
| --- | --- |
| `cp source.txt destination.txt` | Copy a file |
| `cp -r source_dir dest_dir` | Copy directory recursively |
| `cp -i file1.txt file2.txt` | Copy with confirmation prompt |
| `cp -p original.txt copy.txt` | Preserve file attributes |

### Move/Rename: `mv`

| Command | Task |
| --- | --- |
| `mv oldname.txt newname.txt` | Rename a file |
| `mv file.txt /path/to/directory/` | Move file to directory |
| `mv file1 file2 file3 target_directory/` | Move multiple files |

### Delete Files: `rm`

| Command | Task |
| --- | --- |
| `rm file.txt` | Delete a file |
| `rm -r directory/` | Delete directory and contents |
| `rm -f file.txt` | Force delete without confirmation |
| `rm -i *.txt` | Interactive deletion (confirm each) |

## Navigation & Path Management

### Current Directory: `pwd`

<!-- quick: pwd -->

| Command | Task |
| --- | --- |
| `pwd` | Print the current working directory path. |

```bash
# Show current directory
pwd
# Example output:
/home/user/documents
```

### Change Directory: `cd`

<!-- quick: cd - -->

| Command | Task |
| --- | --- |
| `cd ~` | Go to home directory |
| `cd ..` | Go to parent directory |
| `cd -` | Go to previous directory |
| `cd /path/to/directory` | Go to specific directory |

:::quiz shell-cd-1
What does `cd ~` do?

- [x] Changes to the home directory
- [ ] Changes to the root directory
- [ ] Changes to the parent directory
- [ ] Creates a new directory

The `~` symbol is a shortcut for the home directory. `cd ~` navigates to your home directory, which is equivalent to `cd $HOME` or `cd /home/username`.
:::

### Directory Tree: `tree`

| Command | Task |
| --- | --- |
| `tree` | Show directory tree |
| `tree -L 2` | Limit depth to 2 levels |
| `tree -d` | Show only directories |

## Text Processing & Search

### View Files: `cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| Command | Task |
| --- | --- |
| `cat file.txt` | Display entire file |
| `less file.txt` | View file page by page |
| `head file.txt` | Show first 10 lines |
| `tail file.txt` | Show last 10 lines |
| `tail -n 20 file.txt` | Show last 20 lines |
| `tail -f logfile.txt` | Follow file changes (useful for logs) |

### Search in Files: `grep`

<!-- quick: grep -n 'TODO' README.md -->

| Command | Task |
| --- | --- |
| `grep "pattern" file.txt` | Search for pattern in file |
| `grep -i "pattern" file.txt` | Case-insensitive search |
| `grep -r "pattern" directory/` | Search recursively in directories |
| `grep -n "pattern" file.txt` | Show line numbers |
| `grep -c "pattern" file.txt` | Count matching lines |

:::quiz shell-grep-1
What does `grep -r "pattern" directory/` do?

- [ ] Searches only in the current file
- [x] Searches recursively through all files in the directory
- [ ] Replaces the pattern in files
- [ ] Deletes files containing the pattern

The `-r` flag makes grep search recursively through all files and subdirectories. This is useful for finding text patterns across an entire directory tree.
:::

### Find Files: `find`

<!-- quick: find . -type f -name '*.sh' -->

| Command | Task |
| --- | --- |
| `find . -name "*.txt"` | Find files by name |
| `find . -type f -name "config*"` | Find files by type |
| `find . -type d -name "backup"` | Find directories |
| `find . -mtime -7` | Find files modified in last 7 days |
| `find . -name "*.log" -delete` | Find and execute command |

### Text Manipulation: `sed` / `awk` / `sort`

| Command | Task |
| --- | --- |
| `sed 's/old/new/g' file.txt` | Replace text in file |
| `awk '{print $1, $3}' file.txt` | Extract specific columns |
| `sort file.txt` | Sort file contents |
| `sort file.txt \| uniq` | Remove duplicate lines |
| `cat file.txt \| tr ' ' '\n' \| sort \| uniq -c` | Count word frequency |

## File Permissions & Ownership

### View Permissions: `ls -l`

| Command | Task |
| --- | --- |
| `ls -l` | Display detailed file permissions and ownership. |

```bash
# Show detailed file information
ls -l
# Example output:
# -rw-r--r-- 1 user group 1024 Jan 1 12:00 file.txt
# d = directory, r = read, w = write, x = execute
```

### Change Permissions: `chmod`

| Command | Task |
| --- | --- |
| `chmod +x script.sh` | Give execute permission to owner |
| `chmod 755 file.txt` | Set specific permissions (755) |
| `chmod go-w file.txt` | Remove write permission for group/others |
| `chmod -R 644 directory/` | Recursive permission change |

:::quiz shell-chmod-1
What does `chmod 755 file.txt` set?

- [ ] Read, write, execute for all users
- [ ] Read and write for owner, read for others
- [x] Read, write, execute for owner; read, execute for group and others
- [ ] Read only for all users

`chmod 755` sets permissions as: owner = 7 (rwx), group = 5 (r-x), others = 5 (r-x). This is a common permission set for executable files and directories.
:::

### Change Ownership: `chown` / `chgrp`

| Command | Task |
| --- | --- |
| `chown newowner file.txt` | Change owner |
| `chown newowner:newgroup file.txt` | Change owner and group |
| `chgrp newgroup file.txt` | Change group only |
| `chown -R user:group directory/` | Recursive ownership change |

### Permission Numbers

| Command | Task |
| --- | --- |
| `755 = rwxr-xr-x` | Understanding numeric permission notation. |

```text
# Permission calculation:
# 4 = read (r), 2 = write (w), 1 = execute (x)
# 755 = rwxr-xr-x (owner: rwx, group: r-x, others: r-x)
# 644 = rw-r--r-- (owner: rw-, group: r--, others: r--)
# 777 = rwxrwxrwx (full permissions for all)
# 600 = rw------- (owner: rw-, group: ---, others: ---)
```

## Process Management

### View Processes: `ps` / `top` / `htop`

| Command | Task |
| --- | --- |
| `ps` | Show processes for current user |
| `ps aux` | Show all processes with details |
| `ps -ef --forest` | Show processes in tree format |
| `top` | Interactive process viewer |
| `htop` | Enhanced process viewer (if available) |

### Background Jobs: `&` / `jobs` / `fg` / `bg`

| Command | Task |
| --- | --- |
| `command &` | Run command in background |
| `jobs` | List active jobs |
| `fg %1` | Bring job to foreground |
| `bg %1` | Send job to background |
| `Ctrl+Z` | Suspend current process |

### Kill Processes: `kill` / `killall`

| Command | Task |
| --- | --- |
| `kill 1234` | Kill process by PID |
| `kill -9 1234` | Force kill process |
| `killall firefox` | Kill all processes with name |
| `kill -TERM 1234` | Send specific signal |

### System Monitoring: `free` / `df` / `du`

| Command | Task |
| --- | --- |
| `free -h` | Show memory usage |
| `df -h` | Show disk space |
| `du -sh directory/` | Show directory size |
| `du -h --max-depth=1 \| sort -hr` | Show largest directories |

## Input/Output Redirection

### Redirection: `>` / `>>` / `<`

| Command | Task |
| --- | --- |
| `command > output.txt` | Redirect output to file (overwrite) |
| `command >> output.txt` | Append output to file |
| `command > output.txt 2>&1` | Redirect both output and errors |
| `command > /dev/null` | Discard output |

```bash
# Redirect output to file (overwrite)
command > output.txt
# Append output to file
command >> output.txt
# Redirect input from file
command < input.txt
# Redirect both output and errors
command > output.txt 2>&1
# Discard output
command > /dev/null
```

:::quiz shell-redirect-1
What is the difference between `>` and `>>` in shell redirection?

- [ ] `>` appends, `>>` overwrites
- [x] `>` overwrites the file, `>>` appends to the file
- [ ] `>` redirects stdout, `>>` redirects stderr
- [ ] There is no difference

The `>` operator overwrites the target file if it exists, while `>>` appends output to the end of the file. Use `>>` when you want to preserve existing content.
:::

### Pipes: `|`

| Command | Task |
| --- | --- |
| `command1 \| command2` | Basic pipe usage |
| `cat file.txt \| grep "pattern" \| sort \| uniq` | Multiple pipes |
| `ps aux \| wc -l` | Count lines in output |
| `ls -la \| less` | Page through long output |

### Tee: `tee`

| Command | Task |
| --- | --- |
| `command \| tee output.txt` | Save output and display it |
| `command \| tee -a output.txt` | Append to file |
| `command \| tee file1.txt file2.txt` | Multiple outputs |

### Here Documents: `<<`

Provide multi-line input to commands.

```bash
# Create file with here document
cat << EOF > file.txt
Line 1
Line 2
Line 3
EOF
# Send email with here document
mail user@example.com << EOF
Subject: Test
This is a test message.
EOF
```

## Variables & Environment

### Variables: Assignment & Usage

| Command | Task |
| --- | --- |
| `name="Alice"` | Create and use shell variables. |

```bash
# Assign variables (no spaces around =)
name="John"
count=42
# Use variables
echo $name
echo "Hello, $name"
echo "Count: ${count}"
# Command substitution
current_dir=$(pwd)
date_today=$(date +%Y-%m-%d)
```

### Environment Variables: `export` / `env`

| Command | Task |
| --- | --- |
| `env` | View all environment variables |
| `unset MY_VAR` | Unset variable |

```bash
# Export variable to environment
export PATH="/new/path:$PATH"
export MY_VAR="value"
# View all environment variables
env
# View specific variable
echo $HOME
echo $PATH
# Unset variable
unset MY_VAR
```

### Special Variables

| Command | Task |
| --- | --- |
| `$0` | Script name |
| `$1, $2, $3...` | First, second, third argument |
| `$#` | Number of arguments |
| `$@` | All arguments as separate words |
| `$*` | All arguments as single word |
| `$?` | Exit status of last command |
| `$$` | Current shell PID |
| `$!` | PID of last background command |

### Parameter Expansion

| Command | Task |
| --- | --- |
| `${name:-Guest}` | Advanced variable manipulation techniques. |

```bash
# Default values
${var:-default}  # Use default if var is empty
${var:=default}  # Set var to default if empty
# String manipulation
${var#pattern}   # Remove shortest match from
beginning
${var##pattern}  # Remove longest match from
beginning
${var%pattern}   # Remove shortest match from end
${var%%pattern}  # Remove longest match from end
```

## Scripting Basics

### Script Structure

| Command | Task |
| --- | --- |
| `chmod +x script.sh` | Make script executable |
| `./script.sh` | Run script |

```bash
#!/bin/bash
# This is a comment
# Variables
greeting="Hello, World!"
user=$(whoami)
# Output
echo $greeting
echo "Current user: $user"
# Make script executable:
chmod +x script.sh
# Run script:
./script.sh
```

### Conditional Statements: `if`

| Command | Task |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | Control script flow with conditions. |

```bash
#!/bin/bash
if [ -f "file.txt" ]; then
    echo "File exists"
elif [ -d "directory" ]; then
    echo "Directory exists"
else
    echo "Neither exists"
fi
# String comparison
if [ "$USER" = "root" ]; then
    echo "Running as root"
fi
# Numeric comparison
if [ $count -gt 10 ]; then
    echo "Count is greater than 10"
fi
```

### Loops: `for` / `while`

| Command | Task |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | Repeat commands using loops. |

```bash
#!/bin/bash
# For loop with range
for i in {1..5}; do
    echo "Number: $i"
done
# For loop with files
for file in *.txt; do
    echo "Processing: $file"
done
# While loop
count=1
while [ $count -le 5 ]; do
    echo "Count: $count"
    count=$((count + 1))
done
```

### Functions

| Command | Task |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | Create reusable code blocks. |

```bash
#!/bin/bash
# Define function
greet() {
    local name=$1
    echo "Hello, $name!"
}
# Function with return value
add_numbers() {
    local sum=$(($1 + $2))
    echo $sum
}
# Call functions
greet "Alice"
result=$(add_numbers 5 3)
echo "Sum: $result"
```

## Network & System Commands

### Network Commands

| Command | Task |
| --- | --- |
| `ping -c 4 google.com` | Send only 4 packets |
| `dig google.com` | Network configuration |
| `ip addr show` | Show IP addresses |
| `ip route show` | Show routing table |

```bash
# Test network connectivity
ping google.com
ping -c 4 google.com  # Send only 4 packets
# DNS lookup
nslookup google.com
dig google.com
# Network configuration
ip addr show  # Show IP addresses
ip route show # Show routing table
# Download files
wget https://example.com/file.txt
curl -O https://example.com/file.txt
```

### System Information: `uname` / `whoami` / `date`

| Command | Task |
| --- | --- |
| `uname -a` | All system info |
| `uname -r` | Kernel version |
| `hostname` | Computer name |
| `whoami` | Current username |
| `id` | User ID and groups |
| `date` | Current date/time |
| `date +%Y-%m-%d` | Custom format |
| `uptime` | System uptime |

### Archive & Compression: `tar` / `zip`

| Command | Task |
| --- | --- |
| `tar -czf archive.tar.gz directory/` | Create tar archive |
| `tar -xzf archive.tar.gz` | Extract tar archive |
| `zip -r archive.zip directory/` | Create zip archive |
| `unzip archive.zip` | Extract zip archive |

```bash
# Create tar archive
tar -czf archive.tar.gz directory/
# Extract tar archive
tar -xzf archive.tar.gz
# Create zip archive
zip -r archive.zip directory/
# Extract zip archive
unzip archive.zip
# View archive contents
tar -tzf archive.tar.gz
unzip -l archive.zip
```

### File Transfer: `scp` / `rsync`

| Command | Task |
| --- | --- |
| `scp file.txt user@server:/path/to/destination` | Copy file to remote server |
| `scp user@server:/path/to/file.txt .` | Copy from remote server |
| `rsync -avz local_dir/ user@server:/remote_dir/` | Sync directories (local to remote) |
| `rsync -avz --delete local_dir/ user@server:/remote_dir/` | Sync with delete (mirror) |

## Command History & Shortcuts

### Command History: `history`

| Command | Task |
| --- | --- |
| `history` | Show command history |
| `history 10` | Show last 10 commands |
| `!!` | Execute previous command |
| `!123` | Execute command by number |
| `!ls` | Execute last command starting with 'ls' |
| `Ctrl+R` | Search history interactively |

### History Expansion

| Command | Task |
| --- | --- |
| `!$` | Last argument of previous command |
| `!^` | First argument of previous command |
| `!*` | All arguments of previous command |
| `cd !$` | Goes to /very/long/path/to/file.txt |

```bash
# Last command's arguments
!$    # Last argument of previous command
!^    # First argument of previous command
!*    # All arguments of previous command
# Example usage:
ls /very/long/path/to/file.txt
cd !$  # Goes to /very/long/path/to/file.txt
```

### Keyboard Shortcuts

| Command | Task |
| --- | --- |
| `Ctrl+A` | Move to beginning of line |
| `Ctrl+E` | Move to end of line |
| `Ctrl+F` | Move forward one character |
| `Ctrl+B` | Move backward one character |
| `Alt+F` | Move forward one word |
| `Alt+B` | Move backward one word |
| `Ctrl+U` | Clear line before cursor |
| `Ctrl+K` | Clear line after cursor |
| `Ctrl+W` | Delete word before cursor |
| `Ctrl+Y` | Paste last deleted text |
| `Ctrl+C` | Interrupt current command |
| `Ctrl+Z` | Suspend current command |
| `Ctrl+D` | Exit shell or EOF |

## Command Combinations & Tips

### Useful Command Combinations

| Command | Task |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/old/new/g' {} \;` | Find and replace text in multiple files |
| `du -ah . \| sort -rh \| head -10` | Find largest files in current directory |
| `tail -f /var/log/syslog \| grep "ERROR"` | Monitor log file for specific pattern |
| `ls -1 \| wc -l` | Count files in directory |
| `cp file.txt file.txt.backup.$(date +%Y%m%d-%H%M%S)` | Create backup with timestamp |

### Aliases & Functions

| Command | Task |
| --- | --- |
| `alias ll='ls -la'` | Create shortcuts for frequently used commands. |

```bash
# Create aliases (add to ~/.bashrc)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# View all aliases
alias
# Create persistent aliases in ~/.bashrc:
echo "alias mycommand='long command here'" >>
~/.bashrc
source ~/.bashrc
```

### Job Control & Screen Sessions

| Command | Task |
| --- | --- |
| `nohup long_running_command &` | Start command in background |
| `screen -S mysession` | Start screen session |
| `screen -r mysession` | Reattach to screen |
| `screen -ls` | List screen sessions |
| `tmux new -s mysession` | Alternative: tmux |

```bash
# Start command in background
nohup long_running_command &
# Start screen session
screen -S mysession
# Detach from screen: Ctrl+A then D
# Reattach to screen
screen -r mysession
# List screen sessions
screen -ls
# Alternative: tmux
tmux new -s mysession
# Detach: Ctrl+B then D
tmux attach -t mysession
```

### System Maintenance

| Command | Task |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | Update package lists (Ubuntu/Debian) |
| `dpkg -l \| grep package_name` | Search for installed packages |

```bash
# Check disk usage
df -h
du -sh /*
# Check memory usage
free -h
cat /proc/meminfo
# Check running services
systemctl status service_name
systemctl list-units --type=service
# Update package lists (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# Search for installed packages
dpkg -l | grep package_name
```

## Relevant Links

- [Ubuntu Commands Cheat Sheet](./ubuntu.md)
- [tmux Cheat Sheet](./tmux.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Vim Commands Cheat Sheet](./vim.md)
- [Git Commands Cheat Sheet](./git.md)
- [Docker Commands Cheat Sheet](./docker.md)
- [Kubernetes Commands Cheat Sheet](./kubernetes.md)
- [Ansible Cheat Sheet](./ansible.md)
- [DevOps Cheat Sheet](./devops.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [PowerShell Commands Cheat Sheet](./powershell.md)
- [jq Cheat Sheet](./jq.md)
