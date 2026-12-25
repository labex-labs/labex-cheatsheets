---
reference: commands
title: 'Ansible Cheat Sheet | LabEx'
description: 'Inspect the host inventory, check a playbook for syntax errors and list the tasks it would run. Replace site.yml with your playbook path.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Ansible Cheat Sheet

> [Learn Ansible with Hands-On Labs](https://labex.io/learn/ansible)
>
> Learn Ansible infrastructure automation through hands-on labs and real-world scenarios. LabEx provides comprehensive Ansible courses covering essential playbook creation, inventory management, module usage, and role organization. Master configuration management and infrastructure automation for DevOps workflows.

## Installation & Setup

### Ubuntu/Debian: `apt install ansible`

| Command | Task |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Add Ansible repository |
| `sudo apt-get update` | Update package lists |
| `sudo apt-get install ansible` | Install Ansible |
| `ansible --version` | Verify installation |

### CentOS/RHEL: `yum install ansible`

| Command | Task |
| --- | --- |
| `sudo yum install epel-release -y` | Install EPEL repository |
| `sudo yum install ansible -y` | Install Ansible |
| `ansible --version` | Verify installation |

### macOS: `brew install ansible`

| Command | Task |
| --- | --- |
| `brew install ansible` | Install using Homebrew |
| `ansible --version` | Verify installation |

### Configuration: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Command | Task |
| --- | --- |
| `ansible-config list` | View current configuration |
| `ansible-config view` | View effective configuration |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | Custom configuration file |

### SSH Setup: Key-based Authentication

| Command | Task |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | Generate SSH key |
| `ssh-copy-id user@hostname` | Copy public key to remote hosts |
| `ssh user@hostname` | Test SSH connection |

### Environment Setup

| Command | Task |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | Set inventory file location |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Set host key checking |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Set remote user |

## Inventory Management

### Basic Inventory: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Command | Task |
| --- | --- |
| `ansible-inventory --graph` | Host groups can be created by giving a group name within square brackets. |

```ini
# Basic hosts file (INI format)
[webservers]
web1.example.com
web2.example.com
[databases]
db1.example.com
db2.example.com
[all:vars]
ansible_user=ubuntu
ansible_ssh_private_key_file=~/.ssh/id_rsa
```

### YAML Inventory Format

| Command | Task |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Inventory files can be in INI or YAML format. |

```yaml
# inventory.yml
all:
  children:
    webservers:
      hosts:
        web1.example.com:
        web2.example.com:
    databases:
      hosts:
        db1.example.com:
      vars:
        mysql_port: 3306
```

### Host Variables & Groups

| Command | Task |
| --- | --- |
| `ansible-inventory --host web1` | Define host-specific variables and group configurations. |

```ini
# Inventory with variables
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Test inventory
ansible-inventory --list
ansible-inventory --graph
```

## Ad-Hoc Commands

### Basic Command Structure

| Command | Task |
| --- | --- |
| `ansible all -m ping` | Test connectivity |
| `ansible webservers -m ping` | Check specific group |
| `ansible all -m command -a "uptime"` | Run command on all hosts |
| `ansible all -m command -a "systemctl status nginx" --become` | Run with sudo privileges |

:::quiz ansible-command-1
What does `ansible all -m ping` do?

- [ ] Tests network connectivity using ICMP ping
- [ ] Installs the ping package on all hosts
- [x] Tests Ansible connectivity to all hosts in the inventory
- [ ] Checks if hosts are online

The `ping` module in Ansible doesn't use ICMP. It's a test module that verifies Ansible can connect to hosts, execute Python, and return results. It's used to verify connectivity and configuration.
:::

### File Operations

| Command | Task |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Create directory |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Create file |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Delete file/directory |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Create symbolic link |

### Package Management

| Command | Task |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Install package (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Install package (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Update all packages |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Remove package |

### Service Management

| Command | Task |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Start service |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Stop service |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Restart service |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Enable service at boot |

## Playbooks & Tasks

### Basic Playbook Structure

| Command | Task |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | YAML files that define which tasks should be run and on which hosts. |

```yaml
---
- name: Web server setup
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: Install nginx
      apt:
        name: nginx
        state: present

    - name: Start nginx service
      service:
        name: nginx
        state: started
        enabled: yes
```

### Running Playbooks

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Command | Task |
| --- | --- |
| `ansible-playbook site.yml` | Run playbook |
| `ansible-playbook -i inventory.yml site.yml` | Run with specific inventory |
| `ansible-playbook site.yml --check` | Dry run (check mode) |
| `ansible-playbook site.yml --limit webservers` | Run on specific hosts |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Run with extra variables |

:::quiz ansible-playbook-1
What does `ansible-playbook site.yml --check` do?

- [ ] Runs the playbook twice
- [x] Runs the playbook in check mode (dry-run) without making changes
- [ ] Checks the syntax of the playbook
- [ ] Runs only the first task

The `--check` flag runs Ansible in check mode (dry-run), which simulates what would happen without actually making changes. This is useful for testing playbooks before applying them.
:::

### Task Options & Conditionals

| Command | Task |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Add conditions, loops, and error handling to tasks. |

```yaml
tasks:
  - name: Install packages
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Create user
    user:
      name: webuser
      state: present
    register: user_result

  - name: Show user creation result
    debug:
      msg: 'User created: {{ user_result.changed }}'
```

### Handlers & Notifications

| Command | Task |
| --- | --- |
| `notify: Restart nginx` | Define handlers that run when notified by tasks. |

```yaml
tasks:
  - name: Update nginx config
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: restart nginx

handlers:
  - name: restart nginx
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
When do Ansible handlers execute?

- [ ] Immediately after being defined
- [ ] At the start of the playbook
- [x] At the end of the playbook, only if notified by a task
- [ ] Every time a task runs

Handlers run at the end of the playbook, and only if they are notified by a task that has changed something. This ensures services are restarted only when configuration files are actually modified.
:::

## Variables & Templates

### Variable Definition

| Command | Task |
| --- | --- |
| `vars: { http_port: 8080 }` | Define variables at different levels and scopes. |

```yaml
# In playbook
vars:
  app_name: myapp
  app_port: 8080

# In group_vars/all.yml
database_host: db.example.com
database_port: 5432

# In host_vars/web1.yml
server_role: frontend
max_connections: 100

# Command line variables
ansible-playbook site.yml -e "env=production"
```

### Jinja2 Templates

| Command | Task |
| --- | --- |
| `{{ inventory_hostname }}` | Create dynamic configuration files using templates. |

```jinja2
# Template file: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Using template module
- name: Deploy nginx config
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: reload nginx
```

### Facts & System Information

| Command | Task |
| --- | --- |
| `ansible all -m setup` | Gather facts manually |
| `ansible all -m setup -a "filter=ansible_eth*"` | Gather specific facts |

```bash
# Gather facts manually
ansible all -m setup
# Gather specific facts
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Use facts in playbooks
- name: Show system info
  debug:
    msg: '{{ ansible_hostname }} runs {{ ansible_distribution }}'

- name: Install package based on OS
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault & Secrets Management

| Command | Task |
| --- | --- |
| `ansible-vault create secrets.yml` | Create encrypted file |
| `ansible-vault edit secrets.yml` | Edit encrypted file |
| `ansible-vault encrypt passwords.yml` | Encrypt existing file |
| `ansible-playbook site.yml --ask-vault-pass` | Run playbook with vault |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Use vault password file |

## Roles & Organization

### Role Structure

| Command | Task |
| --- | --- |
| `ansible-galaxy init webserver` | Create role structure |

```bash
# Create role structure
ansible-galaxy init webserver
```

```
# Role directory structure
webserver/
├── tasks/
│   └── main.yml
├── handlers/
│   └── main.yml
├── templates/
├── files/
├── vars/
│   └── main.yml
├── defaults/
│   └── main.yml
└── meta/
    └── main.yml
```

### Using Roles in Playbooks

| Command | Task |
| --- | --- |
| `roles: [common, web]` | Apply roles to hosts in your playbooks. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# Or with include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Command | Task |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Install role from Galaxy |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Install specific version |
| `ansible-galaxy install -r requirements.yml` | Install from requirements file |
| `ansible-galaxy list` | List installed roles |
| `ansible-galaxy remove geerlingguy.nginx` | Remove role |

### Collections

<!-- quick: ansible-galaxy collection list -->

| Command | Task |
| --- | --- |
| `ansible-galaxy collection install community.general` | Install collection |

```bash
# Install collection
ansible-galaxy collection install community.general
```

```yaml
# Use collection in playbook
collections:
  - community.general
tasks:
  - name: Install package
    community.general.snap:
      name: code
      state: present
```

## Debugging & Troubleshooting

### Debugging Tasks

| Command | Task |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Debug and troubleshoot playbook execution. |

```yaml
# Add debug tasks
- name: Show variable value
  debug:
    var: my_variable
- name: Show custom message
  debug:
    msg: 'Server {{ inventory_hostname }} has IP {{ ansible_default_ipv4.address }}'
```

```bash
# Verbose execution
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Maximum verbosity
```

### Error Handling

| Command | Task |
| --- | --- |
| `failed_when: result.rc != 0` | Handle errors and failures gracefully. |

```yaml
- name: Task that might fail
  command: /bin/false
  ignore_errors: yes

- name: Task with rescue
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'Task failed, running rescue'
  always:
    - debug:
        msg: 'This always runs'
```

### Testing & Validation

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Command | Task |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Check syntax |
| `ansible-playbook site.yml --list-tasks` | List tasks |
| `ansible-playbook site.yml --list-hosts` | List hosts |
| `ansible-playbook site.yml --step` | Step through playbook |
| `ansible-playbook site.yml --check --diff` | Test with check mode |

### Performance & Optimization

| Command | Task |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Optimize playbook performance and execution. |

```yaml
# Run tasks in parallel
- name: Install packages
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Use async for long-running tasks
- name: Long running task
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Best Practices & Tips

### Security Best Practices

| Command | Task |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Use Ansible Vault for secrets |
| `host_key_checking = False` | Disable host key checking cautiously |
| `ansible-playbook site.yml --limit production` | Limit playbook scope |

```bash
# Use Ansible Vault for secrets
ansible-vault create group_vars/all/vault.yml
# Disable host key checking cautiously
host_key_checking = False
# Use become only when necessary
become: yes
become_user: root
# Limit playbook scope
ansible-playbook site.yml --limit production
```

### Code Organization

| Command | Task |
| --- | --- |
| `ansible-galaxy role init web` | Structure your Ansible projects effectively. |

```
# Recommended directory structure
ansible-project/
├── inventories/
│   ├── production/
│   └── staging/
├── group_vars/
├── host_vars/
├── roles/
├── playbooks/
└── ansible.cfg
```

```yaml
# Use meaningful names and documentation
- name: Descriptive task name
  # Add comments for complex logic
```

### Version Control & Testing

| Command | Task |
| --- | --- |
| `ansible-playbook -i staging site.yml` | Test in staging before production |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Use tags for selective execution |

```bash
# Use Git for version control
git init
git add .
git commit -m "Initial Ansible setup"
# Test in staging before production
ansible-playbook -i staging site.yml
# Use tags for selective execution
ansible-playbook site.yml --tags "nginx,ssl"
```

## Configuration & Advanced Features

### Ansible Configuration

| Command | Task |
| --- | --- |
| `ansible-config dump --only-changed` | Customize Ansible behavior with configuration options. |

```ini
# ansible.cfg
[defaults]
inventory = ./inventory
remote_user = ansible
host_key_checking = False
timeout = 30
forks = 5

[ssh_connection]
ssh_args = -o ControlMaster=auto -o ControlPersist=60s
pipelining = True
```

### Callback Plugins

| Command | Task |
| --- | --- |
| `ansible-doc -t callback -l` | Enhance output and logging with callback plugins. |

```ini
# Enable callback plugins in ansible.cfg
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Custom callback configuration
[callback_profile_tasks]
task_output_limit = 20
```

### Filters & Lookups

| Command | Task |
| --- | --- |
| `{{ servers \| join(', ') }}` | Use Jinja2 filters and lookup plugins for data manipulation. |

```jinja2
# Common filters in templates
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Lookup plugins
- name: Read file content
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Environment variable
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Dynamic Inventories

| Command | Task |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | AWS EC2 dynamic inventory |
| `ansible-playbook -i docker.yml site.yml` | Docker dynamic inventory |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Custom inventory script |

## Relevant Links

- [Linux Commands Cheat Sheet](https://linux-commands.labex.io/)
- [Shell Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Docker Cheat Sheet](./docker.md)
- [Kubernetes Cheat Sheet](./kubernetes.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
