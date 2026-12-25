---
reference: commands
title: 'Ansible 速查表 | LabEx'
description: '查看主机分组、检查 Playbook 语法，并在执行前列出任务。把 site.yml 换成自己的 Playbook 路径。'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Ansible 速查表

> [通过动手实验学习 Ansible](https://labex.io/zh/learn/ansible)
>
> 通过动手实验和真实场景学习 Ansible 基础设施自动化。LabEx 提供全面的 Ansible 课程，涵盖基本的 Playbook 创建、清单管理、模块使用和角色组织。掌握配置管理和基础设施自动化，以实现 DevOps 工作流程。

## 安装与设置

### Ubuntu/Debian: `apt install ansible`

| 命令 | 操作 |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | 添加 Ansible 仓库 |
| `sudo apt-get update` | 更新软件包列表 |
| `sudo apt-get install ansible` | 安装 Ansible |
| `ansible --version` | 验证安装 |

### CentOS/RHEL: `yum install ansible`

| 命令 | 操作 |
| --- | --- |
| `sudo yum install epel-release -y` | 安装 EPEL 仓库 |
| `sudo yum install ansible -y` | 安装 Ansible |
| `ansible --version` | 验证安装 |

### macOS: `brew install ansible`

| 命令 | 操作 |
| --- | --- |
| `brew install ansible` | 使用 Homebrew 安装 |
| `ansible --version` | 验证安装 |

### 配置：`/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| 命令 | 操作 |
| --- | --- |
| `ansible-config list` | 查看当前配置 |
| `ansible-config view` | 查看有效配置 |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | 自定义配置文件 |

### SSH 设置：基于密钥的认证

| 命令 | 操作 |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | 生成 SSH 密钥 |
| `ssh-copy-id user@hostname` | 将公钥复制到远程主机 |
| `ssh user@hostname` | 测试 SSH 连接 |

### 环境设置

| 命令 | 操作 |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | 设置清单文件位置 |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | 设置主机密钥检查 |
| `export ANSIBLE_REMOTE_USER=ubuntu` | 设置远程用户 |

## 清单管理

### 基本清单：`/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| 命令 | 操作 |
| --- | --- |
| `ansible-inventory --graph` | 主机组可以通过在方括号内提供组名来创建。 |

```ini
# 基本 hosts 文件 (INI 格式)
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

### YAML 清单格式

| 命令 | 操作 |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | 清单文件可以是 INI 或 YAML 格式。 |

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

### 主机变量与组

| 命令 | 操作 |
| --- | --- |
| `ansible-inventory --host web1` | 定义特定于主机的变量和组配置。 |

```ini
# 带有变量的清单
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# 测试清单
ansible-inventory --list
ansible-inventory --graph
```

## Ad-Hoc 命令

### 基本命令结构

| 命令 | 操作 |
| --- | --- |
| `ansible all -m ping` | 测试连通性 |
| `ansible webservers -m ping` | 检查特定组 |
| `ansible all -m command -a "uptime"` | 在所有主机上运行命令 |
| `ansible all -m command -a "systemctl status nginx" --become` | 使用 sudo 权限运行 |

:::quiz ansible-command-1
`ansible all -m ping` 执行什么操作？

- [ ] 使用 ICMP ping 测试网络连通性
- [ ] 在所有主机上安装 ping 软件包
- [x] 测试 Ansible 与清单中所有主机的连通性
- [ ] 检查主机是否在线

Ansible 中的 `ping` 模块不使用 ICMP。它是一个测试模块，用于验证 Ansible 是否可以连接到主机、执行 Python 代码并返回结果。它用于验证连通性和配置。
:::

### 文件操作

| 命令 | 操作 |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | 创建目录 |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | 创建文件 |
| `ansible all -m file -a "path=/tmp/test state=absent"` | 删除文件/目录 |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | 创建符号链接 |

### 包管理

| 命令 | 操作 |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | 安装软件包 (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | 安装软件包 (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | 更新所有软件包 |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | 删除软件包 |

### 服务管理

| 命令 | 操作 |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | 启动服务 |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | 停止服务 |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | 重启服务 |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | 在启动时启用服务 |

## Playbook 与任务

### 基本 Playbook 结构

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | YAML 文件，定义应在哪些主机上运行哪些任务。 |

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

### 运行 Playbook

<!-- quick: ansible-playbook site.yml --list-tasks -->

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook site.yml` | 运行 Playbook |
| `ansible-playbook -i inventory.yml site.yml` | 使用特定清单运行 |
| `ansible-playbook site.yml --check` | 演练模式 (check 模式) |
| `ansible-playbook site.yml --limit webservers` | 在特定主机上运行 |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | 使用额外变量运行 |

:::quiz ansible-playbook-1
`ansible-playbook site.yml --check` 执行什么操作？

- [ ] 运行两次 Playbook
- [x] 以检查模式（演练）运行 Playbook，不进行更改
- [ ] 检查 Playbook 的语法
- [ ] 只运行第一个任务

`--check` 标志以检查模式（演练）运行 Ansible，模拟将要发生的情况，但实际上不进行任何更改。这在应用 Playbook 之前测试它们很有用。
:::

### 任务选项与条件

| 命令 | 操作 |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | 向任务添加条件、循环和错误处理。 |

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

### 处理器 (Handlers) 与通知

| 命令 | 操作 |
| --- | --- |
| `notify: Restart nginx` | 定义在被任务通知时才执行的处理器。 |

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
Ansible 处理器何时执行？

- [ ] 定义后立即执行
- [ ] 在 Playbook 开始时执行
- [x] 在 Playbook 结束时执行，仅当被任务通知时
- [ ] 每次任务运行时执行

处理器在 Playbook 结束时运行，并且仅当它们被一个已更改了某些内容（即触发了通知）的任务通知时才会运行。这确保了仅在配置文件实际修改后才重启服务。
:::

## 变量与模板

### 变量定义

| 命令 | 操作 |
| --- | --- |
| `vars: { http_port: 8080 }` | 在不同级别和作用域定义变量。 |

```yaml
# 在 Playbook 中
vars:
  app_name: myapp
  app_port: 8080

# 在 group_vars/all.yml 中
database_host: db.example.com
database_port: 5432

# 在 host_vars/web1.yml 中
server_role: frontend
max_connections: 100

# 命令行变量
ansible-playbook site.yml -e "env=production"
```

### Jinja2 模板

| 命令 | 操作 |
| --- | --- |
| `{{ inventory_hostname }}` | 使用模板创建动态配置文件。 |

```jinja2
# 模板文件: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# 使用 template 模块
- name: Deploy nginx config
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: reload nginx
```

### Facts 与系统信息

| 命令 | 操作 |
| --- | --- |
| `ansible all -m setup` | 手动收集 facts |
| `ansible all -m setup -a "filter=ansible_eth*"` | 收集特定 facts |

```bash
# 手动收集 facts
ansible all -m setup
# 收集特定 facts
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# 在 Playbook 中使用 facts
- name: Show system info
  debug:
    msg: '{{ ansible_hostname }} runs {{ ansible_distribution }}'

- name: Install package based on OS
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault 与秘密管理

| 命令 | 操作 |
| --- | --- |
| `ansible-vault create secrets.yml` | 创建加密文件 |
| `ansible-vault edit secrets.yml` | 编辑加密文件 |
| `ansible-vault encrypt passwords.yml` | 加密现有文件 |
| `ansible-playbook site.yml --ask-vault-pass` | 使用 vault 密码运行 Playbook |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | 使用 vault 密码文件 |

## 角色与组织

### 角色结构

| 命令 | 操作 |
| --- | --- |
| `ansible-galaxy init webserver` | 创建角色结构 |

```bash
# 创建角色结构
ansible-galaxy init webserver
```

```
# 角色目录结构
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

### 在 Playbook 中使用角色

| 命令 | 操作 |
| --- | --- |
| `roles: [common, web]` | 将角色应用于 Playbook 中的主机。 |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# 或使用 include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| 命令 | 操作 |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | 从 Galaxy 安装角色 |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | 安装特定版本 |
| `ansible-galaxy install -r requirements.yml` | 从 requirements 文件安装 |
| `ansible-galaxy list` | 列出已安装的角色 |
| `ansible-galaxy remove geerlingguy.nginx` | 移除角色 |

### 集合 (Collections)

<!-- quick: ansible-galaxy collection list -->

| 命令 | 操作 |
| --- | --- |
| `ansible-galaxy collection install community.general` | 安装集合 |

```bash
# 安装集合
ansible-galaxy collection install community.general
```

```yaml
# 在 Playbook 中使用集合
collections:
  - community.general
tasks:
  - name: Install package
    community.general.snap:
      name: code
      state: present
```

## 调试与故障排除

### 调试任务

| 命令 | 操作 |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | 调试和排除 Playbook 执行故障。 |

```yaml
# 添加调试任务
- name: Show variable value
  debug:
    var: my_variable
- name: Show custom message
  debug:
    msg: 'Server {{ inventory_hostname }} has IP {{ ansible_default_ipv4.address }}'
```

```bash
# 详细执行
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # 最大详细程度
```

### 错误处理

| 命令 | 操作 |
| --- | --- |
| `failed_when: result.rc != 0` | 优雅地处理错误和失败。 |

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

### 测试与验证

<!-- quick: ansible-playbook site.yml --syntax-check -->

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | 检查语法 |
| `ansible-playbook site.yml --list-tasks` | 列出任务 |
| `ansible-playbook site.yml --list-hosts` | 列出主机 |
| `ansible-playbook site.yml --step` | 逐步执行 |
| `ansible-playbook site.yml --check --diff` | 使用检查模式测试 |

### 性能与优化

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | 优化 Playbook 性能和执行。 |

```yaml
# 并行运行任务
- name: Install packages
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# 对长时间运行的任务使用 async
- name: Long running task
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## 最佳实践与技巧

### 安全最佳实践

| 命令 | 操作 |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | 使用 Ansible Vault 加密秘密信息 |
| `host_key_checking = False` | 谨慎禁用主机密钥检查 |
| `ansible-playbook site.yml --limit production` | 限制 Playbook 范围 |

```bash
# 使用 Ansible Vault 加密秘密信息
ansible-vault create group_vars/all/vault.yml
# 谨慎禁用主机密钥检查
host_key_checking = False
# 仅在必要时使用 become
become: yes
become_user: root
# 限制 Playbook 范围
ansible-playbook site.yml --limit production
```

### 代码组织

| 命令 | 操作 |
| --- | --- |
| `ansible-galaxy role init web` | 有效组织 Ansible 项目。 |

```bash
# 推荐的目录结构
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
# 使用有意义的名称和文档
- name: 描述性的任务名称
  # 为复杂逻辑添加注释
```

### 版本控制与测试

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook -i staging site.yml` | 在生产环境之前在 staging 环境中测试 |
| `ansible-playbook site.yml --tags "nginx,ssl"` | 使用标签进行选择性执行 |

```bash
# 使用 Git 进行版本控制
git init
git add .
git commit -m "Initial Ansible setup"
# 在生产环境之前在 staging 环境中测试
ansible-playbook -i staging site.yml
# 使用标签进行选择性执行
ansible-playbook site.yml --tags "nginx,ssl"
```

## 配置与高级功能

### Ansible 配置

| 命令 | 操作 |
| --- | --- |
| `ansible-config dump --only-changed` | 通过配置文件自定义 Ansible 行为。 |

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

### 回调插件 (Callback Plugins)

| 命令 | 操作 |
| --- | --- |
| `ansible-doc -t callback -l` | 使用回调插件增强输出和日志记录。 |

```ini
# 在 ansible.cfg 中启用回调插件
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# 自定义回调配置
[callback_profile_tasks]
task_output_limit = 20
```

### 过滤器与查找插件 (Filters & Lookups)

| 命令 | 操作 |
| --- | --- |
| `{{ servers \| join(', ') }}` | 使用 Jinja2 过滤器和查找插件进行数据操作。 |

```jinja2
# 模板中常用的过滤器
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# 查找插件
- name: Read file content
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Environment variable
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### 动态清单 (Dynamic Inventories)

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | AWS EC2 动态清单 |
| `ansible-playbook -i docker.yml site.yml` | Docker 动态清单 |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | 自定义清单脚本 |

## 相关链接

- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [DevOps 速查表](./devops.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
