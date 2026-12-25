---
reference: commands
title: 'Ansible 치트 시트 | LabEx'
description: '이 포괄적인 치트 시트로 Ansible 자동화를 학습하세요. Ansible 플레이북, 모듈, 인벤토리 관리, 구성 관리 및 인프라 자동화를 위한 빠른 참조 자료입니다.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Ansible 치트 시트

> [Hands-On Labs 로 Ansible 학습하기](https://labex.io/ko/learn/ansible)
>
> Hands-On Labs 와 실제 시나리오를 통해 Ansible 인프라 자동화를 학습하세요. LabEx 는 필수적인 플레이북 생성, 인벤토리 관리, 모듈 사용 및 역할 구성을 다루는 포괄적인 Ansible 과정을 제공합니다. DevOps 워크플로우를 위한 구성 관리 및 인프라 자동화를 마스터하세요.

## 설치 및 설정 (Installation & Setup)

### Ubuntu/Debian: `apt install ansible`

| 명령어 | 작업 |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Ansible 리포지토리 추가 |
| `sudo apt-get update` | 패키지 목록 업데이트 |
| `sudo apt-get install ansible` | Ansible 설치 |
| `ansible --version` | 설치 확인 |

### CentOS/RHEL: `yum install ansible`

| 명령어 | 작업 |
| --- | --- |
| `sudo yum install epel-release -y` | EPEL 리포지토리 설치 |
| `sudo yum install ansible -y` | Ansible 설치 |
| `ansible --version` | 설치 확인 |

### macOS: `brew install ansible`

| 명령어 | 작업 |
| --- | --- |
| `brew install ansible` | Homebrew를 사용하여 설치 |
| `ansible --version` | 설치 확인 |

### 구성: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-config list` | 현재 구성 보기 |
| `ansible-config view` | 적용되는 구성 보기 |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | 사용자 지정 구성 파일 |

### SSH 설정: 키 기반 인증

| 명령어 | 작업 |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | SSH 키 생성 |
| `ssh-copy-id user@hostname` | 공개 키를 원격 호스트에 복사 |
| `ssh user@hostname` | SSH 연결 테스트 |

### 환경 설정

| 명령어 | 작업 |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | 인벤토리 파일 위치 설정 |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | 호스트 키 확인 설정 |
| `export ANSIBLE_REMOTE_USER=ubuntu` | 원격 사용자 설정 |

## 인벤토리 관리 (Inventory Management)

### 기본 인벤토리: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-inventory --graph` | 그룹 이름은 대괄호 안에 그룹 이름을 지정하여 생성할 수 있습니다. |

```ini
# 기본 호스트 파일 (INI 형식)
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

### YAML 인벤토리 형식

| 명령어 | 작업 |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | 인벤토리 파일은 INI 또는 YAML 형식일 수 있습니다. |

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

### 호스트 변수 및 그룹

| 명령어 | 작업 |
| --- | --- |
| `ansible-inventory --host web1` | 호스트별 변수 및 그룹 구성을 정의합니다. |

```ini
# 변수가 포함된 인벤토리
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# 인벤토리 테스트
ansible-inventory --list
ansible-inventory --graph
```

## 임시 명령어 (Ad-Hoc Commands)

### 기본 명령어 구조

| 명령어 | 작업 |
| --- | --- |
| `ansible all -m ping` | 연결 테스트 |
| `ansible webservers -m ping` | 특정 그룹 확인 |
| `ansible all -m command -a "uptime"` | 모든 호스트에서 명령어 실행 |
| `ansible all -m command -a "systemctl status nginx" --become` | sudo 권한으로 실행 |

:::quiz ansible-command-1
`ansible all -m ping`은 무엇을 수행합니까?

- [ ] ICMP ping 을 사용하여 네트워크 연결 테스트
- [ ] 모든 호스트에 ping 패키지 설치
- [x] 인벤토리의 모든 호스트에 대한 Ansible 연결 테스트
- [ ] 호스트가 온라인인지 확인

Ansible 의 `ping` 모듈은 ICMP 를 사용하지 않습니다. Ansible 이 호스트에 연결하고, Python 을 실행하며, 결과를 반환할 수 있는지 확인하는 테스트 모듈입니다. 연결 및 구성을 확인하는 데 사용됩니다.
:::

### 파일 작업 (File Operations)

| 명령어 | 작업 |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | 디렉터리 생성 |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | 파일 생성 |
| `ansible all -m file -a "path=/tmp/test state=absent"` | 파일/디렉터리 삭제 |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | 심볼릭 링크 생성 |

### 패키지 관리 (Package Management)

| 명령어 | 작업 |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | 패키지 설치 (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | 패키지 설치 (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | 모든 패키지 업데이트 |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | 패키지 제거 |

### 서비스 관리 (Service Management)

| 명령어 | 작업 |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | 서비스 시작 |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | 서비스 중지 |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | 서비스 재시작 |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | 부팅 시 서비스 활성화 |

## 플레이북 및 작업 (Playbooks & Tasks)

### 기본 플레이북 구조

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | 어떤 작업을 실행해야 하며 어떤 호스트에서 실행해야 하는지를 정의하는 YAML 파일입니다. |

```yaml
---
- name: 웹 서버 설정
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: nginx 설치
      apt:
        name: nginx
        state: present

    - name: nginx 서비스 시작
      service:
        name: nginx
        state: started
        enabled: yes
```

### 플레이북 실행

<!-- quick: ansible-playbook site.yml --list-tasks -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook site.yml` | 플레이북 실행 |
| `ansible-playbook -i inventory.yml site.yml` | 특정 인벤토리로 실행 |
| `ansible-playbook site.yml --check` | 드라이 런 (체크 모드) |
| `ansible-playbook site.yml --limit webservers` | 특정 호스트에서 실행 |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | 추가 변수로 실행 |

:::quiz ansible-playbook-1
`ansible-playbook site.yml --check`은 무엇을 수행합니까?

- [ ] 플레이북을 두 번 실행
- [x] 변경 사항을 적용하지 않고 체크 모드 (드라이 - 런) 로 플레이북 실행
- [ ] 플레이북의 구문 확인
- [ ] 첫 번째 작업만 실행

`--check` 플래그는 Ansible 을 체크 모드 (드라이 - 런) 로 실행하여 실제로 변경 사항을 적용하지 않고 발생할 수 있는 작업을 시뮬레이션합니다. 이는 플레이북을 적용하기 전에 테스트하는 데 유용합니다.
:::

### 작업 옵션 및 조건문

| 명령어 | 작업 |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | 작업에 조건, 루프 및 오류 처리를 추가합니다. |

```yaml
tasks:
  - name: 패키지 설치
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: 사용자 생성
    user:
      name: webuser
      state: present
    register: user_result

  - name: 사용자 생성 결과 표시
    debug:
      msg: '사용자 생성됨: {{ user_result.changed }}'
```

### 핸들러 및 알림 (Handlers & Notifications)

| 명령어 | 작업 |
| --- | --- |
| `notify: Restart nginx` | 작업에서 알림을 받을 때 실행되는 핸들러를 정의합니다. |

```yaml
tasks:
  - name: nginx 구성 업데이트
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: nginx 재시작

handlers:
  - name: nginx 재시작
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Ansible 핸들러는 언제 실행됩니까?

- [ ] 정의된 직후
- [ ] 플레이북 시작 시
- [x] 작업에서 알림을 받은 경우에만 플레이북 끝에서
- [ ] 작업이 실행될 때마다

핸들러는 플레이북 끝에서 실행되며, 변경 사항을 발생시킨 작업에 의해 알림을 받은 경우에만 실행됩니다. 이는 구성 파일이 실제로 수정된 경우에만 서비스를 다시 시작하도록 보장합니다.
:::

## 변수 및 템플릿 (Variables & Templates)

### 변수 정의

| 명령어 | 작업 |
| --- | --- |
| `vars: { http_port: 8080 }` | 다양한 수준과 범위에서 변수를 정의합니다. |

```yaml
# 플레이북 내에서
vars:
  app_name: myapp
  app_port: 8080

# group_vars/all.yml 내에서
database_host: db.example.com
database_port: 5432

# host_vars/web1.yml 내에서
server_role: frontend
max_connections: 100

# 명령줄 변수
ansible-playbook site.yml -e "env=production"
```

### Jinja2 템플릿

| 명령어 | 작업 |
| --- | --- |
| `{{ inventory_hostname }}` | 템플릿을 사용하여 동적 구성 파일을 생성합니다. |

```jinja2
# 템플릿 파일: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# template 모듈 사용
- name: nginx 구성 배포
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: nginx 리로드
```

### 팩트 및 시스템 정보 (Facts & System Information)

| 명령어 | 작업 |
| --- | --- |
| `ansible all -m setup` | 수동으로 팩트 수집 |
| `ansible all -m setup -a "filter=ansible_eth*"` | 특정 팩트 수집 |

```bash
# 수동으로 팩트 수집
ansible all -m setup
# 특정 팩트 수집
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# 플레이북에서 팩트 사용
- name: 시스템 정보 표시
  debug:
    msg: '{{ ansible_hostname }}는 {{ ansible_distribution }}을 (를) 실행 중'

- name: OS 기반 패키지 설치
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### 볼트 및 비밀 관리 (Vault & Secrets Management)

| 명령어 | 작업 |
| --- | --- |
| `ansible-vault create secrets.yml` | 암호화된 파일 생성 |
| `ansible-vault edit secrets.yml` | 암호화된 파일 편집 |
| `ansible-vault encrypt passwords.yml` | 기존 파일 암호화 |
| `ansible-playbook site.yml --ask-vault-pass` | 볼트를 사용하여 플레이북 실행 |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | 볼트 암호 파일 사용 |

## 역할 및 구성 (Roles & Organization)

### 역할 구조

| 명령어 | 작업 |
| --- | --- |
| `ansible-galaxy init webserver` | 역할 구조 생성 |

```bash
# 역할 구조 생성
ansible-galaxy init webserver
```

```
# 역할 디렉터리 구조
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

### 플레이북에서 역할 사용

| 명령어 | 작업 |
| --- | --- |
| `roles: [common, web]` | 플레이북에서 역할에 역할을 적용합니다. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# 또는 include_role 사용
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Galaxy에서 역할 설치 |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | 특정 버전 설치 |
| `ansible-galaxy install -r requirements.yml` | 요구 사항 파일에서 설치 |
| `ansible-galaxy list` | 설치된 역할 목록 |
| `ansible-galaxy remove geerlingguy.nginx` | 역할 제거 |

### 컬렉션 (Collections)

<!-- quick: ansible-galaxy collection list -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-galaxy collection install community.general` | 컬렉션 설치 |

```bash
# 컬렉션 설치
ansible-galaxy collection install community.general
```

```yaml
# 플레이북에서 컬렉션 사용
collections:
  - community.general
tasks:
  - name: 패키지 설치
    community.general.snap:
      name: code
      state: present
```

## 디버깅 및 문제 해결 (Debugging & Troubleshooting)

### 작업 디버깅

| 명령어 | 작업 |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | 플레이북 실행을 디버그하고 문제 해결합니다. |

```yaml
# 디버그 작업 추가
- name: 변수 값 표시
  debug:
    var: my_variable
- name: 사용자 지정 메시지 표시
  debug:
    msg: '서버 {{ inventory_hostname }}는 IP {{ ansible_default_ipv4.address }}를 가짐'
```

```bash
# 자세한 실행
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # 최대 상세 수준
```

### 오류 처리 (Error Handling)

| 명령어 | 작업 |
| --- | --- |
| `failed_when: result.rc != 0` | 오류를 우아하게 처리합니다. |

```yaml
- name: 실패할 수 있는 작업
  command: /bin/false
  ignore_errors: yes

- name: rescue 를 사용한 작업
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: '작업 실패, rescue 실행 중'
  always:
    - debug:
        msg: '항상 실행됨'
```

### 테스트 및 검증 (Testing & Validation)

<!-- quick: ansible-playbook site.yml --syntax-check -->

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | 구문 확인 |
| `ansible-playbook site.yml --list-tasks` | 작업 목록 보기 |
| `ansible-playbook site.yml --list-hosts` | 호스트 목록 보기 |
| `ansible-playbook site.yml --step` | 단계별 실행 |
| `ansible-playbook site.yml --check --diff` | 체크 모드로 테스트 |

### 성능 및 최적화 (Performance & Optimization)

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | 플레이북 성능 및 실행을 최적화합니다. |

```yaml
# 병렬로 작업 실행
- name: 패키지 설치
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# 장기 실행 작업에 async 사용
- name: 장기 실행 작업
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## 모범 사례 및 팁 (Best Practices & Tips)

### 보안 모범 사례

| 명령어 | 작업 |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | 비밀번호 관리를 위해 Ansible Vault 사용 |
| `host_key_checking = False` | 호스트 키 확인은 신중하게 비활성화 |
| `ansible-playbook site.yml --limit production` | 플레이북 범위 제한 |

```bash
# 비밀번호 관리를 위해 Ansible Vault 사용
ansible-vault create group_vars/all/vault.yml
# 호스트 키 확인은 신중하게 비활성화
host_key_checking = False
# 필요한 경우에만 become 사용
become: yes
become_user: root
# 플레이북 범위 제한
ansible-playbook site.yml --limit production
```

### 코드 구성

| 명령어 | 작업 |
| --- | --- |
| `ansible-galaxy role init web` | Ansible 프로젝트를 효과적으로 구성합니다. |

```bash
# 권장 디렉터리 구조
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
# 의미 있는 이름과 문서 사용
- name: 설명이 포함된 작업 이름
  # 복잡한 로직에 대한 주석 추가
```

### 버전 관리 및 테스트

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook -i staging site.yml` | 프로덕션 전에 스테이징에서 테스트 |
| `ansible-playbook site.yml --tags "nginx,ssl"` | 선택적 실행을 위해 태그 사용 |

```bash
# 버전 관리를 위해 Git 사용
git init
git add .
git commit -m "초기 Ansible 설정"
# 프로덕션 전에 스테이징에서 테스트
ansible-playbook -i staging site.yml
# 선택적 실행을 위해 태그 사용
ansible-playbook site.yml --tags "nginx,ssl"
```

## 구성 및 고급 기능 (Configuration & Advanced Features)

### Ansible 구성

| 명령어 | 작업 |
| --- | --- |
| `ansible-config dump --only-changed` | 구성 옵션으로 Ansible 동작을 사용자 지정합니다. |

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

### 콜백 플러그인 (Callback Plugins)

| 명령어 | 작업 |
| --- | --- |
| `ansible-doc -t callback -l` | 콜백 플러그인을 사용하여 출력 및 로깅을 향상시킵니다. |

```ini
# ansible.cfg 에서 콜백 플러그인 활성화
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# 사용자 지정 콜백 구성
[callback_profile_tasks]
task_output_limit = 20
```

### 필터 및 조회 플러그인 (Filters & Lookups)

| 명령어 | 작업 |
| --- | --- |
| `{{ servers \| join(', ') }}` | 데이터 조작을 위해 Jinja2 필터 및 조회 플러그인을 사용합니다. |

```jinja2
# 템플릿의 일반적인 필터
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# 조회 플러그인
- name: 파일 내용 읽기
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: 환경 변수
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### 동적 인벤토리 (Dynamic Inventories)

| 명령어 | 작업 |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | AWS EC2 동적 인벤토리 |
| `ansible-playbook -i docker.yml site.yml` | Docker 동적 인벤토리 |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | 사용자 지정 인벤토리 스크립트 |

## 관련 링크 (Relevant Links)

- [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
- [Shell 치트 시트](./shell.md)
- [DevOps 치트 시트](./devops.md)
- [Docker 치트 시트](./docker.md)
- [Kubernetes 치트 시트](./kubernetes.md)
- [Python 치트 시트](https://labex.io/pythoncheatsheet/ko)
