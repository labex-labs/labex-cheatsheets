---
reference: commands
title: 'Ansible チートシート | LabEx'
description: 'この包括的なチートシートで Ansible 自動化を学習。Ansible プレイブック、モジュール、インベントリ管理、構成管理、インフラストラクチャ自動化のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Ansible チートシート

> [ハンズオンラボで Ansible を学ぶ](https://labex.io/ja/learn/ansible)
>
> ハンズオンラボと実世界のシナリオを通じて、Ansible インフラストラクチャ自動化を学びます。LabEx は、必須のプレイブック作成、インベントリ管理、モジュール使用、ロール編成を網羅した包括的な Ansible コースを提供します。DevOps ワークフローのための構成管理とインフラストラクチャ自動化を習得します。

## インストールとセットアップ

### Ubuntu/Debian: `apt install ansible`

| コマンド | 操作 |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Ansible リポジトリを追加 |
| `sudo apt-get update` | パッケージリストを更新 |
| `sudo apt-get install ansible` | Ansible をインストール |
| `ansible --version` | インストールを確認 |

### CentOS/RHEL: `yum install ansible`

| コマンド | 操作 |
| --- | --- |
| `sudo yum install epel-release -y` | EPEL リポジトリをインストール |
| `sudo yum install ansible -y` | Ansible をインストール |
| `ansible --version` | インストールを確認 |

### macOS: `brew install ansible`

| コマンド | 操作 |
| --- | --- |
| `brew install ansible` | Homebrew を使用してインストール |
| `ansible --version` | インストールを確認 |

### 設定：`/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| コマンド | 操作 |
| --- | --- |
| `ansible-config list` | 現在の設定を表示 |
| `ansible-config view` | 有効な設定を表示 |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | カスタム設定ファイル |

### SSH セットアップ：キーベース認証

| コマンド | 操作 |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | SSH キーを生成 |
| `ssh-copy-id user@hostname` | 公開鍵をリモートホストにコピー |
| `ssh user@hostname` | SSH 接続をテスト |

### 環境セットアップ

| コマンド | 操作 |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | インベントリファイルの位置を設定 |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | ホストキーチェックを設定 |
| `export ANSIBLE_REMOTE_USER=ubuntu` | リモートユーザーを設定 |

## インベントリ管理

### 基本インベントリ：`/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| コマンド | 操作 |
| --- | --- |
| `ansible-inventory --graph` | ホストグループは、角括弧内にグループ名を与えることで作成できます。 |

```ini
# 基本ホストファイル (INI 形式)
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

### YAML インベントリ形式

| コマンド | 操作 |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | インベントリファイルは INI 形式または YAML 形式にできます。 |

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

### ホスト変数とグループ

| コマンド | 操作 |
| --- | --- |
| `ansible-inventory --host web1` | ホスト固有の変数とグループ構成を定義します。 |

```ini
# 変数を持つインベントリ
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# インベントリをテスト
ansible-inventory --list
ansible-inventory --graph
```

## アドホックコマンド

### 基本コマンド構造

| コマンド | 操作 |
| --- | --- |
| `ansible all -m ping` | 接続性をテスト |
| `ansible webservers -m ping` | 特定のグループを確認 |
| `ansible all -m command -a "uptime"` | 全ホストでコマンドを実行 |
| `ansible all -m command -a "systemctl status nginx" --become` | sudo 権限で実行 |

:::quiz ansible-command-1
`ansible all -m ping` は何を行いますか？

- [ ] ICMP ping を使用してネットワーク接続性をテストする
- [ ] 全ホストに ping パッケージをインストールする
- [x] インベントリ内の全ホストへの Ansible 接続性をテストする
- [ ] ホストがオンラインかどうかを確認する

Ansible の `ping` モジュールは ICMP を使用しません。これは、Ansible がホストに接続し、Python を実行し、結果を返すことができることを検証するためのテストモジュールです。接続性と構成の検証に使用されます。
:::

### ファイル操作

| コマンド | 操作 |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | ディレクトリを作成 |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | ファイルを作成 |
| `ansible all -m file -a "path=/tmp/test state=absent"` | ファイル/ディレクトリを削除 |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | シンボリックリンクを作成 |

### パッケージ管理

| コマンド | 操作 |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | パッケージをインストール (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | パッケージをインストール (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | 全パッケージを更新 |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | パッケージを削除 |

### サービス管理

| コマンド | 操作 |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | サービスを開始 |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | サービスを停止 |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | サービスを再起動 |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | ブート時にサービスを有効化 |

## プレイブックとタスク

### 基本的なプレイブック構造

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | どのタスクを実行し、どのホストで実行するかを定義する YAML ファイル。 |

```yaml
---
- name: Web サーバー設定
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: nginx をインストール
      apt:
        name: nginx
        state: present

    - name: nginx サービスを開始
      service:
        name: nginx
        state: started
        enabled: yes
```

### プレイブックの実行

<!-- quick: ansible-playbook site.yml --list-tasks -->

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook site.yml` | プレイブックを実行 |
| `ansible-playbook -i inventory.yml site.yml` | 特定のインベントリで実行 |
| `ansible-playbook site.yml --check` | ドライラン (チェックモード) |
| `ansible-playbook site.yml --limit webservers` | 特定のホストで実行 |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | 追加変数を指定して実行 |

:::quiz ansible-playbook-1
`ansible-playbook site.yml --check` は何を行いますか？

- [ ] プレイブックを 2 回実行する
- [x] 変更を加えることなくチェックモード (ドライラン) でプレイブックを実行する
- [ ] プレイブックの構文をチェックする
- [ ] 最初のタスクのみを実行する

`--check` フラグは、Ansible をチェックモード (ドライラン) で実行し、実際に変更を加えることなく何が起こるかをシミュレートします。これは、適用前にプレイブックをテストするのに役立ちます。
:::

### タスクオプションと条件分岐

| コマンド | 操作 |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | 条件、ループ、エラー処理をタスクに追加します。 |

```yaml
tasks:
  - name: パッケージをインストール
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: ユーザーを作成
    user:
      name: webuser
      state: present
    register: user_result

  - name: ユーザー作成結果を表示
    debug:
      msg: 'ユーザー作成済み：{{ user_result.changed }}'
```

### ハンドラと通知

| コマンド | 操作 |
| --- | --- |
| `notify: Restart nginx` | タスクによって通知されたときに実行されるハンドラを定義します。 |

```yaml
tasks:
  - name: nginx 設定を更新
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: nginx を再起動

handlers:
  - name: nginx を再起動
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Ansible のハンドラはいつ実行されますか？

- [ ] 定義直後に実行される
- [ ] プレイブックの開始時に実行される
- [x] プレイブックの最後に、タスクによって通知された場合にのみ実行される
- [ ] タスクが実行されるたびに実行される

ハンドラはプレイブックの最後に実行され、タスクによって何かが変更された場合にのみ通知された場合に実行されます。これにより、設定ファイルが実際に変更された場合にのみサービスが再起動されることが保証されます。
:::

## 変数とテンプレート

### 変数の定義

| コマンド | 操作 |
| --- | --- |
| `vars: { http_port: 8080 }` | 異なるレベルとスコープで変数を定義します。 |

```yaml
# プレイブック内
vars:
  app_name: myapp
  app_port: 8080

# group_vars/all.yml 内
database_host: db.example.com
database_port: 5432

# host_vars/web1.yml 内
server_role: frontend
max_connections: 100

# コマンドライン変数
ansible-playbook site.yml -e "env=production"
```

### Jinja2 テンプレート

| コマンド | 操作 |
| --- | --- |
| `{{ inventory_hostname }}` | テンプレートを使用して動的な設定ファイルを作成します。 |

```jinja2
# テンプレートファイル: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# template モジュールを使用
- name: nginx 設定をデプロイ
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: nginx をリロード
```

### Fact とシステム情報

| コマンド | 操作 |
| --- | --- |
| `ansible all -m setup` | Fact を手動で収集 |
| `ansible all -m setup -a "filter=ansible_eth*"` | 特定の Fact を収集 |

```bash
# Fact を手動で収集
ansible all -m setup
# 特定の Fact を収集
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# プレイブックで Fact を使用
- name: システム情報を表示
  debug:
    msg: '{{ ansible_hostname }} は {{ ansible_distribution }} を実行中'

- name: OS に基づいてパッケージをインストール
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault とシークレット管理

| コマンド | 操作 |
| --- | --- |
| `ansible-vault create secrets.yml` | 暗号化されたファイルを作成 |
| `ansible-vault edit secrets.yml` | 暗号化されたファイルを編集 |
| `ansible-vault encrypt passwords.yml` | 既存のファイルを暗号化 |
| `ansible-playbook site.yml --ask-vault-pass` | Vault でプレイブックを実行 |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Vault パスワードファイルを使用 |

## ロールと編成

### ロールの構造

| コマンド | 操作 |
| --- | --- |
| `ansible-galaxy init webserver` | ロール構造を作成 |

```bash
# ロール構造を作成
ansible-galaxy init webserver
```

```
# ロールディレクトリ構造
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

### プレイブックでのロールの使用

| コマンド | 操作 |
| --- | --- |
| `roles: [common, web]` | プレイブック内でロールをホストに適用します。 |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# または include_role を使用
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| コマンド | 操作 |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Galaxy からロールをインストール |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | 特定のバージョンをインストール |
| `ansible-galaxy install -r requirements.yml` | 要件ファイルからインストール |
| `ansible-galaxy list` | インストールされているロールを一覧表示 |
| `ansible-galaxy remove geerlingguy.nginx` | ロールを削除 |

### コレクション

<!-- quick: ansible-galaxy collection list -->

| コマンド | 操作 |
| --- | --- |
| `ansible-galaxy collection install community.general` | コレクションをインストール |

```bash
# コレクションをインストール
ansible-galaxy collection install community.general
```

```yaml
# プレイブックでコレクションを使用
collections:
  - community.general
tasks:
  - name: パッケージをインストール
    community.general.snap:
      name: code
      state: present
```

## デバッグとトラブルシューティング

### タスクのデバッグ

| コマンド | 操作 |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | プレイブックの実行をデバッグおよびトラブルシューティングします。 |

```yaml
# デバッグタスクを追加
- name: 変数の値を表示
  debug:
    var: my_variable
- name: カスタムメッセージを表示
  debug:
    msg: 'ホスト {{ inventory_hostname }} は IP {{ ansible_default_ipv4.address }} を持つ'
```

```bash
# 詳細な実行
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # 最大の詳細度
```

### エラー処理

| コマンド | 操作 |
| --- | --- |
| `failed_when: result.rc != 0` | エラーを適切に処理し、正常に実行できるようにします。 |

```yaml
- name: 失敗する可能性のあるタスク
  command: /bin/false
  ignore_errors: yes

- name: rescue を持つタスク
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'タスクが失敗したため、rescue を実行'
  always:
    - debug:
        msg: 'これは常に実行されます'
```

### テストと検証

<!-- quick: ansible-playbook site.yml --syntax-check -->

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | 構文チェック |
| `ansible-playbook site.yml --list-tasks` | タスクを一覧表示 |
| `ansible-playbook site.yml --list-hosts` | ホストを一覧表示 |
| `ansible-playbook site.yml --step` | ステップ実行 |
| `ansible-playbook site.yml --check --diff` | チェックモードでテスト |

### パフォーマンスと最適化

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | プレイブックのパフォーマンスと実行を最適化します。 |

```yaml
# タスクを並列で実行
- name: パッケージをインストール
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# 長時間実行されるタスクに async を使用
- name: 長時間実行されるタスク
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## ベストプラクティスとヒント

### セキュリティのベストプラクティス

| コマンド | 操作 |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Ansible Vault でシークレットを使用 |
| `host_key_checking = False` | ホストキーチェックを慎重に無効化 |
| `ansible-playbook site.yml --limit production` | プレイブックのスコープを制限 |

```bash
# Ansible Vault でシークレットを使用
ansible-vault create group_vars/all/vault.yml
# ホストキーチェックを慎重に無効化
host_key_checking = False
# 必要な場合にのみ become を使用
become: yes
become_user: root
# プレイブックのスコープを制限
ansible-playbook site.yml --limit production
```

### コードの編成

| コマンド | 操作 |
| --- | --- |
| `ansible-galaxy role init web` | Ansible プロジェクトを効果的に構成します。 |

```bash
# 推奨されるディレクトリ構造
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
# 意味のある名前とドキュメントを使用
- name: 説明的なタスク名
  # 複雑なロジックにはコメントを追加
```

### バージョン管理とテスト

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook -i staging site.yml` | 本番環境の前にステージングでテスト |
| `ansible-playbook site.yml --tags "nginx,ssl"` | 選択的実行のためにタグを使用 |

```bash
# バージョン管理に Git を使用
git init
git add .
git commit -m "初期 Ansible 設定"
# 本番環境の前にステージングでテスト
ansible-playbook -i staging site.yml
# 選択的実行のためにタグを使用
ansible-playbook site.yml --tags "nginx,ssl"
```

## 設定と高度な機能

### Ansible 設定

| コマンド | 操作 |
| --- | --- |
| `ansible-config dump --only-changed` | 設定オプションを使用して Ansible の動作をカスタマイズします。 |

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

### コールバックプラグイン

| コマンド | 操作 |
| --- | --- |
| `ansible-doc -t callback -l` | コールバックプラグインを使用して出力とロギングを強化します。 |

```ini
# ansible.cfg でコールバックプラグインを有効化
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# カスタムコールバック設定
[callback_profile_tasks]
task_output_limit = 20
```

### フィルターとルックアップ

| コマンド | 操作 |
| --- | --- |
| `{{ servers \| join(', ') }}` | Jinja2 フィルターとルックアッププラグインを使用してデータを操作します。 |

```jinja2
# テンプレート内の一般的なフィルター
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# ルックアッププラグイン
- name: ファイル内容を読み込む
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: 環境変数
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### 動的インベントリ

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | AWS EC2 動的インベントリ |
| `ansible-playbook -i docker.yml site.yml` | Docker 動的インベントリ |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | カスタムインベントリスクリプト |

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
