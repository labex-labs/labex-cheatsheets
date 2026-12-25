---
reference: commands
title: 'Шпаргалка Ansible | LabEx'
description: 'Изучите автоматизацию Ansible с помощью этой подробной шпаргалки. Краткий справочник по плейбукам Ansible, модулям, управлению инвентаризацией, настройке конфигурации и автоматизации инфраструктуры.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Шпаргалка по Ansible

> [Изучите Ansible с практическими лабораторными работами](https://labex.io/ru/learn/ansible)
>
> Изучите автоматизацию инфраструктуры с помощью Ansible посредством практических лабораторных работ и сценариев из реального мира. LabEx предлагает комплексные курсы по Ansible, охватывающие создание основных плейбуков, управление инвентаризацией, использование модулей и организацию ролей. Освойте управление конфигурацией и автоматизацию инфраструктуры для рабочих процессов DevOps.

## Установка и Настройка

### Ubuntu/Debian: `apt install ansible`

| Команда | Действие |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Добавить репозиторий Ansible |
| `sudo apt-get update` | Обновить списки пакетов |
| `sudo apt-get install ansible` | Установить Ansible |
| `ansible --version` | Проверить установку |

### CentOS/RHEL: `yum install ansible`

| Команда | Действие |
| --- | --- |
| `sudo yum install epel-release -y` | Установить репозиторий EPEL |
| `sudo yum install ansible -y` | Установить Ansible |
| `ansible --version` | Проверить установку |

### macOS: `brew install ansible`

| Команда | Действие |
| --- | --- |
| `brew install ansible` | Установить с помощью Homebrew |
| `ansible --version` | Проверить установку |

### Конфигурация: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Команда | Действие |
| --- | --- |
| `ansible-config list` | Просмотреть текущую конфигурацию |
| `ansible-config view` | Просмотреть действующую конфигурацию |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | Пользовательский конфигурационный файл |

### Настройка SSH: Аутентификация по ключу

| Команда | Действие |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | Сгенерировать SSH-ключ |
| `ssh-copy-id user@hostname` | Скопировать открытый ключ на удаленные хосты |
| `ssh user@hostname` | Проверить SSH-соединение |

### Настройка Окружения

| Команда | Действие |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | Установить расположение файла инвентаризации |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Отключить проверку ключа хоста |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Установить удаленного пользователя |

## Управление Инвентаризацией

### Базовая Инвентаризация: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Команда | Действие |
| --- | --- |
| `ansible-inventory --graph` | Группы хостов можно создавать, указывая имя группы в квадратных скобках. |

```ini
# Базовый файл хостов (формат INI)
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

### Формат Инвентаризации YAML

| Команда | Действие |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Файлы инвентаризации могут быть в формате INI или YAML. |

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

### Переменные Хоста и Группы

| Команда | Действие |
| --- | --- |
| `ansible-inventory --host web1` | Определение переменных, специфичных для хоста, и конфигурации группы. |

```ini
# Инвентаризация с переменными
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Проверить инвентаризацию
ansible-inventory --list
ansible-inventory --graph
```

## Ad-Hoc Команды

### Базовая Структура Команды

| Команда | Действие |
| --- | --- |
| `ansible all -m ping` | Проверить подключение |
| `ansible webservers -m ping` | Проверить конкретную группу |
| `ansible all -m command -a "uptime"` | Выполнить команду на всех хостах |
| `ansible all -m command -a "systemctl status nginx" --become` | Выполнить с привилегиями sudo |

:::quiz ansible-command-1
Что делает команда `ansible all -m ping`?

- [ ] Проверяет сетевое подключение с помощью ICMP ping
- [ ] Устанавливает пакет ping на всех хостах
- [x] Проверяет подключение Ansible ко всем хостам в инвентаризации
- [ ] Проверяет, находятся ли хосты в сети

Модуль `ping` в Ansible не использует ICMP. Это тестовый модуль, который проверяет, может ли Ansible подключаться к хостам, выполнять Python и возвращать результаты. Он используется для проверки подключения и конфигурации.
:::

### Операции с Файлами

| Команда | Действие |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Создать каталог |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Создать файл |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Удалить файл/каталог |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Создать символическую ссылку |

### Управление Пакетами

| Команда | Действие |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Установить пакет (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Установить пакет (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Обновить все пакеты |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Удалить пакет |

### Управление Службами

| Команда | Действие |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Запустить службу |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Остановить службу |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Перезапустить службу |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Включить службу при загрузке |

## Плейбуки и Задачи

### Базовая Структура Плейбука

| Команда | Действие |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | YAML-файлы, определяющие, какие задачи должны быть выполнены и на каких хостах. |

```yaml
---
- name: Настройка веб-сервера
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: Установить nginx
      apt:
        name: nginx
        state: present

    - name: Запустить службу nginx
      service:
        name: nginx
        state: started
        enabled: yes
```

### Запуск Плейбуков

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Команда | Действие |
| --- | --- |
| `ansible-playbook site.yml` | Запустить плейбук |
| `ansible-playbook -i inventory.yml site.yml` | Запустить с указанной инвентаризацией |
| `ansible-playbook site.yml --check` | Сухой запуск (режим проверки) |
| `ansible-playbook site.yml --limit webservers` | Запустить на определенных хостах |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Запустить с дополнительными переменными |

:::quiz ansible-playbook-1
Что делает команда `ansible-playbook site.yml --check`?

- [ ] Запускает плейбук дважды
- [x] Запускает плейбук в режиме проверки (сухой запуск) без внесения изменений
- [ ] Проверяет синтаксис плейбука
- [ ] Запускает только первую задачу

Флаг `--check` запускает Ansible в режиме проверки (сухой запуск), который имитирует то, что произойдет, не внося фактических изменений. Это полезно для тестирования плейбуков перед их применением.
:::

### Опции Задач и Условные Операторы

| Команда | Действие |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Добавление условий, циклов и обработки ошибок к задачам. |

```yaml
tasks:
  - name: Установить пакеты
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Создать пользователя
    user:
      name: webuser
      state: present
    register: user_result

  - name: Показать результат создания пользователя
    debug:
      msg: 'Пользователь создан: {{ user_result.changed }}'
```

### Обработчики (Handlers) и Уведомления

| Команда | Действие |
| --- | --- |
| `notify: Restart nginx` | Определение обработчиков, которые выполняются при получении уведомления от задач. |

```yaml
tasks:
  - name: Обновить конфигурацию nginx
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: перезапустить nginx

handlers:
  - name: перезапустить nginx
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Когда выполняются обработчики Ansible?

- [ ] Немедленно после определения
- [ ] В начале плейбука
- [x] В конце плейбука, только если получено уведомление от задачи
- [ ] Каждый раз, когда выполняется задача

Обработчики выполняются в конце плейбука, и только если они были уведомлены задачей, которая внесла изменения. Это гарантирует, что службы перезапускаются только при фактическом изменении конфигурационных файлов.
:::

## Переменные и Шаблоны

### Определение Переменных

| Команда | Действие |
| --- | --- |
| `vars: { http_port: 8080 }` | Определение переменных на разных уровнях и в разных областях видимости. |

```yaml
# В плейбуке
vars:
  app_name: myapp
  app_port: 8080

# В group_vars/all.yml
database_host: db.example.com
database_port: 5432

# В host_vars/web1.yml
server_role: frontend
max_connections: 100

# Переменные командной строки
ansible-playbook site.yml -e "env=production"
```

### Шаблоны Jinja2

| Команда | Действие |
| --- | --- |
| `{{ inventory_hostname }}` | Создание динамических конфигурационных файлов с использованием шаблонов. |

```jinja2
# Файл шаблона: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Использование модуля template
- name: Развернуть конфигурацию nginx
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: перезагрузить nginx
```

### Факты и Системная Информация

| Команда | Действие |
| --- | --- |
| `ansible all -m setup` | Собрать факты вручную |
| `ansible all -m setup -a "filter=ansible_eth*"` | Собрать определенные факты |

```bash
# Собрать факты вручную
ansible all -m setup
# Собрать определенные факты
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Использование фактов в плейбуках
- name: Показать информацию о системе
  debug:
    msg: '{{ ansible_hostname }} работает на {{ ansible_distribution }}'

- name: Установить пакет в зависимости от ОС
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Хранилище (Vault) и Управление Секретами

| Команда | Действие |
| --- | --- |
| `ansible-vault create secrets.yml` | Создать зашифрованный файл |
| `ansible-vault edit secrets.yml` | Редактировать зашифрованный файл |
| `ansible-vault encrypt passwords.yml` | Зашифровать существующий файл |
| `ansible-playbook site.yml --ask-vault-pass` | Запустить плейбук с хранилищем |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Использовать файл пароля хранилища |

## Роли и Организация

### Структура Роли

| Команда | Действие |
| --- | --- |
| `ansible-galaxy init webserver` | Создать структуру роли |

```bash
# Создать структуру роли
ansible-galaxy init webserver
```

```
# Структура каталогов роли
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

### Использование Ролей в Плейбуках

| Команда | Действие |
| --- | --- |
| `roles: [common, web]` | Применение ролей к хостам в ваших плейбуках. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# Или с include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Команда | Действие |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Установить роль из Galaxy |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Установить определенную версию |
| `ansible-galaxy install -r requirements.yml` | Установить из файла требований |
| `ansible-galaxy list` | Показать установленные роли |
| `ansible-galaxy remove geerlingguy.nginx` | Удалить роль |

### Коллекции

<!-- quick: ansible-galaxy collection list -->

| Команда | Действие |
| --- | --- |
| `ansible-galaxy collection install community.general` | Установить коллекцию |

```bash
# Установить коллекцию
ansible-galaxy collection install community.general
```

```yaml
# Использование коллекции в плейбуке
collections:
  - community.general
tasks:
  - name: Установить пакет
    community.general.snap:
      name: code
      state: present
```

## Отладка и Устранение Неполадок

### Отладка Задач

| Команда | Действие |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Отладка и устранение неполадок при выполнении плейбуков. |

```yaml
# Добавить отладочные задачи
- name: Показать значение переменной
  debug:
    var: my_variable
- name: Показать настраиваемое сообщение
  debug:
    msg: 'Хост {{ inventory_hostname }} использует IP {{ ansible_default_ipv4.address }}'
```

```bash
# Подробное выполнение
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Максимальная детализация
```

### Обработка Ошибок

| Команда | Действие |
| --- | --- |
| `failed_when: result.rc != 0` | Обработка ошибок и сбоев с помощью резервных механизмов. |

```yaml
- name: Задача, которая может завершиться неудачей
  command: /bin/false
  ignore_errors: yes

- name: Задача с резервным блоком (rescue)
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'Задача не удалась, выполняется резервный блок'
  always:
    - debug:
        msg: 'Это выполняется всегда'
```

### Тестирование и Валидация

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Команда | Действие |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Проверить синтаксис |
| `ansible-playbook site.yml --list-tasks` | Показать задачи |
| `ansible-playbook site.yml --list-hosts` | Показать хосты |
| `ansible-playbook site.yml --step` | Пошаговое выполнение |
| `ansible-playbook site.yml --check --diff` | Тест в режиме проверки |

### Производительность и Оптимизация

| Команда | Действие |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Оптимизация производительности и выполнения плейбуков. |

```yaml
# Выполнять задачи параллельно
- name: Установить пакеты
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Использовать async для длительных задач
- name: Длительная задача
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Лучшие Практики и Советы

### Рекомендации по Безопасности

| Команда | Действие |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Использовать Ansible Vault для секретов |
| `host_key_checking = False` | Осторожно отключать проверку ключа хоста |
| `ansible-playbook site.yml --limit production` | Ограничить область действия плейбука |

```bash
# Использовать Ansible Vault для секретов
ansible-vault create group_vars/all/vault.yml
# Осторожно отключать проверку ключа хоста
host_key_checking = False
# Использовать become только при необходимости
become: yes
become_user: root
# Ограничить область действия плейбука
ansible-playbook site.yml --limit production
```

### Организация Кода

| Команда | Действие |
| --- | --- |
| `ansible-galaxy role init web` | Эффективная структура проектов Ansible. |

```bash
# Рекомендуемая структура каталогов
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
# Использовать осмысленные имена и документацию
- name: Описательное имя задачи
  # Добавить комментарии для сложной логики
```

### Контроль Версий и Тестирование

| Команда | Действие |
| --- | --- |
| `ansible-playbook -i staging site.yml` | Тестировать на staging перед production |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Использовать теги для выборочного выполнения |

```bash
# Использовать Git для контроля версий
git init
git add .
git commit -m "Initial Ansible setup"
# Тестировать на staging перед production
ansible-playbook -i staging site.yml
# Использовать теги для выборочного выполнения
ansible-playbook site.yml --tags "nginx,ssl"
```

## Конфигурация и Расширенные Возможности

### Конфигурация Ansible

| Команда | Действие |
| --- | --- |
| `ansible-config dump --only-changed` | Настройка поведения Ansible с помощью конфигурационных опций. |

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

### Плагины Обратного Вызова (Callback Plugins)

| Команда | Действие |
| --- | --- |
| `ansible-doc -t callback -l` | Улучшение вывода и логирования с помощью плагинов обратного вызова. |

```ini
# Включение плагинов обратного вызова в ansible.cfg
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Настройка пользовательского обратного вызова
[callback_profile_tasks]
task_output_limit = 20
```

### Фильтры и Поисковые Запросы (Lookup Plugins)

| Команда | Действие |
| --- | --- |
| `{{ servers \| join(', ') }}` | Использование фильтров Jinja2 и плагинов поиска для манипулирования данными. |

```jinja2
# Общие фильтры в шаблонах
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Плагины поиска
- name: Прочитать содержимое файла
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Переменная окружения
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Динамические Инвентаризации

| Команда | Действие |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | Динамическая инвентаризация AWS EC2 |
| `ansible-playbook -i docker.yml site.yml` | Динамическая инвентаризация Docker |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Пользовательский скрипт инвентаризации |

## Соответствующие Ссылки

- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по DevOps](./devops.md)
- [Шпаргалка по Docker](./docker.md)
- [Шпаргалка по Kubernetes](./kubernetes.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
