---
reference: commands
title: 'Guia Rápido Ansible | LabEx'
description: 'Aprenda automação Ansible com este guia completo. Referência rápida para playbooks, módulos, gerenciamento de inventário, configuração e automação de infraestrutura Ansible.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Folha de Dicas Ansible

> [Aprenda Ansible com Laboratórios Práticos](https://labex.io/pt/learn/ansible)
>
> Aprenda automação de infraestrutura com Ansible através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de Ansible cobrindo criação essencial de playbooks, gerenciamento de inventário, uso de módulos e organização de funções. Domine o gerenciamento de configuração e a automação de infraestrutura para fluxos de trabalho DevOps.

## Instalação e Configuração

### Ubuntu/Debian: `apt install ansible`

| Comando | Ação |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Adicionar repositório Ansible |
| `sudo apt-get update` | Atualizar listas de pacotes |
| `sudo apt-get install ansible` | Instalar Ansible |
| `ansible --version` | Verificar instalação |

### CentOS/RHEL: `yum install ansible`

| Comando | Ação |
| --- | --- |
| `sudo yum install epel-release -y` | Instalar repositório EPEL |
| `sudo yum install ansible -y` | Instalar Ansible |
| `ansible --version` | Verificar instalação |

### macOS: `brew install ansible`

| Comando | Ação |
| --- | --- |
| `brew install ansible` | Instalar usando Homebrew |
| `ansible --version` | Verificar instalação |

### Configuração: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Comando | Ação |
| --- | --- |
| `ansible-config list` | Visualizar configuração atual |
| `ansible-config view` | Visualizar configuração efetiva |
| `export ANSIBLE_CONFIG=/caminho/para/ansible.cfg` | Arquivo de configuração personalizado |

### Configuração SSH: Autenticação Baseada em Chave

| Comando | Ação |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | Gerar chave SSH |
| `ssh-copy-id user@hostname` | Copiar chave pública para hosts remotos |
| `ssh user@hostname` | Testar conexão SSH |

### Configuração do Ambiente

| Comando | Ação |
| --- | --- |
| `export ANSIBLE_INVENTORY=/caminho/para/inventario` | Definir localização do arquivo de inventário |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Definir verificação de chave de host |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Definir usuário remoto |

## Gerenciamento de Inventário

### Inventário Básico: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Comando | Ação |
| --- | --- |
| `ansible-inventory --graph` | Grupos de hosts podem ser criados dando um nome de grupo entre colchetes. |

```ini
# Arquivo de hosts básico (formato INI)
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

### Formato de Inventário YAML

| Comando | Ação |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Arquivos de inventário podem estar nos formatos INI ou YAML. |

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

### Variáveis de Host e Grupos

| Comando | Ação |
| --- | --- |
| `ansible-inventory --host web1` | Defina variáveis específicas de host e configurações de grupo. |

```ini
# Inventário com variáveis
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Testar inventário
ansible-inventory --list
ansible-inventory --graph
```

## Comandos Ad-Hoc

### Estrutura Básica do Comando

| Comando | Ação |
| --- | --- |
| `ansible all -m ping` | Testar conectividade |
| `ansible webservers -m ping` | Verificar grupo específico |
| `ansible all -m command -a "uptime"` | Executar comando em todos os hosts |
| `ansible all -m command -a "systemctl status nginx" --become` | Executar com privilégios sudo |

:::quiz ansible-command-1
O que `ansible all -m ping` faz?

- [ ] Testa a conectividade de rede usando ping ICMP
- [ ] Instala o pacote ping em todos os hosts
- [x] Testa a conectividade do Ansible com todos os hosts no inventário
- [ ] Verifica se os hosts estão online

O módulo `ping` no Ansible não usa ICMP. É um módulo de teste que verifica se o Ansible pode se conectar aos hosts, executar Python e retornar resultados. É usado para verificar conectividade e configuração.
:::

### Operações de Arquivo

| Comando | Ação |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Criar diretório |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Criar arquivo |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Excluir arquivo/diretório |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Criar link simbólico |

### Gerenciamento de Pacotes

| Comando | Ação |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Instalar pacote (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Instalar pacote (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Atualizar todos os pacotes |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Remover pacote |

### Gerenciamento de Serviços

| Comando | Ação |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Iniciar serviço |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Parar serviço |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Reiniciar serviço |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Habilitar serviço na inicialização |

## Playbooks e Tarefas

### Estrutura Básica do Playbook

| Comando | Ação |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | Arquivos YAML que definem quais tarefas devem ser executadas e em quais hosts. |

```yaml
---
- name: Configuração do servidor web
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: Instalar nginx
      apt:
        name: nginx
        state: present

    - name: Iniciar serviço nginx
      service:
        name: nginx
        state: started
        enabled: yes
```

### Executando Playbooks

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Comando | Ação |
| --- | --- |
| `ansible-playbook site.yml` | Executar playbook |
| `ansible-playbook -i inventory.yml site.yml` | Executar com inventário específico |
| `ansible-playbook site.yml --check` | Simulação (modo de verificação) |
| `ansible-playbook site.yml --limit webservers` | Executar em hosts específicos |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Executar com variáveis extras |

:::quiz ansible-playbook-1
O que `ansible-playbook site.yml --check` faz?

- [ ] Executa o playbook duas vezes
- [x] Executa o playbook em modo de verificação (simulação) sem fazer alterações
- [ ] Verifica a sintaxe do playbook
- [ ] Executa apenas a primeira tarefa

O flag `--check` executa o Ansible em modo de verificação (simulação), que simula o que aconteceria sem realmente fazer alterações. Isso é útil para testar playbooks antes de aplicá-los.
:::

### Opções de Tarefa e Condicionais

| Comando | Ação |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Adicione condições, loops e tratamento de erros às tarefas. |

```yaml
tasks:
  - name: Instalar pacotes
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Criar usuário
    user:
      name: webuser
      state: present
    register: user_result

  - name: Mostrar resultado da criação do usuário
    debug:
      msg: 'Usuário criado: {{ user_result.changed }}'
```

### Handlers e Notificações

| Comando | Ação |
| --- | --- |
| `notify: Restart nginx` | Defina handlers que são executados quando notificados por tarefas. |

```yaml
tasks:
  - name: Atualizar configuração nginx
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: reiniciar nginx

handlers:
  - name: reiniciar nginx
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Quando os handlers do Ansible são executados?

- [ ] Imediatamente após serem definidos
- [ ] No início do playbook
- [x] No final do playbook, apenas se notificados por uma tarefa
- [ ] Toda vez que uma tarefa é executada

Handlers são executados no final do playbook, e somente se forem notificados por uma tarefa que alterou algo. Isso garante que os serviços sejam reiniciados apenas quando os arquivos de configuração são realmente modificados.
:::

## Variáveis e Templates

### Definição de Variáveis

| Comando | Ação |
| --- | --- |
| `vars: { http_port: 8080 }` | Defina variáveis em diferentes níveis e escopos. |

```yaml
# No playbook
vars:
  app_name: myapp
  app_port: 8080

# Em group_vars/all.yml
database_host: db.example.com
database_port: 5432

# Em host_vars/web1.yml
server_role: frontend
max_connections: 100

# Variáveis de linha de comando
ansible-playbook site.yml -e "env=production"
```

### Templates Jinja2

| Comando | Ação |
| --- | --- |
| `{{ inventory_hostname }}` | Crie arquivos de configuração dinâmicos usando templates. |

```jinja2
# Arquivo de template: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Usando o módulo template
- name: Implantar configuração nginx
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: recarregar nginx
```

### Fatos e Informações do Sistema

| Comando | Ação |
| --- | --- |
| `ansible all -m setup` | Coletar fatos manualmente |
| `ansible all -m setup -a "filter=ansible_eth*"` | Coletar fatos específicos |

```bash
# Coletar fatos manualmente
ansible all -m setup
# Coletar fatos específicos
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Usar fatos em playbooks
- name: Mostrar informações do sistema
  debug:
    msg: '{{ ansible_hostname }} executa {{ ansible_distribution }}'

- name: Instalar pacote baseado no SO
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Cofre (Vault) e Gerenciamento de Segredos

| Comando | Ação |
| --- | --- |
| `ansible-vault create secrets.yml` | Criar arquivo criptografado |
| `ansible-vault edit secrets.yml` | Editar arquivo criptografado |
| `ansible-vault encrypt passwords.yml` | Criptografar arquivo existente |
| `ansible-playbook site.yml --ask-vault-pass` | Executar playbook com cofre |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Usar arquivo de senha do cofre |

## Funções (Roles) e Organização

### Estrutura de Função

| Comando | Ação |
| --- | --- |
| `ansible-galaxy init webserver` | Criar estrutura de função |

```bash
# Criar estrutura de função
ansible-galaxy init webserver
```

```
# Estrutura de diretório da função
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

### Usando Funções em Playbooks

| Comando | Ação |
| --- | --- |
| `roles: [common, web]` | Aplique funções aos hosts em seus playbooks. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# Ou com include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Comando | Ação |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Instalar função do Galaxy |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Instalar versão específica |
| `ansible-galaxy install -r requirements.yml` | Instalar de arquivo de requisitos |
| `ansible-galaxy list` | Listar funções instaladas |
| `ansible-galaxy remove geerlingguy.nginx` | Remover função |

### Coleções (Collections)

<!-- quick: ansible-galaxy collection list -->

| Comando | Ação |
| --- | --- |
| `ansible-galaxy collection install community.general` | Instalar coleção |

```bash
# Instalar coleção
ansible-galaxy collection install community.general
```

```yaml
# Usar coleção no playbook
collections:
  - community.general
tasks:
  - name: Instalar pacote
    community.general.snap:
      name: code
      state: present
```

## Depuração e Solução de Problemas

### Depurando Tarefas

| Comando | Ação |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Depure e solucione problemas na execução do playbook. |

```yaml
# Adicionar tarefas de depuração
- name: Mostrar valor da variável
  debug:
    var: my_variable
- name: Mostrar mensagem personalizada
  debug:
    msg: 'O host {{ inventory_hostname }} executa IP {{ ansible_default_ipv4.address }}'
```

```bash
# Execução detalhada (verbose)
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Verbosidade máxima
```

### Tratamento de Erros

| Comando | Ação |
| --- | --- |
| `failed_when: result.rc != 0` | Lide com erros e falhas de forma graciosa. |

```yaml
- name: Tarefa que pode falhar
  command: /bin/false
  ignore_errors: yes

- name: Tarefa com resgate (rescue)
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'A tarefa falhou, executando resgate'
  always:
    - debug:
        msg: 'Isso sempre será executado'
```

### Teste e Validação

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Comando | Ação |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Verificar sintaxe |
| `ansible-playbook site.yml --list-tasks` | Listar tarefas |
| `ansible-playbook site.yml --list-hosts` | Listar hosts |
| `ansible-playbook site.yml --step` | Executar passo a passo |
| `ansible-playbook site.yml --check --diff` | Testar com modo de verificação |

### Desempenho e Otimização

| Comando | Ação |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Otimize o desempenho e a execução do playbook. |

```yaml
# Executar tarefas em paralelo
- name: Instalar pacotes
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Usar async para tarefas de longa duração
- name: Tarefa de longa duração
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Melhores Práticas e Dicas

### Melhores Práticas de Segurança

| Comando | Ação |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Usar Ansible Vault para segredos |
| `host_key_checking = False` | Desabilitar verificação de chave de host com cautela |
| `ansible-playbook site.yml --limit production` | Limitar o escopo do playbook |

```bash
# Usar Ansible Vault para segredos
ansible-vault create group_vars/all/vault.yml
# Desabilitar verificação de chave de host com cautela
host_key_checking = False
# Usar become apenas quando necessário
become: yes
become_user: root
# Limitar o escopo do playbook
ansible-playbook site.yml --limit production
```

### Organização do Código

| Comando | Ação |
| --- | --- |
| `ansible-galaxy role init web` | Estruture seus projetos Ansible de forma eficaz. |

```bash
# Estrutura de diretório recomendada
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
# Usar nomes significativos e documentação
- name: Nome descritivo da tarefa
  # Adicionar comentários para lógica complexa
```

### Controle de Versão e Testes

| Comando | Ação |
| --- | --- |
| `ansible-playbook -i staging site.yml` | Testar em staging antes da produção |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Usar tags para execução seletiva |

```bash
# Usar Git para controle de versão
git init
git add .
git commit -m "Configuração inicial do Ansible"
# Testar em staging antes da produção
ansible-playbook -i staging site.yml
# Usar tags para execução seletiva
ansible-playbook site.yml --tags "nginx,ssl"
```

## Configuração e Recursos Avançados

### Configuração do Ansible

| Comando | Ação |
| --- | --- |
| `ansible-config dump --only-changed` | Personalize o comportamento do Ansible com opções de configuração. |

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

### Plugins de Callback

| Comando | Ação |
| --- | --- |
| `ansible-doc -t callback -l` | Aprimore a saída e o registro com plugins de callback. |

```ini
# Habilitar plugins de callback em ansible.cfg
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Configuração de callback personalizada
[callback_profile_tasks]
task_output_limit = 20
```

### Filtros e Lookups

| Comando | Ação |
| --- | --- |
| `{{ servers \| join(', ') }}` | Use filtros Jinja2 e plugins de lookup para manipulação de dados. |

```jinja2
# Filtros comuns em templates
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Plugins de lookup
- name: Ler conteúdo do arquivo
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Variável de ambiente
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Inventários Dinâmicos

| Comando | Ação |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | Inventário dinâmico AWS EC2 |
| `ansible-playbook -i docker.yml site.yml` | Inventário dinâmico Docker |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Script de inventário personalizado |

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Folha de Dicas Shell](./shell.md)
- [Folha de Dicas DevOps](./devops.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Kubernetes](./kubernetes.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
