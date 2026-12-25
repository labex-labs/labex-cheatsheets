---
reference: commands
title: 'Ansible Spickzettel | LabEx'
description: 'Lernen Sie Ansible-Automatisierung mit diesem umfassenden Spickzettel. Schnelle Referenz für Ansible Playbooks, Module, Bestandsverwaltung, Konfigurationsmanagement und Infrastrukturautomatisierung.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Ansible Spickzettel

> [Lernen Sie Ansible mit Hands-On Labs](https://labex.io/de/learn/ansible)
>
> Lernen Sie Ansible Infrastrukturautomatisierung durch praktische Labs und reale Szenarien. LabEx bietet umfassende Ansible-Kurse, die die Erstellung wesentlicher Playbooks, Bestandsverwaltung, Modulnutzung und Rollenorganisation abdecken. Meistern Sie Konfigurationsmanagement und Infrastrukturautomatisierung für DevOps-Workflows.

## Installation & Einrichtung

### Ubuntu/Debian: `apt install ansible`

| Befehl | Aufgabe |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Ansible Repository hinzufügen |
| `sudo apt-get update` | Paketlisten aktualisieren |
| `sudo apt-get install ansible` | Ansible installieren |
| `ansible --version` | Installation überprüfen |

### CentOS/RHEL: `yum install ansible`

| Befehl | Aufgabe |
| --- | --- |
| `sudo yum install epel-release -y` | EPEL Repository installieren |
| `sudo yum install ansible -y` | Ansible installieren |
| `ansible --version` | Installation überprüfen |

### macOS: `brew install ansible`

| Befehl | Aufgabe |
| --- | --- |
| `brew install ansible` | Installation mit Homebrew |
| `ansible --version` | Installation überprüfen |

### Konfiguration: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-config list` | Aktuelle Konfiguration anzeigen |
| `ansible-config view` | Effektive Konfiguration anzeigen |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | Benutzerdefinierte Konfigurationsdatei |

### SSH-Einrichtung: Schlüsselbasierte Authentifizierung

| Befehl | Aufgabe |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | SSH-Schlüssel generieren |
| `ssh-copy-id user@hostname` | Öffentlichen Schlüssel auf Remote-Hosts kopieren |
| `ssh user@hostname` | SSH-Verbindung testen |

### Umgebungseinrichtung

| Befehl | Aufgabe |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | Speicherort der Inventardatei festlegen |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Host-Schlüsselprüfung festlegen |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Remote-Benutzer festlegen |

## Bestandsverwaltung (Inventory Management)

### Basis-Inventar: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-inventory --graph` | Host-Gruppen können erstellt werden, indem ein Gruppenname in eckigen Klammern angegeben wird. |

```ini
# Basis-Hosts-Datei (INI-Format)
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

### YAML-Inventarformat

| Befehl | Aufgabe |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Inventardateien können im INI- oder YAML-Format vorliegen. |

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

### Host-Variablen & Gruppen

| Befehl | Aufgabe |
| --- | --- |
| `ansible-inventory --host web1` | Definieren Sie hostspezifische Variablen und Gruppenkonfigurationen. |

```ini
# Inventar mit Variablen
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Inventar testen
ansible-inventory --list
ansible-inventory --graph
```

## Ad-Hoc-Befehle

### Grundlegende Befehlsstruktur

| Befehl | Aufgabe |
| --- | --- |
| `ansible all -m ping` | Konnektivität testen |
| `ansible webservers -m ping` | Spezifische Gruppe prüfen |
| `ansible all -m command -a "uptime"` | Befehl auf allen Hosts ausführen |
| `ansible all -m command -a "systemctl status nginx" --become` | Mit sudo-Rechten ausführen |

:::quiz ansible-command-1
Was bewirkt `ansible all -m ping`?

- [ ] Testet die Netzwerkverbindung mittels ICMP ping
- [ ] Installiert das ping-Paket auf allen Hosts
- [x] Testet die Ansible-Konnektivität zu allen Hosts im Inventar
- [ ] Prüft, ob Hosts online sind

Das `ping`-Modul in Ansible verwendet kein ICMP. Es ist ein Testmodul, das überprüft, ob Ansible eine Verbindung zu Hosts herstellen, Python ausführen und Ergebnisse zurückgeben kann. Es wird zur Überprüfung der Konnektivität und Konfiguration verwendet.
:::

### Dateioperationen

| Befehl | Aufgabe |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Verzeichnis erstellen |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Datei erstellen |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Datei/Verzeichnis löschen |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Symbolischen Link erstellen |

### Paketverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Paket installieren (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Paket installieren (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Alle Pakete aktualisieren |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Paket entfernen |

### Dienstverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Dienst starten |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Dienst stoppen |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Dienst neu starten |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Dienst beim Booten aktivieren |

## Playbooks & Aufgaben (Tasks)

### Grundlegende Playbook-Struktur

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | YAML-Dateien, die definieren, welche Aufgaben auf welchen Hosts ausgeführt werden sollen. |

```yaml
---
- name: Webserver-Setup
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: nginx installieren
      apt:
        name: nginx
        state: present

    - name: nginx-Dienst starten
      service:
        name: nginx
        state: started
        enabled: yes
```

### Playbooks ausführen

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook site.yml` | Playbook ausführen |
| `ansible-playbook -i inventory.yml site.yml` | Mit spezifischem Inventar ausführen |
| `ansible-playbook site.yml --check` | Trockenlauf (Prüfmodus) |
| `ansible-playbook site.yml --limit webservers` | Auf spezifischen Hosts ausführen |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Mit zusätzlichen Variablen ausführen |

:::quiz ansible-playbook-1
Was bewirkt `ansible-playbook site.yml --check`?

- [ ] Führt das Playbook zweimal aus
- [x] Führt das Playbook im Prüfmodus (Trockenlauf) aus, ohne Änderungen vorzunehmen
- [ ] Prüft die Syntax des Playbooks
- [ ] Führt nur die erste Aufgabe aus

Die Option `--check` führt Ansible im Prüfmodus (Trockenlauf) aus, was simuliert, was passieren würde, ohne tatsächlich Änderungen vorzunehmen. Dies ist nützlich, um Playbooks vor der Anwendung zu testen.
:::

### Aufgabenoptionen & Bedingungen

| Befehl | Aufgabe |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Fügen Sie Bedingungen, Schleifen und Fehlerbehandlung zu Aufgaben hinzu. |

```yaml
tasks:
  - name: Pakete installieren
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Benutzer erstellen
    user:
      name: webuser
      state: present
    register: user_result

  - name: Ergebnis der Benutzererstellung anzeigen
    debug:
      msg: 'Benutzer erstellt: {{ user_result.changed }}'
```

### Handler & Benachrichtigungen

| Befehl | Aufgabe |
| --- | --- |
| `notify: Restart nginx` | Definieren Sie Handler, die ausgeführt werden, wenn sie benachrichtigt werden. |

```yaml
tasks:
  - name: nginx-Konfiguration aktualisieren
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: nginx neu starten

handlers:
  - name: nginx neu starten
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Wann werden Ansible-Handler ausgeführt?

- [ ] Unmittelbar nach ihrer Definition
- [ ] Zu Beginn des Playbooks
- [x] Am Ende des Playbooks, nur wenn sie von einer Aufgabe benachrichtigt werden
- [ ] Jedes Mal, wenn eine Aufgabe ausgeführt wird

Handler werden am Ende des Playbooks ausgeführt, und zwar nur, wenn sie von einer Aufgabe benachrichtigt werden, die etwas geändert hat. Dies stellt sicher, dass Dienste nur neu gestartet werden, wenn Konfigurationsdateien tatsächlich geändert wurden.
:::

## Variablen & Vorlagen (Templates)

### Variablendefinition

| Befehl | Aufgabe |
| --- | --- |
| `vars: { http_port: 8080 }` | Definieren Sie Variablen auf verschiedenen Ebenen und in verschiedenen Gültigkeitsbereichen. |

```yaml
# Im Playbook
vars:
  app_name: myapp
  app_port: 8080

# In group_vars/all.yml
database_host: db.example.com
database_port: 5432

# In host_vars/web1.yml
server_role: frontend
max_connections: 100

# Kommandozeilenvariablen
ansible-playbook site.yml -e "env=production"
```

### Jinja2-Vorlagen

| Befehl | Aufgabe |
| --- | --- |
| `{{ inventory_hostname }}` | Erstellen Sie dynamische Konfigurationsdateien mithilfe von Vorlagen. |

```jinja2
# Vorlagendatei: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Verwendung des template-Moduls
- name: nginx-Konfiguration bereitstellen
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: nginx neu laden
```

### Fakten & Systeminformationen

| Befehl | Aufgabe |
| --- | --- |
| `ansible all -m setup` | Fakten manuell sammeln |
| `ansible all -m setup -a "filter=ansible_eth*"` | Spezifische Fakten sammeln |

```bash
# Fakten manuell sammeln
ansible all -m setup
# Spezifische Fakten sammeln
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Fakten in Playbooks verwenden
- name: Systeminformationen anzeigen
  debug:
    msg: '{{ ansible_hostname }} läuft auf {{ ansible_distribution }}'

- name: Paket basierend auf OS installieren
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault & Geheimnisverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `ansible-vault create secrets.yml` | Verschlüsselte Datei erstellen |
| `ansible-vault edit secrets.yml` | Verschlüsselte Datei bearbeiten |
| `ansible-vault encrypt passwords.yml` | Bestehende Datei verschlüsseln |
| `ansible-playbook site.yml --ask-vault-pass` | Playbook mit Vault ausführen |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Vault-Passwortdatei verwenden |

## Rollen & Organisation

### Rollenstruktur

| Befehl | Aufgabe |
| --- | --- |
| `ansible-galaxy init webserver` | Rollenstruktur erstellen |

```bash
# Rollenstruktur erstellen
ansible-galaxy init webserver
```

```
# Rollenverzeichnisstruktur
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

### Rollen in Playbooks verwenden

| Befehl | Aufgabe |
| --- | --- |
| `roles: [common, web]` | Wenden Sie Rollen auf Hosts in Ihren Playbooks an. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# Oder mit include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Rolle von Galaxy installieren |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Spezifische Version installieren |
| `ansible-galaxy install -r requirements.yml` | Aus Requirements-Datei installieren |
| `ansible-galaxy list` | Installierte Rollen auflisten |
| `ansible-galaxy remove geerlingguy.nginx` | Rolle entfernen |

### Collections

<!-- quick: ansible-galaxy collection list -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-galaxy collection install community.general` | Collection installieren |

```bash
# Collection installieren
ansible-galaxy collection install community.general
```

```yaml
# Collection im Playbook verwenden
collections:
  - community.general
tasks:
  - name: Paket installieren
    community.general.snap:
      name: code
      state: present
```

## Debugging & Fehlerbehebung

### Aufgaben debuggen

| Befehl | Aufgabe |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Debuggen und beheben Sie Probleme bei der Playbook-Ausführung. |

```yaml
# Debug-Aufgaben hinzufügen
- name: Variablenwert anzeigen
  debug:
    var: my_variable
- name: Benutzerdefinierte Nachricht anzeigen
  debug:
    msg: 'Server {{ inventory_hostname }} hat IP {{ ansible_default_ipv4.address }}'
```

```bash
# Ausführliche Ausführung
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Maximale Ausführlichkeit
```

### Fehlerbehandlung

| Befehl | Aufgabe |
| --- | --- |
| `failed_when: result.rc != 0` | Behandeln Sie Fehler und Fehler elegant. |

```yaml
- name: Aufgabe, die fehlschlagen könnte
  command: /bin/false
  ignore_errors: yes

- name: Aufgabe mit Rettung (Rescue)
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'Aufgabe fehlgeschlagen, führe Rettung aus'
  always:
    - debug:
        msg: 'Dies wird immer ausgeführt'
```

### Testen & Validieren

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Syntax prüfen |
| `ansible-playbook site.yml --list-tasks` | Aufgaben auflisten |
| `ansible-playbook site.yml --list-hosts` | Hosts auflisten |
| `ansible-playbook site.yml --step` | Schrittweise durchführen |
| `ansible-playbook site.yml --check --diff` | Mit Prüfmodus testen |

### Leistung & Optimierung

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Optimieren Sie die Playbook-Leistung und -Ausführung. |

```yaml
# Aufgaben parallel ausführen
- name: Pakete installieren
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Asynchrone Ausführung für lang laufende Aufgaben
- name: Lang laufende Aufgabe
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Best Practices & Tipps

### Sicherheitspraktiken

| Befehl | Aufgabe |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Ansible Vault für Geheimnisse verwenden |
| `host_key_checking = False` | Host-Schlüsselprüfung vorsichtig deaktivieren |
| `ansible-playbook site.yml --limit production` | Playbook-Umfang begrenzen |

```bash
# Ansible Vault für Geheimnisse verwenden
ansible-vault create group_vars/all/vault.yml
# Host-Schlüsselprüfung vorsichtig deaktivieren
host_key_checking = False
# become nur bei Bedarf verwenden
become: yes
become_user: root
# Playbook-Umfang begrenzen
ansible-playbook site.yml --limit production
```

### Code-Organisation

| Befehl | Aufgabe |
| --- | --- |
| `ansible-galaxy role init web` | Strukturieren Sie Ihre Ansible-Projekte effektiv. |

```
# Empfohlene Verzeichnisstruktur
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
# Sinnvolle Namen und Dokumentation verwenden
- name: Beschreibender Aufgabenname
  # Kommentare für komplexe Logik hinzufügen
```

### Versionskontrolle & Testen

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook -i staging site.yml` | In Staging testen, bevor in Produktion |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Tags für selektive Ausführung verwenden |

```bash
# Git für Versionskontrolle verwenden
git init
git add .
git commit -m "Erste Ansible-Einrichtung"
# In Staging testen, bevor in Produktion
ansible-playbook -i staging site.yml
# Tags für selektive Ausführung verwenden
ansible-playbook site.yml --tags "nginx,ssl"
```

## Konfiguration & Erweiterte Funktionen

### Ansible-Konfiguration

| Befehl | Aufgabe |
| --- | --- |
| `ansible-config dump --only-changed` | Passen Sie das Ansible-Verhalten mit Konfigurationsoptionen an. |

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

### Callback-Plugins

| Befehl | Aufgabe |
| --- | --- |
| `ansible-doc -t callback -l` | Erweitern Sie Ausgabe und Protokollierung mit Callback-Plugins. |

```ini
# Callback-Plugins in ansible.cfg aktivieren
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Benutzerdefinierte Callback-Konfiguration
[callback_profile_tasks]
task_output_limit = 20
```

### Filter & Lookups

| Befehl | Aufgabe |
| --- | --- |
| `{{ servers \| join(', ') }}` | Verwenden Sie Jinja2-Filter und Lookup-Plugins zur Datenmanipulation. |

```jinja2
# Häufige Filter in Vorlagen
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Lookup-Plugins
- name: Dateiinhalt lesen
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Umgebungsvariable
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Dynamische Inventare

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | AWS EC2 dynamisches Inventar |
| `ansible-playbook -i docker.yml site.yml` | Docker dynamisches Inventar |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Benutzerdefiniertes Inventarskript |

## Relevante Links

- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [DevOps Spickzettel](./devops.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
