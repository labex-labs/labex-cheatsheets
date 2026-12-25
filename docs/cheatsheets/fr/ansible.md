---
reference: commands
title: 'Fiche Mémo Ansible | LabEx'
description: "Apprenez l'automatisation Ansible avec cette fiche mémo complète. Référence rapide pour les playbooks Ansible, les modules, la gestion d'inventaire, la gestion de configuration et l'automatisation d'infrastructure."
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Feuille de triche Ansible

> [Apprenez Ansible avec des Labs Pratiques](https://labex.io/fr/learn/ansible)
>
> Apprenez l'automatisation de l'infrastructure avec Ansible grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours complets sur Ansible couvrant la création de playbooks essentiels, la gestion des inventaires, l'utilisation des modules et l'organisation des rôles. Maîtrisez la gestion de configuration et l'automatisation de l'infrastructure pour les flux de travail DevOps.

## Installation et Configuration

### Ubuntu/Debian: `apt install ansible`

| Commande | Action |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Ajouter le dépôt Ansible |
| `sudo apt-get update` | Mettre à jour les listes de paquets |
| `sudo apt-get install ansible` | Installer Ansible |
| `ansible --version` | Vérifier l'installation |

### CentOS/RHEL: `yum install ansible`

| Commande | Action |
| --- | --- |
| `sudo yum install epel-release -y` | Installer le dépôt EPEL |
| `sudo yum install ansible -y` | Installer Ansible |
| `ansible --version` | Vérifier l'installation |

### macOS: `brew install ansible`

| Commande | Action |
| --- | --- |
| `brew install ansible` | Installer via Homebrew |
| `ansible --version` | Vérifier l'installation |

### Configuration: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Commande | Action |
| --- | --- |
| `ansible-config list` | Voir la configuration actuelle |
| `ansible-config view` | Voir la configuration effective |
| `export ANSIBLE_CONFIG=/chemin/vers/ansible.cfg` | Fichier de configuration personnalisé |

### Configuration SSH : Authentification par Clé

| Commande | Action |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | Générer une clé SSH |
| `ssh-copy-id user@hostname` | Copier la clé publique sur les hôtes distants |
| `ssh user@hostname` | Tester la connexion SSH |

### Configuration de l'Environnement

| Commande | Action |
| --- | --- |
| `export ANSIBLE_INVENTORY=/chemin/vers/inventory` | Définir l'emplacement du fichier d'inventaire |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Désactiver la vérification de la clé d'hôte |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Définir l'utilisateur distant |

## Gestion de l'Inventaire

### Inventaire de Base : `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Commande | Action |
| --- | --- |
| `ansible-inventory --graph` | Les groupes d'hôtes peuvent être créés en donnant un nom de groupe entre crochets. |

```ini
# Fichier d'inventaire de base (format INI)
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

### Format d'Inventaire YAML

| Commande | Action |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Les fichiers d'inventaire peuvent être au format INI ou YAML. |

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

### Variables d'Hôte et de Groupe

| Commande | Action |
| --- | --- |
| `ansible-inventory --host web1` | Définir des variables spécifiques à l'hôte et des configurations de groupe. |

```ini
# Inventaire avec variables
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Tester l'inventaire
ansible-inventory --list
ansible-inventory --graph
```

## Commandes Ad-Hoc

### Structure de Commande de Base

| Commande | Action |
| --- | --- |
| `ansible all -m ping` | Tester la connectivité |
| `ansible webservers -m ping` | Vérifier un groupe spécifique |
| `ansible all -m command -a "uptime"` | Exécuter une commande sur tous les hôtes |
| `ansible all -m command -a "systemctl status nginx" --become` | Exécuter avec les privilèges sudo |

:::quiz ansible-command-1
Que fait `ansible all -m ping` ?

- [ ] Teste la connectivité réseau en utilisant ICMP ping
- [ ] Installe le paquet ping sur tous les hôtes
- [x] Teste la connectivité Ansible à tous les hôtes de l'inventaire
- [ ] Vérifie si les hôtes sont en ligne

Le module `ping` dans Ansible n'utilise pas ICMP. C'est un module de test qui vérifie si Ansible peut se connecter aux hôtes, exécuter Python et retourner des résultats. Il est utilisé pour vérifier la connectivité et la configuration.
:::

### Opérations sur les Fichiers

| Commande | Action |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Créer un répertoire |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Créer un fichier |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Supprimer un fichier/répertoire |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Créer un lien symbolique |

### Gestion des Paquets

| Commande | Action |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Installer un paquet (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Installer un paquet (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Mettre à jour tous les paquets |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Supprimer un paquet |

### Gestion des Services

| Commande | Action |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Démarrer le service |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Arrêter le service |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Redémarrer le service |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Activer le service au démarrage |

## Playbooks et Tâches

### Structure de Base d'un Playbook

| Commande | Action |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | Fichiers YAML qui définissent quelles tâches doivent être exécutées et sur quels hôtes. |

```yaml
---
- name: Configuration du serveur Web
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: Installer nginx
      apt:
        name: nginx
        state: present

    - name: Démarrer le service nginx
      service:
        name: nginx
        state: started
        enabled: yes
```

### Exécution des Playbooks

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Commande | Action |
| --- | --- |
| `ansible-playbook site.yml` | Exécuter le playbook |
| `ansible-playbook -i inventory.yml site.yml` | Exécuter avec un inventaire spécifique |
| `ansible-playbook site.yml --check` | Exécution à blanc (mode vérification) |
| `ansible-playbook site.yml --limit webservers` | Exécuter sur des hôtes spécifiques |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Exécuter avec des variables supplémentaires |

:::quiz ansible-playbook-1
Que fait `ansible-playbook site.yml --check` ?

- [ ] Exécute le playbook deux fois
- [x] Exécute le playbook en mode vérification (dry-run) sans effectuer de changements
- [ ] Vérifie la syntaxe du playbook
- [ ] Exécute uniquement la première tâche

Le drapeau `--check` exécute Ansible en mode vérification (dry-run), ce qui simule ce qui se passerait sans réellement apporter de modifications. Ceci est utile pour tester les playbooks avant de les appliquer.
:::

### Options de Tâche et Conditionnelles

| Commande | Action |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Ajouter des conditions, des boucles et une gestion des erreurs aux tâches. |

```yaml
tasks:
  - name: Installer les paquets
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Créer un utilisateur
    user:
      name: webuser
      state: present
    register: user_result

  - name: Afficher le résultat de la création de l'utilisateur
    debug:
      msg: 'Utilisateur créé : {{ user_result.changed }}'
```

### Gestionnaires (Handlers) et Notifications

| Commande | Action |
| --- | --- |
| `notify: Restart nginx` | Définir des gestionnaires qui s'exécutent lorsqu'ils sont notifiés par des tâches. |

```yaml
tasks:
  - name: Mettre à jour la configuration nginx
    template:
      src: nginx.conf.j2
      dest: /etc/nginx/nginx.conf
    notify: redémarrer nginx

handlers:
  - name: redémarrer nginx
    service:
      name: nginx
      state: restarted
```

:::quiz ansible-handlers-1
Quand les gestionnaires Ansible s'exécutent-ils ?

- [ ] Immédiatement après leur définition
- [ ] Au début du playbook
- [x] À la fin du playbook, uniquement s'ils sont notifiés par une tâche
- [ ] Chaque fois qu'une tâche s'exécute

Les gestionnaires s'exécutent à la fin du playbook, et seulement s'ils sont notifiés par une tâche qui a modifié quelque chose. Cela garantit que les services ne redémarrent que lorsque les fichiers de configuration sont réellement modifiés.
:::

## Variables et Modèles (Templates)

### Définition de Variables

| Commande | Action |
| --- | --- |
| `vars: { http_port: 8080 }` | Définir des variables à différents niveaux et portées. |

```yaml
# Dans le playbook
vars:
  app_name: myapp
  app_port: 8080

# Dans group_vars/all.yml
database_host: db.example.com
database_port: 5432

# Dans host_vars/web1.yml
server_role: frontend
max_connections: 100

# Variables de ligne de commande
ansible-playbook site.yml -e "env=production"
```

### Modèles Jinja2

| Commande | Action |
| --- | --- |
| `{{ inventory_hostname }}` | Créer des fichiers de configuration dynamiques en utilisant des modèles. |

```jinja2
# Fichier de modèle : nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Utilisation du module template
- name: Déployer la configuration nginx
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: recharger nginx
```

### Faits (Facts) et Informations Système

| Commande | Action |
| --- | --- |
| `ansible all -m setup` | Collecter les faits manuellement |
| `ansible all -m setup -a "filter=ansible_eth*"` | Collecter des faits spécifiques |

```bash
# Collecter les faits manuellement
ansible all -m setup
# Collecter des faits spécifiques
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Utiliser les faits dans les playbooks
- name: Afficher les informations système
  debug:
    msg: '{{ ansible_hostname }} exécute {{ ansible_distribution }}'

- name: Installer le paquet basé sur l'OS
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault et Gestion des Secrets

| Commande | Action |
| --- | --- |
| `ansible-vault create secrets.yml` | Créer un fichier chiffré |
| `ansible-vault edit secrets.yml` | Modifier un fichier chiffré |
| `ansible-vault encrypt passwords.yml` | Chiffrer un fichier existant |
| `ansible-playbook site.yml --ask-vault-pass` | Exécuter un playbook avec vault |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Utiliser un fichier de mot de passe vault |

## Rôles et Organisation

### Structure de Rôle

| Commande | Action |
| --- | --- |
| `ansible-galaxy init webserver` | Créer la structure de rôle |

```bash
# Créer la structure de rôle
ansible-galaxy init webserver
```

```
# Structure du répertoire de rôle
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

### Utilisation des Rôles dans les Playbooks

| Commande | Action |
| --- | --- |
| `roles: [common, web]` | Appliquer des rôles aux hôtes dans vos playbooks. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# Ou avec include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Commande | Action |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Installer un rôle depuis Galaxy |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Installer une version spécifique |
| `ansible-galaxy install -r requirements.yml` | Installer depuis un fichier requirements |
| `ansible-galaxy list` | Lister les rôles installés |
| `ansible-galaxy remove geerlingguy.nginx` | Supprimer un rôle |

### Collections

<!-- quick: ansible-galaxy collection list -->

| Commande | Action |
| --- | --- |
| `ansible-galaxy collection install community.general` | Installer une collection |

```bash
# Installer une collection
ansible-galaxy collection install community.general
```

```yaml
# Utiliser une collection dans un playbook
collections:
  - community.general
tasks:
  - name: Installer un paquet
    community.general.snap:
      name: code
      state: present
```

## Débogage et Dépannage

### Débogage des Tâches

| Commande | Action |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Déboguer et dépanner l'exécution des playbooks. |

```yaml
# Ajouter des tâches de débogage
- name: Afficher la valeur de la variable
  debug:
    var: my_variable
- name: Afficher un message personnalisé
  debug:
    msg: "L'hôte {{ inventory_hostname }} a l'IP {{ ansible_default_ipv4.address }}"
```

```bash
# Exécution verbeuse
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Verbosité maximale
```

### Gestion des Erreurs

| Commande | Action |
| --- | --- |
| `failed_when: result.rc != 0` | Gérer les erreurs et les échecs avec élégance. |

```yaml
- name: Tâche qui pourrait échouer
  command: /bin/false
  ignore_errors: yes

- name: Tâche avec rescue
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'La tâche a échoué, exécution du rescue'
  always:
    - debug:
        msg: "Ceci s'exécute toujours"
```

### Test et Validation

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Commande | Action |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Vérifier la syntaxe |
| `ansible-playbook site.yml --list-tasks` | Lister les tâches |
| `ansible-playbook site.yml --list-hosts` | Lister les hôtes |
| `ansible-playbook site.yml --step` | Parcourir le playbook |
| `ansible-playbook site.yml --check --diff` | Tester en mode vérification |

### Performance et Optimisation

| Commande | Action |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Optimiser la performance et l'exécution des playbooks. |

```yaml
# Exécuter des tâches en parallèle
- name: Installer des paquets
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Utiliser async pour les tâches de longue durée
- name: Tâche de longue durée
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Bonnes Pratiques et Astuces

### Bonnes Pratiques de Sécurité

| Commande | Action |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Utiliser Ansible Vault pour les secrets |
| `host_key_checking = False` | Désactiver la vérification de la clé d'hôte avec prudence |
| `ansible-playbook site.yml --limit production` | Limiter la portée du playbook |

```bash
# Utiliser Ansible Vault pour les secrets
ansible-vault create group_vars/all/vault.yml
# Désactiver la vérification de la clé d'hôte avec prudence
host_key_checking = False
# Utiliser become uniquement lorsque nécessaire
become: yes
become_user: root
# Limiter la portée du playbook
ansible-playbook site.yml --limit production
```

### Organisation du Code

| Commande | Action |
| --- | --- |
| `ansible-galaxy role init web` | Structurer efficacement vos projets Ansible. |

```bash
# Structure de répertoire recommandée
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
# Utiliser des noms significatifs et de la documentation
- name: Nom de tâche descriptif
  # Ajouter des commentaires pour une logique complexe
```

### Contrôle de Version et Tests

| Commande | Action |
| --- | --- |
| `ansible-playbook -i staging site.yml` | Tester en staging avant la production |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Utiliser des tags pour une exécution sélective |

```bash
# Utiliser Git pour le contrôle de version
git init
git add .
git commit -m "Configuration initiale Ansible"
# Tester en staging avant la production
ansible-playbook -i staging site.yml
# Utiliser des tags pour une exécution sélective
ansible-playbook site.yml --tags "nginx,ssl"
```

## Configuration et Fonctionnalités Avancées

### Configuration Ansible

| Commande | Action |
| --- | --- |
| `ansible-config dump --only-changed` | Personnaliser le comportement d'Ansible avec des options de configuration. |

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

### Plugins de Rappel (Callback Plugins)

| Commande | Action |
| --- | --- |
| `ansible-doc -t callback -l` | Améliorer la sortie et la journalisation avec les plugins de rappel. |

```ini
# Activer les plugins de rappel dans ansible.cfg
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Configuration du rappel personnalisé
[callback_profile_tasks]
task_output_limit = 20
```

### Filtres et Plugins de Recherche (Lookup)

| Commande | Action |
| --- | --- |
| `{{ servers \| join(', ') }}` | Utiliser les filtres Jinja2 et les plugins de recherche pour la manipulation de données. |

```jinja2
# Filtres courants dans les modèles
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Plugins de recherche
- name: Lire le contenu d'un fichier
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Variable d'environnement
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Inventaires Dynamiques

| Commande | Action |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | Inventaire dynamique AWS EC2 |
| `ansible-playbook -i docker.yml site.yml` | Inventaire dynamique Docker |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Script d'inventaire personnalisé |

## Liens Pertinents

- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
