---
reference: commands
title: 'Guía Rápida de Ansible | LabEx'
description: 'Aprenda automatización con Ansible con esta guía completa. Referencia rápida para playbooks, módulos, inventario, gestión de configuración y automatización de infraestructura.'
pdfUrl: '/cheatsheets/pdf/ansible-cheatsheet.pdf'
---

# Hoja de Trucos de Ansible

> [Aprenda Ansible con Laboratorios Prácticos](https://labex.io/es/learn/ansible)
>
> Aprenda automatización de infraestructura con Ansible a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de Ansible que cubren la creación esencial de playbooks, gestión de inventario, uso de módulos y organización de roles. Domine la gestión de configuración y la automatización de infraestructura para flujos de trabajo DevOps.

## Instalación y Configuración

### Ubuntu/Debian: `apt install ansible`

| Comando | Acción |
| --- | --- |
| `sudo apt-add-repository ppa:ansible/ansible` | Añadir repositorio de Ansible |
| `sudo apt-get update` | Actualizar listas de paquetes |
| `sudo apt-get install ansible` | Instalar Ansible |
| `ansible --version` | Verificar instalación |

### CentOS/RHEL: `yum install ansible`

| Comando | Acción |
| --- | --- |
| `sudo yum install epel-release -y` | Instalar repositorio EPEL |
| `sudo yum install ansible -y` | Instalar Ansible |
| `ansible --version` | Verificar instalación |

### macOS: `brew install ansible`

| Comando | Acción |
| --- | --- |
| `brew install ansible` | Instalar usando Homebrew |
| `ansible --version` | Verificar instalación |

### Configuración: `/etc/ansible/ansible.cfg`

<!-- quick: ansible-config dump --only-changed -->

| Comando | Acción |
| --- | --- |
| `ansible-config list` | Ver configuración actual |
| `ansible-config view` | Ver configuración efectiva |
| `export ANSIBLE_CONFIG=/path/to/ansible.cfg` | Archivo de configuración personalizado |

### Configuración SSH: Autenticación basada en Claves

| Comando | Acción |
| --- | --- |
| `ssh-keygen -t rsa -b 4096` | Generar clave SSH |
| `ssh-copy-id user@hostname` | Copiar clave pública a hosts remotos |
| `ssh user@hostname` | Probar conexión SSH |

### Configuración del Entorno

| Comando | Acción |
| --- | --- |
| `export ANSIBLE_INVENTORY=/path/to/inventory` | Establecer ubicación del archivo de inventario |
| `export ANSIBLE_HOST_KEY_CHECKING=False` | Establecer verificación de claves de host |
| `export ANSIBLE_REMOTE_USER=ubuntu` | Establecer usuario remoto |

## Gestión de Inventario

### Inventario Básico: `/etc/ansible/hosts`

<!-- quick: ansible-inventory --graph -->

| Comando | Acción |
| --- | --- |
| `ansible-inventory --graph` | Los grupos de hosts se pueden crear dando un nombre de grupo entre corchetes. |

```ini
# Archivo de hosts básico (formato INI)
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

### Formato de Inventario YAML

| Comando | Acción |
| --- | --- |
| `ansible-inventory -i inventory.yml --graph` | Los archivos de inventario pueden estar en formato INI o YAML. |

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

### Variables de Host y Grupos

| Comando | Acción |
| --- | --- |
| `ansible-inventory --host web1` | Definir variables específicas del host y configuraciones de grupo. |

```ini
# Inventario con variables
[webservers]
web1.example.com http_port=80
web2.example.com http_port=8080
[webservers:vars]
ansible_user=nginx
nginx_version=1.18

# Probar inventario
ansible-inventory --list
ansible-inventory --graph
```

## Comandos Ad-Hoc

### Estructura Básica del Comando

| Comando | Acción |
| --- | --- |
| `ansible all -m ping` | Probar conectividad |
| `ansible webservers -m ping` | Verificar grupo específico |
| `ansible all -m command -a "uptime"` | Ejecutar comando en todos los hosts |
| `ansible all -m command -a "systemctl status nginx" --become` | Ejecutar con privilegios sudo |

:::quiz ansible-command-1
¿Qué hace `ansible all -m ping`?

- [ ] Prueba la conectividad de red usando ping ICMP
- [ ] Instala el paquete ping en todos los hosts
- [x] Prueba la conectividad de Ansible a todos los hosts en el inventario
- [ ] Verifica si los hosts están en línea

El módulo `ping` en Ansible no utiliza ICMP. Es un módulo de prueba que verifica que Ansible puede conectarse a los hosts, ejecutar Python y devolver resultados. Se utiliza para verificar la conectividad y la configuración.
:::

### Operaciones de Archivos

| Comando | Acción |
| --- | --- |
| `ansible all -m file -a "path=/tmp/test state=directory mode=0755"` | Crear directorio |
| `ansible all -m file -a "path=/tmp/test.txt state=touch"` | Crear archivo |
| `ansible all -m file -a "path=/tmp/test state=absent"` | Eliminar archivo/directorio |
| `ansible all -m file -a "src=/etc/nginx dest=/tmp/nginx state=link"` | Crear enlace simbólico |

### Gestión de Paquetes

| Comando | Acción |
| --- | --- |
| `ansible webservers -m apt -a "name=nginx state=present" --become` | Instalar paquete (apt) |
| `ansible webservers -m yum -a "name=httpd state=present" --become` | Instalar paquete (yum) |
| `ansible all -m apt -a "upgrade=dist" --become` | Actualizar todos los paquetes |
| `ansible all -m apt -a "name=apache2 state=absent" --become` | Eliminar paquete |

### Gestión de Servicios

| Comando | Acción |
| --- | --- |
| `ansible webservers -m service -a "name=nginx state=started" --become` | Iniciar servicio |
| `ansible webservers -m service -a "name=apache2 state=stopped" --become` | Detener servicio |
| `ansible webservers -m service -a "name=ssh state=restarted" --become` | Reiniciar servicio |
| `ansible all -m service -a "name=nginx enabled=yes" --become` | Habilitar servicio al arranque |

## Playbooks y Tareas

### Estructura Básica del Playbook

| Comando | Acción |
| --- | --- |
| `ansible-playbook --syntax-check site.yml` | Archivos YAML que definen qué tareas deben ejecutarse y en qué hosts. |

```yaml
---
- name: Configuración del servidor web
  hosts: webservers
  become: yes
  vars:
    nginx_port: 80

  tasks:
    - name: Instalar nginx
      apt:
        name: nginx
        state: present

    - name: Iniciar servicio nginx
      service:
        name: nginx
        state: started
        enabled: yes
```

### Ejecución de Playbooks

<!-- quick: ansible-playbook site.yml --list-tasks -->

| Comando | Acción |
| --- | --- |
| `ansible-playbook site.yml` | Ejecutar playbook |
| `ansible-playbook -i inventory.yml site.yml` | Ejecutar con inventario específico |
| `ansible-playbook site.yml --check` | Ejecución simulada (modo check) |
| `ansible-playbook site.yml --limit webservers` | Ejecutar en hosts específicos |
| `ansible-playbook site.yml --extra-vars "nginx_port=8080"` | Ejecutar con variables extra |

:::quiz ansible-playbook-1
¿Qué hace `ansible-playbook site.yml --check`?

- [ ] Ejecuta el playbook dos veces
- [x] Ejecuta el playbook en modo de verificación (simulación) sin realizar cambios
- [ ] Verifica la sintaxis del playbook
- [ ] Ejecuta solo la primera tarea

La bandera `--check` ejecuta Ansible en modo de verificación (simulación), lo que simula lo que sucedería sin realizar cambios reales. Esto es útil para probar playbooks antes de aplicarlos.
:::

### Opciones de Tarea y Condicionales

| Comando | Acción |
| --- | --- |
| `when: ansible_facts['os_family'] == 'Debian'` | Añadir condiciones, bucles y manejo de errores a las tareas. |

```yaml
tasks:
  - name: Instalar paquetes
    apt:
      name: '{{ item }}'
      state: present
    loop:
      - nginx
      - mysql-server
      - php
    when: ansible_os_family == "Debian"

  - name: Crear usuario
    user:
      name: webuser
      state: present
    register: user_result

  - name: Mostrar resultado de creación de usuario
    debug:
      msg: 'Usuario creado: {{ user_result.changed }}'
```

### Handlers y Notificaciones

| Comando | Acción |
| --- | --- |
| `notify: Restart nginx` | Definir handlers que se ejecutan cuando son notificados por las tareas. |

```yaml
tasks:
  - name: Actualizar configuración de nginx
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
¿Cuándo se ejecutan los handlers de Ansible?

- [ ] Inmediatamente después de ser definidos
- [ ] Al inicio del playbook
- [x] Al final del playbook, solo si son notificados por una tarea
- [ ] Cada vez que se ejecuta una tarea

Los handlers se ejecutan al final del playbook, y solo si son notificados por una tarea que ha cambiado algo. Esto asegura que los servicios solo se reinicien cuando los archivos de configuración se modifican realmente.
:::

## Variables y Plantillas

### Definición de Variables

| Comando | Acción |
| --- | --- |
| `vars: { http_port: 8080 }` | Definir variables en diferentes niveles y alcances. |

```yaml
# En playbook
vars:
  app_name: myapp
  app_port: 8080

# En group_vars/all.yml
database_host: db.example.com
database_port: 5432

# En host_vars/web1.yml
server_role: frontend
max_connections: 100

# Variables de línea de comando
ansible-playbook site.yml -e "env=production"
```

### Plantillas Jinja2

| Comando | Acción |
| --- | --- |
| `{{ inventory_hostname }}` | Crear archivos de configuración dinámicos usando plantillas. |

```jinja2
# Archivo de plantilla: nginx.conf.j2
server {
    listen {{ nginx_port }};
    server_name {{ server_name }};

    location / {
        proxy_pass http://{{ backend_host }}:{{ backend_port }};
    }
}
```

```yaml
# Usando el módulo template
- name: Desplegar configuración de nginx
  template:
    src: nginx.conf.j2
    dest: /etc/nginx/sites-available/default
  notify: recargar nginx
```

### Facts y Información del Sistema

| Comando | Acción |
| --- | --- |
| `ansible all -m setup` | Recopilar facts manualmente |
| `ansible all -m setup -a "filter=ansible_eth*"` | Recopilar facts específicos |

```bash
# Recopilar facts manualmente
ansible all -m setup
# Recopilar facts específicos
ansible all -m setup -a "filter=ansible_eth*"
```

```yaml
# Usar facts en playbooks
- name: Mostrar información del sistema
  debug:
    msg: '{{ ansible_hostname }} ejecuta {{ ansible_distribution }}'

- name: Instalar paquete basado en el SO
  apt:
    name: apache2
  when: ansible_os_family == "Debian"
```

### Vault y Gestión de Secretos

| Comando | Acción |
| --- | --- |
| `ansible-vault create secrets.yml` | Crear archivo cifrado |
| `ansible-vault edit secrets.yml` | Editar archivo cifrado |
| `ansible-vault encrypt passwords.yml` | Cifrar archivo existente |
| `ansible-playbook site.yml --ask-vault-pass` | Ejecutar playbook con vault |
| `ansible-playbook site.yml --vault-password-file .vault_pass` | Usar archivo de contraseña vault |

## Roles y Organización

### Estructura de Roles

| Comando | Acción |
| --- | --- |
| `ansible-galaxy init webserver` | Crear estructura de rol |

```bash
# Crear estructura de rol
ansible-galaxy init webserver
```

```
# Estructura de directorio del Rol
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

### Uso de Roles en Playbooks

| Comando | Acción |
| --- | --- |
| `roles: [common, web]` | Aplicar roles a hosts en sus playbooks. |

```yaml
---
- hosts: webservers
  roles:
    - common
    - webserver
    - { role: database, database_type: mysql }

# O con include_role
- hosts: webservers
  tasks:
    - include_role:
        name: webserver
      vars:
        nginx_port: 8080
```

### Ansible Galaxy

<!-- quick: ansible-galaxy role list -->

| Comando | Acción |
| --- | --- |
| `ansible-galaxy install geerlingguy.nginx` | Instalar rol desde Galaxy |
| `ansible-galaxy install geerlingguy.nginx,2.8.0` | Instalar versión específica |
| `ansible-galaxy install -r requirements.yml` | Instalar desde archivo requirements |
| `ansible-galaxy list` | Listar roles instalados |
| `ansible-galaxy remove geerlingguy.nginx` | Eliminar rol |

### Colecciones

<!-- quick: ansible-galaxy collection list -->

| Comando | Acción |
| --- | --- |
| `ansible-galaxy collection install community.general` | Instalar colección |

```bash
# Instalar colección
ansible-galaxy collection install community.general
```

```yaml
# Usar colección en playbook
collections:
  - community.general
tasks:
  - name: Instalar paquete
    community.general.snap:
      name: code
      state: present
```

## Depuración y Solución de Problemas

### Depuración de Tareas

| Comando | Acción |
| --- | --- |
| `ansible.builtin.debug: { var: inventory_hostname }` | Depurar y solucionar problemas en la ejecución de playbooks. |

```yaml
# Añadir tareas de depuración
- name: Mostrar valor de variable
  debug:
    var: my_variable
- name: Mostrar mensaje personalizado
  debug:
    msg: 'Servidor {{ inventory_hostname }} tiene IP {{ ansible_default_ipv4.address }}'
```

```bash
# Ejecución detallada (verbose)
ansible-playbook site.yml -v
ansible-playbook site.yml -vvv  # Verbosity máxima
```

### Manejo de Errores

| Comando | Acción |
| --- | --- |
| `failed_when: result.rc != 0` | Manejar errores y fallos con elegancia. |

```yaml
- name: Tarea que podría fallar
  command: /bin/false
  ignore_errors: yes

- name: Tarea con rescue
  block:
    - command: /bin/false
  rescue:
    - debug:
        msg: 'La tarea falló, ejecutando rescue'
  always:
    - debug:
        msg: 'Esto siempre se ejecuta'
```

### Pruebas y Validación

<!-- quick: ansible-playbook site.yml --syntax-check -->

| Comando | Acción |
| --- | --- |
| `ansible-playbook site.yml --syntax-check` | Verificar sintaxis |
| `ansible-playbook site.yml --list-tasks` | Listar tareas |
| `ansible-playbook site.yml --list-hosts` | Listar hosts |
| `ansible-playbook site.yml --step` | Recorrer playbook paso a paso |
| `ansible-playbook site.yml --check --diff` | Probar con modo de verificación |

### Rendimiento y Optimización

| Comando | Acción |
| --- | --- |
| `ansible-playbook -f 10 site.yml` | Optimizar el rendimiento de la ejecución del playbook. |

```yaml
# Ejecutar tareas en paralelo
- name: Instalar paquetes
  apt:
    name: '{{ packages }}'
  vars:
    packages:
      - nginx
      - mysql-server

# Usar async para tareas de larga duración
- name: Tarea de larga duración
  command: /usr/bin/long-task
  async: 300
  poll: 5
```

## Mejores Prácticas y Consejos

### Mejores Prácticas de Seguridad

| Comando | Acción |
| --- | --- |
| `ansible-vault create group_vars/all/vault.yml` | Usar Ansible Vault para secretos |
| `host_key_checking = False` | Deshabilitar la verificación de claves de host con cautela |
| `ansible-playbook site.yml --limit production` | Limitar el alcance del playbook |

```bash
# Usar Ansible Vault para secretos
ansible-vault create group_vars/all/vault.yml
# Deshabilitar la verificación de claves de host con cautela
host_key_checking = False
# Usar become solo cuando sea necesario
become: yes
become_user: root
# Limitar el alcance del playbook
ansible-playbook site.yml --limit production
```

### Organización del Código

| Comando | Acción |
| --- | --- |
| `ansible-galaxy role init web` | Estructurar sus proyectos Ansible de manera efectiva. |

```
# Estructura de directorio recomendada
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
# Usar nombres significativos y documentación
- name: Nombre de tarea descriptivo
  # Añadir comentarios para lógica compleja
```

### Control de Versiones y Pruebas

| Comando | Acción |
| --- | --- |
| `ansible-playbook -i staging site.yml` | Probar en staging antes de producción |
| `ansible-playbook site.yml --tags "nginx,ssl"` | Usar etiquetas (tags) para ejecución selectiva |

```bash
# Usar Git para control de versiones
git init
git add .
git commit -m "Configuración inicial de Ansible"
# Probar en staging antes de producción
ansible-playbook -i staging site.yml
# Usar etiquetas (tags) para ejecución selectiva
ansible-playbook site.yml --tags "nginx,ssl"
```

## Configuración y Características Avanzadas

### Configuración de Ansible

| Comando | Acción |
| --- | --- |
| `ansible-config dump --only-changed` | Personalizar el comportamiento de Ansible con opciones de configuración. |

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

| Comando | Acción |
| --- | --- |
| `ansible-doc -t callback -l` | Mejorar la salida y el registro con plugins de callback. |

```ini
# Habilitar plugins de callback en ansible.cfg
[defaults]
stdout_callback = yaml
callbacks_enabled = profile_tasks, timer

# Configuración de callback personalizado
[callback_profile_tasks]
task_output_limit = 20
```

### Filtros y Plugins de Búsqueda (Lookup)

| Comando | Acción |
| --- | --- |
| `{{ servers \| join(', ') }}` | Usar filtros Jinja2 y plugins de búsqueda para manipulación de datos. |

```jinja2
# Filtros comunes en plantillas
{{ variable | default('default_value') }}
{{ list_var | length }}
{{ string_var | upper }}
{{ dict_var | to_nice_yaml }}
```

```yaml
# Plugins de búsqueda (lookup)
- name: Leer contenido de archivo
  debug:
    msg: "{{ lookup('file', '/etc/hostname') }}"

- name: Variable de entorno
  debug:
    msg: "{{ lookup('env', 'HOME') }}"
```

### Inventarios Dinámicos

| Comando | Acción |
| --- | --- |
| `ansible-playbook -i ec2.py site.yml` | Inventario dinámico AWS EC2 |
| `ansible-playbook -i docker.yml site.yml` | Inventario dinámico Docker |
| `ansible-playbook -i ./dynamic_inventory.py site.yml` | Script de inventario personalizado |

## Enlaces Relevantes

- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Hoja de Trucos de Shell](./shell.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
