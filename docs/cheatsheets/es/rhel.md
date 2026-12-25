---
reference: commands
title: 'Hoja de Trucos de Red Hat Enterprise Linux | LabEx'
description: 'Aprenda administración de Red Hat Enterprise Linux (RHEL) con esta hoja de trucos completa. Referencia rápida para comandos RHEL, gestión de sistemas, SELinux, gestión de paquetes y administración de Linux empresarial.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Hoja de Trucos de Red Hat Enterprise Linux

> [Aprenda Red Hat Enterprise Linux con Laboratorios Prácticos](https://labex.io/es/learn/rhel)
>
> Aprenda Red Hat Enterprise Linux a través de laboratorios prácticos y escenarios del mundo real. LabEx proporciona cursos completos de RHEL que cubren administración esencial del sistema, gestión de paquetes, gestión de servicios, configuración de red, gestión de almacenamiento y seguridad. Domine las operaciones de Linux empresarial y las técnicas de administración de sistemas.

## Información del Sistema y Monitoreo

### Versión del Sistema: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Comando | Acción |
| --- | --- |
| `cat /etc/redhat-release` | Mostrar versión de RHEL |
| `cat /etc/os-release` | Método alternativo |
| `uname -r` | Mostrar versión del kernel |
| `uname -m` | Mostrar arquitectura del sistema |

### Rendimiento del Sistema: `top` / `htop`

| Comando | Acción |
| --- | --- |
| `top` | Monitor de procesos en tiempo real |
| `htop` | Visor de procesos mejorado (si está instalado) |
| `pstree` | Mostrar árbol de procesos |
| `ps aux` | Mostrar todos los procesos |

### Información de Memoria: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Comando | Acción |
| --- | --- |
| `free -h` | Mostrar uso de memoria en formato legible por humanos |
| `cat /proc/meminfo` | Mostrar información detallada de la memoria |
| `swapon --show` | Mostrar uso de swap |

### Uso de Disco: `df` / `du`

<!-- quick: df -h -->

| Comando | Acción |
| --- | --- |
| `df -h` | Mostrar uso del sistema de archivos |
| `du -sh /var/log/*` | Mostrar tamaños de directorios |
| `du -h --max-depth=1 / \| sort -hr` | Mostrar directorios más grandes |

### Tiempo de Actividad del Sistema: `uptime` / `who`

| Comando | Acción |
| --- | --- |
| `uptime` | Mostrar tiempo de actividad y carga del sistema |
| `who` | Mostrar usuarios conectados |
| `whoami` | Mostrar usuario actual |
| `last` | Mostrar últimos inicios de sesión |

### Información de Hardware: `lscpu` / `lsblk`

| Comando | Acción |
| --- | --- |
| `lscpu` | Mostrar información de la CPU |
| `lsblk` | Mostrar dispositivos de bloque |
| `lspci` | Mostrar dispositivos PCI |
| `lsusb` | Mostrar dispositivos USB |

## Gestión de Paquetes

### Instalación de Paquetes: `dnf install` / `yum install`

| Comando | Acción |
| --- | --- |
| `sudo dnf install package-name` | Instalar un paquete (RHEL 8+) |
| `sudo yum install package-name` | Instalar un paquete (RHEL 7) |
| `sudo rpm -i package.rpm` | Instalar archivo RPM local |

```bash
# Instalar un paquete (RHEL 8+)
sudo dnf install package-name
# Instalar un paquete (RHEL 7)
sudo yum install package-name
# Instalar archivo RPM local
sudo rpm -i package.rpm
# Instalar desde repositorio específico
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
¿Cuál es la diferencia entre `dnf` y `yum` en RHEL?

- [x] dnf es el gestor de paquetes más nuevo para RHEL 8+, yum se usa en RHEL 7
- [ ] dnf es para paquetes de desarrollo, yum es para producción
- [ ] No hay diferencia, son lo mismo
- [ ] dnf está obsoleto, siempre se debe usar yum

DNF (Dandified YUM) es la versión de próxima generación de YUM y es el gestor de paquetes predeterminado en RHEL 8 y posteriores. YUM todavía se usa en RHEL 7. DNF proporciona mejor rendimiento y resolución de dependencias.
:::

### Actualización de Paquetes: `dnf update` / `yum update`

| Comando | Acción |
| --- | --- |
| `sudo dnf update` | Actualizar todos los paquetes |
| `sudo dnf update package-name` | Actualizar paquete específico |
| `dnf check-update` | Verificar actualizaciones disponibles |
| `sudo dnf update --security` | Actualizar solo parches de seguridad |

### Información de Paquetes: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Comando | Acción |
| --- | --- |
| `dnf info package-name` | Mostrar información del paquete |
| `rpm -qa` | Listar paquetes instalados |
| `dnf search keyword` | Buscar paquetes |
| `dnf deplist package-name` | Mostrar dependencias del paquete |

## Operaciones de Archivos y Directorios

### Navegación: `cd` / `pwd` / `ls`

| Comando | Acción |
| --- | --- |
| `cd /path/to/directory` | Cambiar directorio |
| `pwd` | Mostrar directorio actual |
| `ls -la` | Listar archivos y directorios |
| `ls -lh` | Listar con tamaños de archivo |
| `ls -a` | Mostrar archivos ocultos |

### Operaciones de Archivos: `cp` / `mv` / `rm`

| Comando | Acción |
| --- | --- |
| `cp source.txt destination.txt` | Copiar archivo |
| `cp -r /source/dir/ /dest/dir/` | Copiar directorio recursivamente |
| `mv oldname.txt newname.txt` | Mover/renombrar archivo |
| `rm filename.txt` | Eliminar archivo |
| `rm -rf directory/` | Eliminar directorio recursivamente |

:::quiz rhel-file-ops-1
¿Qué hace `cp -r`?

- [ ] Copia solo archivos
- [x] Copia directorios recursivamente, incluyendo todos los subdirectorios y archivos
- [ ] Elimina archivos
- [ ] Renombra archivos

El indicador `-r` (recursivo) permite a `cp` copiar directorios y su contenido, incluyendo todos los subdirectorios y archivos dentro de ellos. Sin `-r`, `cp` no puede copiar directorios.
:::

### Contenido de Archivos: `cat` / `less` / `head` / `tail`

| Comando | Acción |
| --- | --- |
| `cat filename.txt` | Mostrar contenido del archivo |
| `less filename.txt` | Ver archivo página por página |
| `head filename.txt` | Mostrar las primeras 10 líneas |
| `tail filename.txt` | Mostrar las últimas 10 líneas |
| `tail -f /var/log/messages` | Seguir archivo de registro en tiempo real |

:::quiz rhel-tail-1
¿Qué hace `tail -f /var/log/messages`?

- [ ] Muestra solo las primeras 10 líneas
- [ ] Elimina el archivo de registro
- [x] Muestra las últimas 10 líneas y sigue las nuevas entradas en tiempo real
- [ ] Archiva el archivo de registro

El indicador `-f` hace que `tail` siga el archivo, mostrando nuevas entradas de registro a medida que se escriben. Esto es esencial para el monitoreo de registros en tiempo real y la solución de problemas.
:::

### Permisos de Archivos: `chmod` / `chown` / `chgrp`

| Comando | Acción |
| --- | --- |
| `chmod 755 script.sh` | Cambiar permisos de archivo |
| `sudo chown user:group filename.txt` | Cambiar propiedad del archivo |
| `sudo chgrp newgroup filename.txt` | Cambiar propiedad del grupo |
| `sudo chmod -R 644 /path/to/directory/` | Cambio de permisos recursivo |

### Búsqueda de Archivos: `find` / `locate` / `grep`

| Comando | Acción |
| --- | --- |
| `find /path -name "*.txt"` | Encontrar archivos por nombre |
| `find /path -size +100M` | Encontrar archivos por tamaño |
| `grep "pattern" filename.txt` | Buscar texto en archivos |
| `grep -r "pattern" /path/to/directory/` | Búsqueda de texto recursiva |

### Archivo y Compresión: `tar` / `gzip`

| Comando | Acción |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Crear archivo tar |
| `tar -xzf archive.tar.gz` | Extraer archivo tar |
| `zip -r archive.zip /path/to/directory/` | Crear archivo zip |
| `unzip archive.zip` | Extraer archivo zip |

## Gestión de Servicios

### Control de Servicios: `systemctl`

| Comando | Acción |
| --- | --- |
| `sudo systemctl start service-name` | Iniciar un servicio |
| `sudo systemctl stop service-name` | Detener un servicio |
| `sudo systemctl restart service-name` | Reiniciar un servicio |
| `systemctl status service-name` | Verificar estado del servicio |
| `sudo systemctl enable service-name` | Habilitar servicio al inicio |
| `sudo systemctl disable service-name` | Deshabilitar servicio al inicio |

### Información de Servicios: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Comando | Acción |
| --- | --- |
| `systemctl list-units --type=service` | Listar todos los servicios activos |
| `systemctl list-unit-files --type=service --state=enabled` | Listar todos los servicios habilitados |
| `systemctl list-dependencies service-name` | Mostrar dependencias del servicio |

### Registros del Sistema: `journalctl`

<!-- quick: journalctl -b -p err -->

| Comando | Acción |
| --- | --- |
| `journalctl` | Ver todos los registros |
| `journalctl -u service-name` | Ver registros para un servicio específico |
| `journalctl -f` | Seguir registros en tiempo real |
| `journalctl -b` | Ver registros del último arranque |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | Ver registros por rango de tiempo |

### Gestión de Procesos: `ps` / `kill` / `killall`

| Comando | Acción |
| --- | --- |
| `ps aux` | Mostrar procesos en ejecución |
| `kill 1234` | Matar proceso por PID |
| `killall process-name` | Matar proceso por nombre |
| `kill -9 1234` | Matar proceso forzadamente |
| `pstree` | Mostrar jerarquía de procesos |

## Gestión de Usuarios y Grupos

### Gestión de Usuarios: `useradd` / `usermod` / `userdel`

| Comando | Acción |
| --- | --- |
| `sudo useradd -m username` | Añadir nuevo usuario |
| `sudo passwd username` | Establecer contraseña de usuario |
| `sudo userdel -r username` | Eliminar cuenta de usuario |
| `sudo usermod -L username` | Bloquear cuenta de usuario |

```bash
# Añadir nuevo usuario
sudo useradd -m username
# Establecer contraseña de usuario
sudo passwd username
# Modificar cuenta de usuario
sudo usermod -aG groupname
username
# Eliminar cuenta de usuario
sudo userdel -r username
# Bloquear cuenta de usuario
sudo usermod -L username
```

### Gestión de Grupos: `groupadd` / `groupmod` / `groupdel`

| Comando | Acción |
| --- | --- |
| `sudo groupadd groupname` | Añadir nuevo grupo |
| `sudo groupdel groupname` | Eliminar grupo |
| `groups username` | Listar grupos de usuario |

```bash
# Añadir nuevo grupo
sudo groupadd groupname
# Añadir usuario al grupo
sudo usermod -aG groupname
username
# Eliminar usuario del grupo
sudo gpasswd -d username
groupname
# Eliminar grupo
sudo groupdel groupname
# Listar grupos de usuario
groups username
```

### Control de Acceso: `su` / `sudo`

| Comando | Acción |
| --- | --- |
| `su -` | Cambiar a usuario root |
| `su - username` | Cambiar a usuario específico |
| `sudo command` | Ejecutar comando como root |
| `sudo visudo` | Editar archivo sudoers |
| `sudo -l` | Verificar permisos de sudo |

## Configuración de Red

### Información de Red: `ip` / `nmcli`

| Comando | Acción |
| --- | --- |
| `ip addr show` | Mostrar interfaces de red |
| `ip route show` | Mostrar tabla de enrutamiento |
| `nmcli connection show` | Mostrar conexiones del gestor de red |
| `nmcli device status` | Mostrar estado del dispositivo |

### Configuración de Red: `nmtui` / `nmcli`

| Comando | Acción |
| --- | --- |
| `sudo nmtui` | Configuración de red basada en texto |
| `sudo nmcli connection up "eth0"` | Activar conexión |

```bash
# Configuración de red basada en texto
sudo nmtui
# Añadir nueva conexión
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Modificar conexión
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Activar conexión
sudo nmcli connection up "eth0"
```

### Pruebas de Red: `ping` / `curl` / `wget`

| Comando | Acción |
| --- | --- |
| `ping google.com` | Probar conectividad |
| `telnet hostname 80` | Probar puerto específico |
| `wget http://example.com/file.txt` | Descargar archivo |
| `curl -I http://example.com` | Probar peticiones HTTP |

### Gestión de Firewall: `firewall-cmd`

| Comando | Acción |
| --- | --- |
| `sudo firewall-cmd --state` | Mostrar estado del firewall |
| `sudo firewall-cmd --get-active-zones` | Listar zonas activas |
| `sudo firewall-cmd --permanent --add-service=http` | Añadir servicio al firewall |
| `sudo firewall-cmd --reload` | Recargar reglas del firewall |

## Gestión de Almacenamiento

### Gestión de Discos: `fdisk` / `parted`

| Comando | Acción |
| --- | --- |
| `sudo fdisk -l` | Listar particiones de disco |
| `sudo fdisk /dev/sda` | Editor de particiones interactivo |
| `sudo parted /dev/sda mklabel gpt` | Crear tabla de particiones |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Crear nueva partición |

### Gestión de Sistemas de Archivos: `mkfs` / `mount`

| Comando | Acción |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Crear sistema de archivos ext4 |
| `sudo mount /dev/sda1 /mnt/data` | Montar sistema de archivos |
| `sudo umount /mnt/data` | Desmontar sistema de archivos |
| `sudo fsck /dev/sda1` | Comprobar sistema de archivos |

### Gestión de LVM: `pvcreate` / `vgcreate` / `lvcreate`

| Comando | Acción |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Crear volumen físico |
| `sudo vgcreate vg_data /dev/sdb` | Crear grupo de volúmenes |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Crear volumen lógico |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Extender volumen lógico |

### Configuración de Montaje: `/etc/fstab`

| Comando | Acción |
| --- | --- |
| `sudo vi /etc/fstab` | Editar archivo fstab |
| `sudo mount -a` | Probar entradas de fstab |
| `mount \| column -t` | Mostrar sistemas de archivos montados |

## Seguridad y SELinux

### Gestión de SELinux: `getenforce` / `setenforce`

| Comando | Acción |
| --- | --- |
| `getenforce` | Verificar estado de SELinux |
| `sudo setenforce 0` | Establecer SELinux en permisivo |
| `sudo setenforce 1` | Establecer SELinux en forzando |
| `ls -Z filename` | Verificar contexto de SELinux |
| `sudo chcon -t httpd_exec_t /path/to/file` | Cambiar contexto de SELinux |

### Herramientas SELinux: `sealert` / `ausearch`

| Comando | Acción |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | Revisar alertas de SELinux |
| `sudo ausearch -m avc -ts recent` | Buscar en registros de auditoría |

```bash
# Revisar alertas de SELinux
sudo sealert -a /var/log/audit/audit.log
# Buscar en registros de auditoría
sudo ausearch -m avc -ts recent
# Generar política SELinux
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### Configuración SSH: `/etc/ssh/sshd_config`

| Comando | Acción |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | Editar configuración de SSH |
| `sudo systemctl restart sshd` | Reiniciar servicio SSH |
| `ssh user@hostname` | Probar conexión SSH |
| `ssh-copy-id user@hostname` | Copiar clave SSH |

### Actualizaciones del Sistema: `dnf update`

| Comando | Acción |
| --- | --- |
| `sudo dnf update` | Actualizar todos los paquetes |
| `sudo dnf update --security` | Actualizar solo parches de seguridad |
| `dnf check-update --security` | Verificar actualizaciones disponibles |
| `sudo systemctl enable dnf-automatic.timer` | Habilitar actualizaciones automáticas |

## Monitoreo de Rendimiento

### Monitoreo del Sistema: `iostat` / `vmstat`

| Comando | Acción |
| --- | --- |
| `iostat -x 1` | Mostrar estadísticas de E/S |
| `vmstat 1` | Mostrar estadísticas de memoria virtual |
| `ss -tuln` | Mostrar estadísticas de red |
| `iotop` | Mostrar E/S de disco |

### Uso de Recursos: `sar` / `top`

| Comando | Acción |
| --- | --- |
| `sar -u 1 3` | Informe de actividad del sistema |
| `sar -r` | Informe de uso de memoria |
| `sar -n DEV` | Informe de actividad de red |
| `uptime` | Monitoreo de promedio de carga |

### Análisis de Procesos: `strace` / `lsof`

| Comando | Acción |
| --- | --- |
| `strace -p 1234` | Rastrear llamadas al sistema |
| `lsof` | Listar archivos abiertos |
| `lsof -p 1234` | Mostrar archivos abiertos por proceso |
| `lsof -i` | Mostrar conexiones de red |

### Ajuste de Rendimiento: `tuned`

| Comando | Acción |
| --- | --- |
| `tuned-adm list` | Listar perfiles disponibles |
| `tuned-adm active` | Mostrar perfil activo |
| `sudo tuned-adm profile throughput-performance` | Establecer perfil de rendimiento |
| `sudo tuned-adm profile_mode` | Modo de perfil personalizado |

## Instalación y Configuración de RHEL

### Registro del Sistema: `subscription-manager`

| Comando | Acción |
| --- | --- |
| `subscription-manager status` | Registra el sistema con el Portal del Cliente de Red Hat. |

```bash
# Registrar sistema
sudo subscription-manager
register --username
your_username
# Adjuntar suscripciones automáticamente
sudo subscription-manager
attach --auto
# Listar suscripciones disponibles
subscription-manager list --
available
# Mostrar estado del sistema
subscription-manager status
```

### Gestión de Repositorios: `dnf config-manager`

| Comando | Acción |
| --- | --- |
| `dnf repolist` | Administra repositorios de software. |

```bash
# Listar repositorios habilitados
dnf repolist
# Habilitar repositorio
sudo dnf config-manager --
enable repository-name
# Deshabilitar repositorio
sudo dnf config-manager --
disable repository-name
# Añadir nuevo repositorio
sudo dnf config-manager --add-
repo https://example.com/repo
```

### Configuración del Sistema: `hostnamectl` / `timedatectl`

| Comando | Acción |
| --- | --- |
| `hostnamectl` | Mostrar información del sistema |
| `timedatectl` | Mostrar configuración de hora |

```bash
# Establecer nombre de host
sudo hostnamectl set-hostname
new-hostname
# Mostrar información del sistema
hostnamectl
# Establecer zona horaria
sudo timedatectl set-timezone
America/New_York
# Mostrar configuración de hora
timedatectl
```

## Solución de Problemas y Diagnóstico

### Registros del Sistema: `/var/log/`

| Comando | Acción |
| --- | --- |
| `sudo tail -f /var/log/messages` | Ver mensajes del sistema |
| `sudo tail -f /var/log/secure` | Ver registros de autenticación |
| `sudo journalctl -b` | Ver registros de arranque |
| `dmesg \| tail` | Ver mensajes del kernel |

### Diagnóstico de Hardware: `dmidecode` / `lshw`

| Comando | Acción |
| --- | --- |
| `sudo dmidecode -t system` | Mostrar información de hardware |
| `sudo lshw -short` | Listar componentes de hardware |
| `sudo dmidecode -t memory` | Verificar información de memoria |
| `lscpu` | Mostrar información de la CPU |

### Solución de Problemas de Red: `netstat` / `ss`

| Comando | Acción |
| --- | --- |
| `ss -tuln` | Mostrar conexiones de red |
| `ip route show` | Mostrar tabla de enrutamiento |
| `nslookup google.com` | Probar resolución DNS |
| `traceroute google.com` | Rastrear ruta de red |

### Recuperación y Rescate: `systemctl rescue`

| Comando | Acción |
| --- | --- |
| `sudo systemctl rescue` | Entrar en modo rescate |
| `sudo systemctl emergency` | Entrar en modo de emergencia |
| `sudo systemctl reset-failed` | Restablecer servicios fallidos |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Reconfigurar cargador de arranque |

## Automatización y Scripting

### Trabajos Cron: `crontab`

| Comando | Acción |
| --- | --- |
| `crontab -e` | Editar crontab del usuario |
| `crontab -l` | Listar crontab del usuario |
| `crontab -r` | Eliminar crontab del usuario |
| `0 2 * * * /path/to/script.sh` | Ejemplo: Ejecutar script diariamente a las 2 AM |

### Scripting de Shell: `bash`

| Comando | Acción |
| --- | --- |
| `bash -n script.sh` | Crea y ejecuta scripts de shell para automatización. |

```bash
#!/bin/bash
# Script simple de respaldo
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Copia de seguridad completada: backup_$DATE.tar.gz"
```

### Variables de Entorno: `export` / `env`

| Comando | Acción |
| --- | --- |
| `export MY_VAR="value"` | Establecer variable de entorno |
| `env` | Mostrar todas las variables de entorno |
| `echo $PATH` | Mostrar variable específica |
| `export PATH=$PATH:/new/directory` | Añadir a PATH |

### Automatización del Sistema: `systemd timers`

| Comando | Acción |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Crear archivo de unidad timer |
| `systemctl list-timers` | Listar temporizadores activos |

```bash
# Crear archivo de unidad timer
sudo vi /etc/systemd/system/backup.timer
# Habilitar e iniciar temporizador
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# Listar temporizadores activos
systemctl list-timers
```

## Enlaces Relevantes

- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Hoja de Trucos de Shell](./shell.md)
- [Hoja de Trucos de Git](./git.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Ciberseguridad](./cybersecurity.md)
