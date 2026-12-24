---
reference: commands
title: 'Hoja de trucos de comandos Ubuntu | LabEx'
description: 'Busca archivos en Ubuntu, comprueba el uso de disco y memoria y consulta los procesos en ejecución y los registros del sistema.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Hoja de trucos de comandos Ubuntu

> [Explora más comandos Ubuntu y Linux](https://linux-commands.labex.io/)
>
> Use esta hoja de trucos de comandos Ubuntu como referencia práctica de administración Linux. Cubre información del sistema, archivos, permisos, usuarios, paquetes apt, servicios systemd, procesos, redes, almacenamiento, logs, conceptos básicos de firewall y actualizaciones de seguridad.

## Información y Estado del Sistema

### Información del Sistema: `uname`

<!-- quick: uname -a -->

| Comando | Acción |
| --- | --- |
| `uname` | Mostrar nombre del kernel |
| `uname -a` | Mostrar toda la información del sistema |
| `uname -r` | Mostrar versión del kernel |
| `uname -m` | Mostrar arquitectura |
| `uname -o` | Mostrar sistema operativo |

### Información de Hardware: `lscpu`, `lsblk`

| Comando | Acción |
| --- | --- |
| `lscpu` | Información de la CPU |
| `lsblk` | Dispositivos de bloque (discos, particiones) |
| `free -h` | Información de memoria |
| `df -h` | Uso de disco por sistema de archivos |

### Tiempo de Actividad del Sistema: `uptime`

<!-- quick: uptime -->

| Comando | Acción |
| --- | --- |
| `uptime` | Tiempo de actividad y carga del sistema |
| `uptime -p` | Información de tiempo de actividad más detallada |
| `uptime -s` | Mostrar tiempo de actividad desde una fecha específica |

### Usuarios Actuales: `who`, `w`

| Comando | Acción |
| --- | --- |
| `who` | Mostrar usuarios conectados |
| `w` | Información detallada del usuario con actividades |
| `whoami` | Mostrar nombre de usuario actual |
| `last` | Mostrar historial de inicio de sesión |

### Variables de Entorno: `env`

| Comando | Acción |
| --- | --- |
| `env` | Mostrar todas las variables de entorno |
| `echo $HOME` | Mostrar variable específica |
| `export PATH=$PATH:/new/path` | Establecer variable de entorno |
| `echo $PATH` | Mostrar variable PATH |

### Fecha y Hora: `date`, `timedatectl`

| Comando | Acción |
| --- | --- |
| `date` | Fecha y hora actuales |
| `date MMddhhmmyyyy` | Establecer hora del sistema (como root) |
| `timedatectl` | Información de zona horaria |
| `timedatectl set-timezone America/New_York` | Establecer zona horaria |

## Operaciones de Archivos y Directorios

### Listar Archivos: `ls`

<!-- quick: ls -lah -->

| Comando | Acción |
| --- | --- |
| `ls` | Listar archivos en el directorio actual |
| `ls -l` | Listado detallado con permisos |
| `ls -la` | Mostrar archivos ocultos |
| `ls -lh` | Tamaños de archivo legibles por humanos |
| `ls -lt` | Ordenar por tiempo de modificación |

### Navegar Directorios: `cd`, `pwd`

| Comando | Acción |
| --- | --- |
| `cd` | Ir al directorio de inicio |
| `cd /path/to/directory` | Ir a un directorio específico |
| `cd ..` | Subir un nivel |
| `pwd` | Mostrar directorio actual |
| `cd -` | Ir al directorio anterior |

:::quiz linux-cd-pwd-1
¿Qué comando muestra el directorio de trabajo actual?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

El comando `pwd` (print working directory) muestra la ruta completa del directorio actual en el que se encuentra.
:::

### Crear y Eliminar: `mkdir`, `rmdir`, `rm`

| Comando | Acción |
| --- | --- |
| `mkdir newdir` | Crear directorio |
| `mkdir -p path/to/nested/dir` | Crear directorios anidados |
| `rmdir dirname` | Eliminar directorio vacío |
| `rm filename` | Eliminar archivo |
| `rm -rf dirname` | Eliminar directorio recursivamente |

### Ver Contenido de Archivos: `cat`, `less`, `head`, `tail`

| Comando | Acción |
| --- | --- |
| `cat filename` | Mostrar archivo completo |
| `less filename` | Ver archivo con paginación |
| `head filename` | Mostrar las primeras 10 líneas |
| `tail filename` | Mostrar las últimas 10 líneas |
| `tail -f logfile` | Seguir cambios en el archivo en tiempo real |

### Copiar y Mover: `cp`, `mv`

| Comando | Acción |
| --- | --- |
| `cp source.txt destination.txt` | Copiar archivo |
| `cp -r sourcedir/ destdir/` | Copiar directorio recursivamente |
| `mv oldname.txt newname.txt` | Mover/renombrar archivo |
| `mv file.txt /path/to/destination/` | Mover a un directorio diferente |
| `cp -p file.txt backup.txt` | Copiar preservando atributos |

### Encontrar Archivos: `find`, `locate`

<!-- quick: find . -name '*.log' -->

| Comando | Acción |
| --- | --- |
| `find /path -name "filename"` | Buscar por nombre |
| `find /path -mtime -7` | Encontrar archivos modificados en los últimos 7 días |
| `find /path -type f -name "*.txt"` | Buscar por tipo de archivo |
| `locate filename` | Localizar archivos rápidamente (requiere updatedb) |
| `find /path -name "*.log" -exec rm {} \;` | Encontrar y ejecutar comando |

### Permisos de Archivo: `chmod`, `chown`

| Comando | Acción |
| --- | --- |
| `chmod 755 filename` | Cambiar permisos (numérico) |
| `chmod +x script.sh` | Añadir permiso de ejecución |
| `chown user:group filename` | Cambiar propiedad |
| `chown -R user:group directory/` | Cambiar propiedad recursivamente |
| `ls -l filename` | Ver permisos de archivo |

:::quiz linux-chmod-1
¿Qué establece `chmod 755 filename` para los permisos?

- [ ] Lectura, escritura, ejecución para el propietario; lectura para grupo y otros
- [ ] Lectura, escritura para el propietario; lectura, ejecución para grupo y otros
- [x] Lectura, escritura, ejecución para el propietario; lectura, ejecución para grupo y otros
- [ ] Lectura, escritura para el propietario; lectura para grupo y otros

`chmod 755` establece: propietario = 7 (rwx), grupo = 5 (r-x), otros = 5 (r-x). Este es un conjunto de permisos común para archivos ejecutables y directorios.
:::

## Gestión de Procesos

### Listado de Procesos: `ps`

<!-- quick: ps aux -->

| Comando | Acción |
| --- | --- |
| `ps` | Mostrar procesos del usuario |
| `ps aux` | Mostrar todos los procesos con detalles |
| `ps -ef --forest` | Mostrar árbol de procesos |
| `ps -u username` | Mostrar procesos por usuario |

### Matar Procesos: `kill`, `killall`

| Comando | Acción |
| --- | --- |
| `top` | Monitor de procesos en tiempo real |
| `kill 1234` | Matar proceso por PID |
| `kill -9 1234` | Matar proceso forzosamente |
| `killall processname` | Matar por nombre de proceso |
| `kill -l` | Listar todas las señales |
| `kill -HUP 1234` | Enviar señal específica |

:::quiz linux-kill-1
¿Qué señal envía el comando `kill -9` a un proceso?

- [ ] SIGTERM (terminar elegantemente)
- [ ] SIGHUP (colgar)
- [ ] SIGINT (interrumpir)
- [x] SIGKILL (matar forzosamente, no se puede ignorar)

`kill -9` envía SIGKILL, que termina forzosamente un proceso inmediatamente. Esta señal no puede ser capturada o ignorada por el proceso, lo que la hace útil para matar procesos que no responden.
:::

### Trabajos en Segundo Plano: `jobs`, `bg`, `fg`

| Comando | Acción |
| --- | --- |
| `jobs` | Listar trabajos activos |
| `bg %1` | Enviar trabajo al segundo plano |
| `fg %1` | Traer trabajo al primer plano |
| `command &` | Ejecutar comando en segundo plano |
| `nohup command &` | Desvincular del terminal |

### Monitor del Sistema: `htop`, `systemctl`

| Comando | Acción |
| --- | --- |
| `htop` | Visor de procesos mejorado (si está instalado) |
| `systemctl status servicename` | Verificar estado del servicio |
| `systemctl start servicename` | Iniciar servicio |
| `systemctl enable servicename` | Habilitar servicio al arranque |
| `journalctl -f` | Ver registros del sistema |

## Operaciones de Red

### Configuración de Red: `ip`, `ifconfig`

| Comando | Acción |
| --- | --- |
| `ip addr show` | Mostrar interfaces de red |
| `ip route show` | Mostrar tabla de enrutamiento |
| `ip addr add 192.168.1.10/24 dev eth0` | Configurar interfaz (temporal) |
| `ip link set eth0 up` | Activar/desactivar interfaz |
| `ifconfig` | Configuración de interfaz heredada |

### Pruebas de Red: `ping`, `traceroute`

| Comando | Acción |
| --- | --- |
| `ping google.com` | Probar conectividad |
| `ping -c 4 192.168.1.1` | Ping con límite de conteo |
| `traceroute google.com` | Trazar ruta al destino |
| `mtr google.com` | MTR - herramienta de diagnóstico de red |

:::quiz linux-ping-1
¿Qué hace el comando `ping -c 4`?

- [ ] Hacer ping con un tiempo de espera de 4 segundos
- [x] Enviar 4 paquetes de ping y detenerse
- [ ] Hacer ping a 4 hosts diferentes
- [ ] Esperar 4 segundos entre pings

La opción `-c` especifica el número de paquetes a enviar. `ping -c 4` enviará exactamente 4 paquetes de solicitud de eco ICMP y luego se detendrá, mostrando los resultados.
:::

### Análisis de Puertos y Conexiones: `netstat`, `ss`

| Comando | Acción |
| --- | --- |
| `netstat -tuln` | Mostrar todas las conexiones |
| `netstat -tuln \| grep LISTEN` | Mostrar puertos en escucha |
| `ss -tuln` | Reemplazo moderno de netstat |
| `netstat -tulnp` | Mostrar procesos que usan puertos |
| `netstat -tuln \| grep :80` | Verificar puerto específico |

### Transferencia de Archivos: `scp`, `rsync`

| Comando | Acción |
| --- | --- |
| `scp file.txt user@host:/path/` | Copiar archivo a host remoto |
| `scp user@host:/path/file.txt ./` | Copiar desde host remoto |
| `rsync -avz localdir/ user@host:/remotedir/` | Sincronizar directorios |
| `rsync -avz --progress src/ dest/` | Rsync con progreso |

## Procesamiento de Texto y Búsqueda

### Búsqueda de Texto: `grep`

| Comando | Acción |
| --- | --- |
| `grep "pattern" filename` | Buscar patrón en archivo |
| `grep -i "pattern" filename` | Búsqueda insensible a mayúsculas y minúsculas |
| `grep -r "pattern" /path/` | Búsqueda recursiva en directorios |
| `grep -n "pattern" filename` | Mostrar números de línea |
| `grep -c "pattern" filename` | Contar líneas coincidentes |

:::quiz linux-grep-1
¿Qué opción de `grep` realiza una búsqueda insensible a mayúsculas y minúsculas?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

La opción `-i` hace que grep no distinga entre mayúsculas y minúsculas, por lo que coincidirá con "Error", "ERROR" y "error".
:::

### Manipulación de Texto: `sed`, `awk`

| Comando | Acción |
| --- | --- |
| `sed 's/old/new/g' filename` | Reemplazar texto en archivo |
| `sed '/pattern/d' filename` | Eliminar líneas que contienen patrón |
| `awk '{print $1, $3}' filename` | Imprimir campos específicos |
| `awk '{sum += $1} END {print sum}' filename` | Sumar valores en columna |

### Ordenar y Contar: `sort`, `uniq`, `wc`

| Comando | Acción |
| --- | --- |
| `sort filename` | Ordenar contenido de archivo |
| `sort -n numbers.txt` | Ordenar numéricamente |
| `uniq filename` | Eliminar líneas duplicadas |
| `sort filename \| uniq` | Ordenar y eliminar duplicados |
| `wc filename` | Contar líneas, palabras, caracteres |
| `wc -l filename` | Contar solo líneas |

### Cortar y Pegar: `cut`, `paste`

| Comando | Acción |
| --- | --- |
| `cut -d',' -f1 file.csv` | Extraer primera columna |
| `cut -c1-10 filename` | Extraer rango de caracteres |
| `paste file1.txt file2.txt` | Combinar archivos lado a lado |
| `cut -d':' -f1,3 /etc/passwd` | Usar delimitador personalizado |

## Archivo y Compresión

### Crear Archivos: `tar`

| Comando | Acción |
| --- | --- |
| `tar -cf archive.tar files/` | Crear archivo tar |
| `tar -czf archive.tar.gz files/` | Crear archivo comprimido |
| `tar -xf archive.tar` | Extraer archivo |
| `tar -xzf archive.tar.gz` | Extraer archivo comprimido |
| `tar -tf archive.tar` | Listar contenido del archivo |

### Compresión: `gzip`, `zip`

| Comando | Acción |
| --- | --- |
| `gzip filename` | Comprimir archivo con gzip |
| `gunzip filename.gz` | Descomprimir archivo gzip |
| `zip archive.zip file1 file2` | Crear archivo zip |
| `unzip archive.zip` | Extraer archivo zip |
| `unzip -l archive.zip` | Listar contenido de zip |

### Archivos Avanzados: Opciones de `tar`

| Comando | Acción |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | Crear archivo con compresión |
| `tar -xzf archive.tar.gz -C /destination/` | Extraer a un directorio específico |
| `tar -rf archive.tar newfile.txt` | Añadir archivos a archivo existente |
| `tar -uf archive.tar files/` | Actualizar archivo con archivos más nuevos |

### Espacio en Disco: `du`

<!-- quick: df -h -->

| Comando | Acción |
| --- | --- |
| `du -h /path/` | Mostrar tamaños de directorio |
| `du -sh /path/` | Resumen del tamaño total |
| `du -h --max-depth=1 /path/` | Mostrar tamaños de todos los subdirectorios |
| `du -h \| sort -hr \| head -10` | Directorios más grandes primero |

## Monitoreo y Rendimiento del Sistema

### Uso de Memoria: `free`, `vmstat`

<!-- quick: free -h -->

| Comando | Acción |
| --- | --- |
| `free -h` | Resumen del uso de memoria |
| `cat /proc/meminfo` | Estadísticas detalladas de memoria |
| `vmstat` | Estadísticas de memoria virtual |
| `vmstat 2` | Uso de memoria cada 2 segundos |
| `swapon --show` | Mostrar uso de swap |

### Disco I/O: `iostat`, `iotop`

| Comando | Acción |
| --- | --- |
| `iostat` | Estadísticas de I/O (requiere sysstat) |
| `iostat 2` | Estadísticas de I/O cada 2 segundos |
| `iotop` | Monitorear I/O de disco por proceso |
| `iostat -x /dev/sda` | Mostrar uso de I/O para un dispositivo específico |

### Carga del Sistema: `top`, `htop`

| Comando | Acción |
| --- | --- |
| `top` | Monitor de procesos en tiempo real |
| `htop` | Visor de procesos mejorado |
| `uptime` | Mostrar promedios de carga |
| `lscpu` | Mostrar información de la CPU |
| `top -p PID` | Monitorear proceso específico |

### Archivos de Registro: `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| Comando | Acción |
| --- | --- |
| `journalctl` | Ver registros del sistema |
| `journalctl -f` | Seguir registros en tiempo real |
| `journalctl -u servicename` | Ver registros para un servicio específico |
| `dmesg` | Mensajes del kernel |
| `dmesg \| tail` | Mensajes del último arranque |

## Gestión de Usuarios y Permisos

### Operaciones de Usuario: `useradd`, `usermod`, `userdel`

| Comando | Acción |
| --- | --- |
| `useradd username` | Añadir nuevo usuario |
| `useradd -m username` | Añadir usuario con directorio home |
| `usermod -aG groupname username` | Modificar cuenta de usuario |
| `userdel username` | Eliminar cuenta de usuario |
| `userdel -r username` | Eliminar usuario con directorio home |

### Gestión de Grupos: `groupadd`, `groups`

| Comando | Acción |
| --- | --- |
| `groupadd groupname` | Crear nuevo grupo |
| `groups username` | Mostrar grupos del usuario |
| `cat /etc/group` | Mostrar todos los grupos |
| `usermod -aG groupname username` | Añadir usuario a grupo |
| `usermod -g groupname username` | Cambiar grupo primario del usuario |

### Cambiar de Usuario: `su`, `sudo`

| Comando | Acción |
| --- | --- |
| `su -` | Cambiar a usuario root |
| `su - username` | Cambiar a usuario específico |
| `sudo command` | Ejecutar comando como root |
| `sudo -u username command` | Ejecutar comando como usuario específico |
| `visudo` | Editar archivo sudoers |

### Gestión de Contraseñas: `passwd`, `chage`

| Comando | Acción |
| --- | --- |
| `passwd` | Cambiar contraseña |
| `passwd username` | Cambiar contraseña de otro usuario (como root) |
| `chage -l username` | Mostrar información de caducidad de contraseña |
| `chage -M 90 username` | Establecer caducidad de contraseña |
| `passwd -e username` | Forzar cambio de contraseña al próximo inicio de sesión |

## Gestión de Paquetes

### APT (Debian/Ubuntu): `apt`, `apt-get`

| Comando | Acción |
| --- | --- |
| `apt update` | Actualizar lista de paquetes |
| `apt upgrade` | Actualizar todos los paquetes |
| `apt install packagename` | Instalar paquete |
| `apt remove packagename` | Eliminar paquete |
| `apt search packagename` | Buscar paquetes |
| `apt show packagename` | Mostrar información del paquete |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| Comando | Acción |
| --- | --- |
| `yum install packagename` | Instalar paquete |
| `yum update` | Actualizar todos los paquetes |
| `yum remove packagename` | Eliminar paquete |
| `yum search packagename` | Buscar paquetes |
| `yum list installed` | Listar paquetes instalados |

### Paquetes Snap: `snap`

| Comando | Acción |
| --- | --- |
| `snap install packagename` | Instalar paquete snap |
| `snap list` | Listar snaps instalados |
| `snap refresh` | Actualizar paquetes snap |
| `snap remove packagename` | Eliminar paquete snap |
| `snap find packagename` | Buscar paquetes snap |

### Paquetes Flatpak: `flatpak`

| Comando | Acción |
| --- | --- |
| `flatpak install packagename` | Instalar flatpak |
| `flatpak list` | Listar flatpaks instalados |
| `flatpak update` | Actualizar paquetes flatpak |
| `flatpak uninstall packagename` | Desinstalar flatpak |
| `flatpak search packagename` | Buscar paquetes flatpak |

## Shell y Scripting

### Historial de Comandos: `history`

| Comando | Acción |
| --- | --- |
| `history` | Mostrar historial de comandos |
| `history 10` | Mostrar los últimos 10 comandos |
| `!!` | Ejecutar comando anterior |
| `!123` | Ejecutar comando por número |
| `Ctrl+R` | Buscar historial interactivamente |

### Alias y Funciones: `alias`

| Comando | Acción |
| --- | --- |
| `alias ll='ls -la'` | Crear alias |
| `alias` | Mostrar todos los alias |
| `unalias ll` | Eliminar alias |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | Hacer alias permanente (añadir a .bashrc) |

### Redirección de Entrada/Salida

| Comando | Acción |
| --- | --- |
| `command > output.txt` | Redirigir salida a archivo |
| `command >> output.txt` | Añadir salida a archivo |
| `command &> output.txt` | Redirigir stdout y stderr |
| `command1 \| command2` | Enviar salida a otro comando |

```bash
# Redirigir salida a archivo
command > output.txt
# Añadir salida a archivo
command >> output.txt
# Redirigir entrada desde archivo
command < input.txt
# Redirigir stdout y stderr
command &> output.txt
# Enviar salida a otro comando
command1 | command2
```

### Configuración del Entorno: `.bashrc`, `.profile`

| Comando | Acción |
| --- | --- |
| `nano ~/.bashrc` | Editar configuración de bash |
| `source ~/.bashrc` | Recargar configuración |
| `export VARIABLE=value` | Establecer variable de entorno |
| `export PATH=$PATH:/new/path` | Añadir a PATH |
| `printenv` | Mostrar variables de entorno |

## Instalación y Configuración del Sistema

### Opciones de Distribución: Ubuntu, CentOS, Debian

| Comando | Acción |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Stable |
| `sha256sum linux.iso` | Verificar integridad de ISO |

### Arranque e Instalación: USB, Red

| Comando | Acción |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | Crear USB de arranque (Linux) |

```bash
# Crear USB de arranque (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# Crear USB de arranque (multiplataforma)
# Usar herramientas como Rufus, Etcher o UNetbootin
# Instalación en red
# Configurar arranque PXE para instalaciones en red
```

### Configuración Inicial: Usuarios, Red, SSH

| Comando | Acción |
| --- | --- |
| `hostnamectl set-hostname newname` | Establecer nombre de host |

```bash
# Establecer nombre de host
hostnamectl set-hostname newname
# Configurar IP estática
# Editar /etc/netplan/ (Ubuntu) o /etc/network/interfaces
# Habilitar servicio SSH
systemctl enable ssh
systemctl start ssh
# Configurar firewall
ufw enable
ufw allow ssh
```

## Seguridad y Mejores Prácticas

### Configuración del Firewall: `ufw`, `iptables`

| Comando | Acción |
| --- | --- |
| `ufw enable` | Habilitar firewall UFW |
| `ufw allow 22/tcp` | Permitir puerto específico |
| `ufw allow ssh` | Permitir servicio por nombre |
| `ufw deny 23` | Denegar acceso |
| `ufw status verbose` | Mostrar estado del firewall |
| `iptables -L` | Reglas avanzadas con iptables |

### Integridad de Archivos: `checksums`

| Comando | Acción |
| --- | --- |
| `md5sum filename` | Generar checksum MD5 |
| `sha256sum filename` | Generar checksum SHA256 |
| `sha256sum -c checksums.txt` | Verificar checksum |
| `sha256sum *.txt > checksums.txt` | Crear archivo de checksum |

### Actualizaciones del Sistema: Parches de Seguridad

| Comando | Acción |
| --- | --- |
| `apt update && apt upgrade` | Actualizaciones de seguridad de Ubuntu |
| `unattended-upgrades` | Actualizaciones de seguridad automáticas |
| `yum update --security` | Actualizaciones de CentOS/RHEL |
| `apt list --upgradable` | Listar actualizaciones disponibles |

### Monitoreo de Registros: Eventos de Seguridad

| Comando | Acción |
| --- | --- |
| `tail -f /var/log/auth.log` | Monitorear registros de autenticación |
| `grep "Failed password" /var/log/auth.log` | Verificar intentos de inicio de sesión fallidos |
| `tail -f /var/log/syslog` | Monitorear registros del sistema |
| `last` | Ver historial de inicio de sesión |
| `journalctl -p err` | Revisar actividades sospechosas |

## Solución de Problemas y Recuperación

### Problemas de Arranque: Recuperación de GRUB

| Comando | Acción |
| --- | --- |
| `mount /dev/sda1 /mnt` | Montar sistema de archivos raíz |
| `chroot /mnt` | Chroot al sistema |
| `grub-install /dev/sda` | Reinstalar GRUB |
| `update-grub` | Actualizar configuración de GRUB |

```bash
# Arrancar desde modo de rescate
# Acceder al menú GRUB durante el arranque
# Montar sistema de archivos raíz
mount /dev/sda1 /mnt
# Chroot al sistema
chroot /mnt
# Reinstalar GRUB
grub-install /dev/sda
# Actualizar configuración de GRUB
update-grub
```

### Reparación del Sistema de Archivos: `fsck`

| Comando | Acción |
| --- | --- |
| `fsck /dev/sda1` | Verificar sistema de archivos |
| `fsck -f /dev/sda1` | Verificación forzada del sistema de archivos |
| `fsck -y /dev/sda1` | Reparación automática |
| `fsck -A` | Verificar todos los sistemas de archivos montados |

### Problemas de Servicio: `systemctl`

| Comando | Acción |
| --- | --- |
| `systemctl status servicename` | Verificar estado del servicio |
| `journalctl -u servicename` | Ver registros del servicio |
| `systemctl restart servicename` | Reiniciar servicio fallido |
| `systemctl enable servicename` | Habilitar servicio al arranque |
| `systemctl --failed` | Listar servicios fallidos |

### Problemas de Rendimiento: Análisis de Recursos

| Comando | Acción |
| --- | --- |
| `df -h` | Verificar espacio en disco |
| `iotop` | Monitorear uso de I/O |
| `free -h` | Verificar uso de memoria |
| `top` | Identificar uso de CPU |
| `lsof` | Listar archivos abiertos |

## Enlaces Relevantes

- [Hoja de Trucos de Shell](./shell.md)
- [Guía rápida de tmux](./tmux.md)
- [Hoja de Trucos de Red Hat Enterprise Linux](./rhel.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Git](./git.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Ciberseguridad](./cybersecurity.md)
- [Guía rápida de OpenSSL](./openssl.md)
