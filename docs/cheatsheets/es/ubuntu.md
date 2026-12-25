---
reference: commands
title: "Guía rápida de comandos de Ubuntu | LabEx"
description: "Consulta la versión de Ubuntu, simula actualizaciones con APT, gestiona paquetes Snap y diagnostica problemas de systemd, Netplan, SSH y UFW."
pdfUrl: '/cheatsheets/pdf/es/ubuntu-cheatsheet.pdf'
---

# Guía rápida de comandos de Ubuntu

> [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
>
> Consulta la versión de Ubuntu, simula actualizaciones con APT, gestiona paquetes Snap y diagnostica problemas de systemd, Netplan, SSH y UFW.

## Versión y actualización de Ubuntu

<!-- anchors: informacion-y-estado-del-sistema instalacion-y-configuracion-del-sistema opciones-de-distribucion-ubuntu-centos-debian -->

### Versión y kernel

<!-- quick[Versión de Ubuntu]: cat /etc/os-release -->

<!-- anchors: informacion-del-sistema-uname informacion-de-hardware-lscpu-lsblk tiempo-de-actividad-del-sistema-uptime fecha-y-hora-date-timedatectl -->

| Comando | Tarea |
| --- | --- |
| `cat /etc/os-release` | Versión y nombre en clave |
| `uname -a` | Kernel activo y arquitectura |
| `dpkg --print-architecture` | Arquitectura de paquetes nativa |
| `uptime -s` | Último arranque |

### Antes de cambiar de versión

<!-- anchors: actualizaciones-del-sistema-parches-de-seguridad -->

| Comando | Tarea |
| --- | --- |
| `sudo apt update` | Actualizar el índice de paquetes |
| `apt list --upgradable` | Ver paquetes actualizables |
| `sudo apt -s full-upgrade` | Simular cambios y eliminaciones |
| `sudo apt full-upgrade` | Revisar las bajas antes de aceptar |
| `sudo do-release-upgrade -c` | Buscar una nueva versión de Ubuntu |
| `sudo do-release-upgrade` | Iniciar tras actualizar y respaldar |

:::quiz ubuntu-release-1
¿Qué comando comprueba si hay otra versión de Ubuntu sin iniciar la actualización?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

La opción -c solo comprueba la versión. APT gestiona los paquetes de la versión actual.
:::

## Paquetes y repositorios

<!-- anchors: gestion-de-paquetes yumdnf-rhelfedora-yum-dnf -->

### Versiones y orígenes de APT

<!-- quick[Versión candidata de APT]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Comando | Tarea |
| --- | --- |
| `apt-cache policy curl` | Versión instalada y candidata |
| `apt show curl` | Dependencias y descripción |
| `sudo apt install curl` | Instalar o actualizar curl |
| `apt-mark showhold` | Ver paquetes retenidos |
| `ls /etc/apt/sources.list.d/` | Ubicar archivos .sources y .list |

### Rastrear archivos con dpkg

| Comando | Tarea |
| --- | --- |
| `dpkg -S /usr/bin/apt` | ¿A qué paquete pertenece? |
| `dpkg -L coreutils` | Listar archivos de coreutils |
| `dpkg -s openssh-server` | Estado de instalación local |

### Paquetes Snap

<!-- quick[Actualizaciones de Snap]: snap refresh --list -->

<!-- anchors: paquetes-snap-snap paquetes-flatpak-flatpak -->

| Comando | Tarea |
| --- | --- |
| `snap list` | Snaps instalados y canales |
| `snap refresh --list` | Ver actualizaciones pendientes |
| `sudo snap refresh firefox` | Actualizar el snap de Firefox |
| `snap changes` | Consultar cambios recientes |

:::quiz ubuntu-dpkg-1
¿Qué comando identifica el paquete instalado que proporciona un archivo?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

Con -S buscas por ruta y con -L listas los archivos del paquete.
:::

## Usuarios, sudo y SSH

<!-- anchors: gestion-de-usuarios-y-permisos configuracion-inicial-usuarios-red-ssh -->

### Cuentas y permisos

<!-- anchors: usuarios-actuales-who-w operaciones-de-usuario-useradd-usermod-userdel gestion-de-grupos-groupadd-groups cambiar-de-usuario-su-sudo gestion-de-contrasenas-passwd-chage -->

| Comando | Tarea |
| --- | --- |
| `id` | UID y grupos actuales |
| `getent group sudo` | Consultar el grupo sudo |
| `sudo -l` | Ver comandos permitidos |
| `sudo adduser devuser` | Crear la cuenta devuser |

### Claves SSH y permisos

<!-- anchors: operaciones-de-archivos-y-directorios listar-archivos-ls navegar-directorios-cd-pwd crear-y-eliminar-mkdir-rmdir-rm ver-contenido-de-archivos-cat-less-head-tail copiar-y-mover-cp-mv encontrar-archivos-find-locate permisos-de-archivo-chmod-chown transferencia-de-archivos-scp-rsync shell-y-scripting historial-de-comandos-history alias-y-funciones-alias redireccion-de-entradasalida configuracion-del-entorno-bashrc-profile variables-de-entorno-env -->

| Comando | Tarea |
| --- | --- |
| `pwd` | Comprobar el directorio actual |
| `ls -ld ~/.ssh` | Ver propietario y permisos |
| `chmod 700 ~/.ssh` | Limitar el directorio al dueño |
| `chmod 600 ~/.ssh/authorized_keys` | Solo el dueño lee y escribe |

:::quiz linux-cd-pwd-1
¿Qué comando muestra el directorio de trabajo actual?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

El comando `pwd` (print working directory) muestra la ruta completa del directorio actual en el que se encuentra.
:::

:::quiz linux-chmod-1
¿Qué establece `chmod 755 filename` para los permisos?

- [ ] Lectura, escritura, ejecución para el propietario; lectura para grupo y otros
- [ ] Lectura, escritura para el propietario; lectura, ejecución para grupo y otros
- [x] Lectura, escritura, ejecución para el propietario; lectura, ejecución para grupo y otros
- [ ] Lectura, escritura para el propietario; lectura para grupo y otros

`chmod 755` establece: propietario = 7 (rwx), grupo = 5 (r-x), otros = 5 (r-x). Este es un conjunto de permisos común para archivos ejecutables y directorios.
:::

### Validar OpenSSH antes de recargar

| Comando | Tarea |
| --- | --- |
| `sudo sshd -t` | Revisar sintaxis y claves del host |
| `sudo sshd -T` | Ver configuración efectiva |
| `sudo sshd -t && sudo systemctl reload ssh` | Mantén la sesión y prueba otra conexión |

## Servicios y procesos

<!-- anchors: gestion-de-procesos monitor-del-sistema-htop-systemctl problemas-de-servicio-systemctl -->

### Unidades fallidas de systemd

<!-- quick[Unidades fallidas]: systemctl --failed -->

| Comando | Tarea |
| --- | --- |
| `systemctl --failed` | Listar unidades fallidas |
| `systemctl status cron` | Estado y mensajes recientes |
| `systemctl is-enabled cron` | ¿Se inicia al arrancar? |
| `systemctl cat cron` | Ver la unidad y sus ajustes |

### Aplicar cambios al servicio

| Comando | Tarea |
| --- | --- |
| `sudo systemctl daemon-reload` | Releer archivos de unidad |
| `sudo systemctl restart cron` | Reiniciar el planificador |
| `sudo systemctl enable --now cron` | Iniciar y activar al arrancar |
| `systemctl list-timers --all` | Consultar tareas de APT y otras |

### Inspeccionar un proceso

<!-- anchors: listado-de-procesos-ps matar-procesos-kill-killall trabajos-en-segundo-plano-jobs-bg-fg carga-del-sistema-top-htop -->

| Comando | Tarea |
| --- | --- |
| `pgrep -a -x cron` | Buscar cron por nombre exacto |
| `ps -C cron -o pid,user,etime,cmd` | Ver usuario y tiempo activo |
| `kill -l 9` | Identificar la señal 9 sin enviarla |

:::quiz linux-kill-1
¿Qué señal envía el comando `kill -9` a un proceso?

- [ ] SIGTERM (terminar elegantemente)
- [ ] SIGHUP (colgar)
- [ ] SIGINT (interrumpir)
- [x] SIGKILL (matar forzosamente, no se puede ignorar)

`kill -9` envía SIGKILL, que termina forzosamente un proceso inmediatamente. Esta señal no puede ser capturada o ignorada por el proceso, lo que la hace útil para matar procesos que no responden.
:::

## Netplan, IP y DNS

<!-- anchors: operaciones-de-red -->

### Configuración de Netplan

<!-- anchors: configuracion-de-red-ip-ifconfig -->

| Comando | Tarea |
| --- | --- |
| `ls /etc/netplan/` | Localizar archivos YAML |
| `sudo netplan get ethernets` | Ver configuración Ethernet combinada |
| `sudo netplan generate` | Generar archivos sin aplicarlos |
| `sudo netplan try --timeout 120` | Desde la consola, verifica la conexión antes de confirmar en 120 s |

### Rutas y resolución DNS

<!-- quick[Direcciones IP]: ip -br addr -->

<!-- anchors: pruebas-de-red-ping-traceroute -->

| Comando | Tarea |
| --- | --- |
| `ip -br addr` | Direcciones por interfaz |
| `ip route show default` | Ruta IPv4 predeterminada |
| `resolvectl status` | Servidores DNS por interfaz |
| `resolvectl query ubuntu.com` | Probar la resolución |
| `ping -c 4 127.0.0.1` | Probar solo el bucle local |

:::quiz linux-ping-1
¿Qué hace el comando `ping -c 4`?

- [ ] Hacer ping con un tiempo de espera de 4 segundos
- [x] Enviar 4 paquetes de ping y detenerse
- [ ] Hacer ping a 4 hosts diferentes
- [ ] Esperar 4 segundos entre pings

La opción `-c` especifica el número de paquetes a enviar. `ping -c 4` enviará exactamente 4 paquetes de solicitud de eco ICMP y luego se detendrá, mostrando los resultados.
:::

## Cortafuegos UFW

<!-- anchors: seguridad-y-mejores-practicas configuracion-del-firewall-ufw-iptables -->

### Comprobar puertos y reglas

<!-- quick[Estado de UFW]: sudo ufw status verbose -->

<!-- anchors: analisis-de-puertos-y-conexiones-netstat-ss -->

| Comando | Tarea |
| --- | --- |
| `sudo ss -lntp` | Puertos TCP en escucha y procesos |
| `sudo ufw status verbose` | Estado y políticas si está activo |
| `sudo ufw status numbered` | Numerar reglas activas |

### Antes de permitir SSH

| Comando | Tarea |
| --- | --- |
| `sudo ufw app info OpenSSH` | Ver el puerto del perfil instalado |
| `sudo ufw --dry-run allow OpenSSH` | Solo simular. Verifica el puerto real |
| `sudo ufw show added` | Ver reglas guardadas aunque esté inactivo |

:::quiz ubuntu-ufw-1
¿Qué opción permite simular un cambio en UFW sin aplicarlo?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

La simulación muestra los cambios sin modificar el cortafuegos.
:::

## Registros y recuperación

<!-- anchors: procesamiento-de-texto-y-busqueda archivos-de-registro-journalctl-dmesg monitoreo-de-registros-eventos-de-seguridad -->

### Registros de arranque y SSH

<!-- quick[Errores desde el arranque]: sudo journalctl -b -p err -->

<!-- anchors: arranque-e-instalacion-usb-red problemas-de-arranque-recuperacion-de-grub -->

| Comando | Tarea |
| --- | --- |
| `sudo journalctl -b -p err` | Errores o fallos más graves del arranque actual |
| `sudo journalctl --list-boots` | Ver arranques conservados |
| `sudo journalctl -b -1 -e` | Final del arranque anterior si se guardó |
| `sudo journalctl -u ssh -n 50 --no-pager` | Últimos 50 mensajes de SSH |

### Historial y reparación de APT

<!-- anchors: busqueda-de-texto-grep manipulacion-de-texto-sed-awk ordenar-y-contar-sort-uniq-wc cortar-y-pegar-cut-paste -->

| Comando | Tarea |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Buscar actualizaciones en el registro actual |
| `sudo dpkg --audit` | Detectar instalaciones incompletas |
| `sudo dpkg --configure -a` | Reanudar la configuración cuando APT esté libre |
| `sudo apt-get -s --fix-broken install` | Simular la reparación de dependencias |

:::quiz linux-grep-1
¿Qué opción de `grep` realiza una búsqueda insensible a mayúsculas y minúsculas?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

La opción `-i` hace que grep no distinga entre mayúsculas y minúsculas, por lo que coincidirá con "Error", "ERROR" y "error".
:::

## Almacenamiento y memoria

<!-- anchors: monitoreo-y-rendimiento-del-sistema solucion-de-problemas-y-recuperacion problemas-de-rendimiento-analisis-de-recursos -->

### Falta de espacio o memoria

<!-- quick[Espacio libre]: df -h / /boot -->

<!-- anchors: espacio-en-disco-du uso-de-memoria-free-vmstat disco-io-iostat-iotop reparacion-del-sistema-de-archivos-fsck -->

| Comando | Tarea |
| --- | --- |
| `df -h / /boot` | Espacio antes de actualizar el kernel |
| `df -i /` | Comprobar inodos libres |
| `sudo du -xhd1 /var` | Comparar directorios del mismo sistema de archivos |
| `sudo journalctl --disk-usage` | Espacio del diario |
| `free -h` | Revisar RAM disponible y swap |

### Copia de los ajustes de APT

<!-- anchors: archivo-y-compresion crear-archivos-tar compresion-gzip-zip archivos-avanzados-opciones-de-tar integridad-de-archivos-checksums -->

| Comando | Tarea |
| --- | --- |
| `umask 077` | Restringir archivos nuevos al dueño en esta sesión |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Guardar en privado con un nombre nuevo |
| `tar -tzf apt.tgz` | Inspeccionar sin extraer |

## Enlaces Relevantes

- [Hoja de Trucos de Shell](./shell.md)
- [Guía rápida de tmux](./tmux.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de DevOps](./devops.md)
