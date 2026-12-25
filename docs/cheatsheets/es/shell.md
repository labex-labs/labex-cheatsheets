---
reference: commands
title: 'Hoja de trucos de comandos Bash | LabEx'
description: 'Cambia de directorio y busca archivos por nombre o contenido. Combina comandos de Bash con tuberías y redirecciones.'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Hoja de trucos de comandos Bash

> [Practica comandos Bash con laboratorios prácticos](https://labex.io/es/learn/shell)
>
> Use esta hoja de trucos de comandos Bash como referencia rápida para trabajo en shell: archivos y directorios, navegación, permisos, búsqueda, procesamiento de texto, pipes, redirección, gestión de procesos, historial, alias, variables, bucles, funciones y automatización.

## Operaciones de Archivos y Directorios

### Listar Archivos: `ls`

<!-- quick: ls -la -->

| Comando | Acción |
| --- | --- |
| `ls` | Listar archivos en el directorio actual |
| `ls -l` | Listar con información detallada |
| `ls -a` | Mostrar archivos ocultos |
| `ls -lh` | Listar con tamaños de archivo legibles por humanos |
| `ls -lt` | Ordenar por tiempo de modificación |

### Crear Archivos: `touch`

| Comando | Acción |
| --- | --- |
| `touch nuevoarchivo.txt` | Crear un nuevo archivo |
| `touch archivo1.txt archivo2.txt archivo3.txt` | Crear múltiples archivos |
| `touch archivo_existente.txt` | Actualizar la marca de tiempo del archivo existente |

### Crear Directorios: `mkdir`

| Comando | Acción |
| --- | --- |
| `mkdir mi_directorio` | Crear un directorio |
| `mkdir -p padre/hijo/nieto` | Crear directorios anidados |
| `mkdir dir1 dir2 dir3` | Crear múltiples directorios |

### Copiar Archivos: `cp`

| Comando | Acción |
| --- | --- |
| `cp fuente.txt destino.txt` | Copiar un archivo |
| `cp -r dir_fuente dir_destino` | Copiar directorio recursivamente |
| `cp -i archivo1.txt archivo2.txt` | Copiar con solicitud de confirmación |
| `cp -p original.txt copia.txt` | Preservar atributos del archivo |

### Mover/Renombrar: `mv`

| Comando | Acción |
| --- | --- |
| `mv nombre_antiguo.txt nombre_nuevo.txt` | Renombrar un archivo |
| `mv archivo.txt /ruta/al/directorio/` | Mover archivo a directorio |
| `mv archivo1 archivo2 archivo3 directorio_destino/` | Mover múltiples archivos |

### Eliminar Archivos: `rm`

| Comando | Acción |
| --- | --- |
| `rm archivo.txt` | Eliminar un archivo |
| `rm -r directorio/` | Eliminar directorio y contenido |
| `rm -f archivo.txt` | Eliminar forzadamente sin confirmación |
| `rm -i *.txt` | Eliminación interactiva (confirmar cada uno) |

## Navegación y Gestión de Rutas

### Directorio Actual: `pwd`

<!-- quick: pwd -->

| Comando | Acción |
| --- | --- |
| `pwd` | Imprime la ruta del directorio de trabajo actual. |

```bash
# Mostrar directorio actual
pwd
# Ejemplo de salida:
/home/usuario/documentos
```

### Cambiar Directorio: `cd`

<!-- quick: cd - -->

| Comando | Acción |
| --- | --- |
| `cd ~` | Ir al directorio de inicio |
| `cd ..` | Ir al directorio padre |
| `cd -` | Ir al directorio anterior |
| `cd /ruta/al/directorio` | Ir a un directorio específico |

:::quiz shell-cd-1
¿Qué hace `cd ~`?

- [x] Cambia al directorio de inicio
- [ ] Cambia al directorio raíz
- [ ] Cambia al directorio padre
- [ ] Crea un nuevo directorio

El símbolo `~` es un atajo para el directorio de inicio. `cd ~` navega a tu directorio de inicio, lo cual es equivalente a `cd $HOME` o `cd /home/nombre_usuario`.
:::

### Árbol de Directorios: `tree`

| Comando | Acción |
| --- | --- |
| `tree` | Mostrar árbol de directorios |
| `tree -L 2` | Limitar la profundidad a 2 niveles |
| `tree -d` | Mostrar solo directorios |

## Procesamiento de Texto y Búsqueda

### Ver Archivos: `cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| Comando | Acción |
| --- | --- |
| `cat archivo.txt` | Mostrar archivo completo |
| `less archivo.txt` | Ver archivo página por página |
| `head archivo.txt` | Mostrar las primeras 10 líneas |
| `tail archivo.txt` | Mostrar las últimas 10 líneas |
| `tail -n 20 archivo.txt` | Mostrar las últimas 20 líneas |
| `tail -f archivo_log.txt` | Seguir cambios en el archivo (útil para logs) |

### Buscar en Archivos: `grep`

<!-- quick: grep -n 'TODO' README.md -->

| Comando | Acción |
| --- | --- |
| `grep "patron" archivo.txt` | Buscar patrón en archivo |
| `grep -i "patron" archivo.txt` | Búsqueda sin distinguir mayúsculas y minúsculas |
| `grep -r "patron" directorio/` | Búsqueda recursiva en directorios |
| `grep -n "patron" archivo.txt` | Mostrar números de línea |
| `grep -c "patron" archivo.txt` | Contar líneas coincidentes |

:::quiz shell-grep-1
¿Qué hace `grep -r "patron" directorio/`?

- [ ] Busca solo en el archivo actual
- [x] Busca recursivamente a través de todos los archivos en el directorio
- [ ] Reemplaza el patrón en los archivos
- [ ] Elimina archivos que contienen el patrón

El indicador `-r` hace que grep busque recursivamente a través de todos los archivos y subdirectorios. Esto es útil para encontrar patrones de texto en todo un árbol de directorios.
:::

### Encontrar Archivos: `find`

<!-- quick: find . -type f -name '*.sh' -->

| Comando | Acción |
| --- | --- |
| `find . -name "*.txt"` | Encontrar archivos por nombre |
| `find . -type f -name "config*"` | Encontrar archivos por tipo |
| `find . -type d -name "backup"` | Encontrar directorios |
| `find . -mtime -7` | Encontrar archivos modificados en los últimos 7 días |
| `find . -name "*.log" -delete` | Encontrar y ejecutar comando |

### Manipulación de Texto: `sed` / `awk` / `sort`

| Comando | Acción |
| --- | --- |
| `sed 's/antiguo/nuevo/g' archivo.txt` | Reemplazar texto en archivo |
| `awk '{print $1, $3}' archivo.txt` | Extraer columnas específicas |
| `sort archivo.txt` | Ordenar contenido del archivo |
| `sort archivo.txt \| uniq` | Eliminar líneas duplicadas |
| `cat archivo.txt \| tr ' ' '\n' \| sort \| uniq -c` | Contar frecuencia de palabras |

## Permisos y Propiedad de Archivos

### Ver Permisos: `ls -l`

| Comando | Acción |
| --- | --- |
| `ls -l` | Muestra permisos detallados y propiedad de archivos. |

```bash
# Mostrar información detallada del archivo
ls -l
# Ejemplo de salida:
# -rw-r--r-- 1 usuario grupo 1024 Ene 1 12:00 archivo.txt
# d = directorio, r = lectura, w = escritura, x = ejecución
```

### Cambiar Permisos: `chmod`

| Comando | Acción |
| --- | --- |
| `chmod +x script.sh` | Dar permiso de ejecución al propietario |
| `chmod 755 archivo.txt` | Establecer permisos específicos (755) |
| `chmod go-w archivo.txt` | Eliminar permiso de escritura para grupo/otros |
| `chmod -R 644 directorio/` | Cambio de permisos recursivo |

:::quiz shell-chmod-1
¿Qué establece `chmod 755 archivo.txt`?

- [ ] Lectura, escritura, ejecución para todos los usuarios
- [ ] Lectura y escritura para el propietario, lectura para los demás
- [x] Lectura, escritura, ejecución para el propietario; lectura, ejecución para grupo y otros
- [ ] Solo lectura para todos los usuarios

`chmod 755` establece los permisos como: propietario = 7 (rwx), grupo = 5 (r-x), otros = 5 (r-x). Este es un conjunto de permisos común para archivos y directorios ejecutables.
:::

### Cambiar Propiedad: `chown` / `chgrp`

| Comando | Acción |
| --- | --- |
| `chown nuevo_propietario archivo.txt` | Cambiar propietario |
| `chown nuevo_propietario:nuevo_grupo archivo.txt` | Cambiar propietario y grupo |
| `chgrp nuevo_grupo archivo.txt` | Cambiar solo el grupo |
| `chown -R usuario:grupo directorio/` | Cambio de propiedad recursivo |

### Números de Permiso

| Comando | Acción |
| --- | --- |
| `755 = rwxr-xr-x` | Entendiendo la notación numérica de permisos. |

```text
# Cálculo de permisos:
# 4 = lectura (r), 2 = escritura (w), 1 = ejecución (x)
# 755 = rwxr-xr-x (propietario: rwx, grupo: r-x, otros: r-x)
# 644 = rw-r--r-- (propietario: rw-, grupo: r--, otros: r--)
# 777 = rwxrwxrwx (todos los permisos completos para todos)
# 600 = rw------- (propietario: rw-, grupo: ---, otros: ---)
```

## Gestión de Procesos

### Ver Procesos: `ps` / `top` / `htop`

| Comando | Acción |
| --- | --- |
| `ps` | Mostrar procesos para el usuario actual |
| `ps aux` | Mostrar todos los procesos con detalles |
| `ps -ef --forest` | Mostrar procesos en formato de árbol |
| `top` | Visor de procesos interactivo |
| `htop` | Visor de procesos mejorado (si está disponible) |

### Trabajos en Segundo Plano: `&` / `jobs` / `fg` / `bg`

| Comando | Acción |
| --- | --- |
| `comando &` | Ejecutar comando en segundo plano |
| `jobs` | Listar trabajos activos |
| `fg %1` | Traer trabajo al primer plano |
| `bg %1` | Enviar trabajo al segundo plano |
| `Ctrl+Z` | Suspender proceso actual |

### Matar Procesos: `kill` / `killall`

| Comando | Acción |
| --- | --- |
| `kill 1234` | Matar proceso por PID |
| `kill -9 1234` | Matar proceso forzadamente |
| `killall firefox` | Matar todos los procesos con nombre |
| `kill -TERM 1234` | Enviar señal específica |

### Monitoreo del Sistema: `free` / `df` / `du`

| Comando | Acción |
| --- | --- |
| `free -h` | Mostrar uso de memoria |
| `df -h` | Mostrar espacio en disco |
| `du -sh directorio/` | Mostrar tamaño del directorio |
| `du -h --max-depth=1 \| sort -hr` | Mostrar directorios más grandes |

## Redirección de Entrada/Salida

### Redirección: `>` / `>>` / `<`

| Comando | Acción |
| --- | --- |
| `comando > salida.txt` | Redirigir salida a archivo (sobrescribir) |
| `comando >> salida.txt` | Añadir salida al archivo |
| `comando > salida.txt 2>&1` | Redirigir salida y errores |
| `comando > /dev/null` | Descartar salida |

```bash
# Redirigir salida a archivo (sobrescribir)
comando > salida.txt
# Añadir salida al archivo
comando >> salida.txt
# Redirigir entrada desde archivo
comando < entrada.txt
# Redirigir salida y errores
comando > salida.txt 2>&1
# Descartar salida
comando > /dev/null
```

:::quiz shell-redirect-1
¿Cuál es la diferencia entre `>` y `>>` en la redirección de shell?

- [ ] `>` añade, `>>` sobrescribe
- [x] `>` sobrescribe el archivo, `>>` añade al archivo
- [ ] `>` redirige stdout, `>>` redirige stderr
- [ ] No hay diferencia

El operador `>` sobrescribe el archivo de destino si existe, mientras que `>>` añade la salida al final del archivo. Usa `>>` cuando quieras preservar el contenido existente.
:::

### Pipes: `|`

| Comando | Acción |
| --- | --- |
| `comando1 \| comando2` | Uso básico de pipe |
| `cat archivo.txt \| grep "patron" \| sort \| uniq` | Múltiples pipes |
| `ps aux \| wc -l` | Contar líneas en la salida |
| `ls -la \| less` | Paginación a través de salida larga |

### Tee: `tee`

| Comando | Acción |
| --- | --- |
| `comando \| tee salida.txt` | Guardar salida y mostrarla |
| `comando \| tee -a salida.txt` | Añadir al archivo |
| `comando \| tee archivo1.txt archivo2.txt` | Múltiples salidas |

### Here Documents: `<<`

Proporciona entrada multilínea a los comandos.

```bash
# Crear archivo con here document
cat << EOF > archivo.txt
Línea 1
Línea 2
Línea 3
EOF
# Enviar correo electrónico con here document
mail usuario@ejemplo.com << EOF
Asunto: Prueba
Este es un mensaje de prueba.
EOF
```

## Variables y Entorno

### Variables: Asignación y Uso

| Comando | Acción |
| --- | --- |
| `name="Alice"` | Crea y usa variables de shell. |

```bash
# Asignar variables (sin espacios alrededor de =)
nombre="John"
contador=42
# Usar variables
echo $nombre
echo "Hola, $nombre"
echo "Contador: ${contador}"
# Sustitución de comandos
directorio_actual=$(pwd)
fecha_hoy=$(date +%Y-%m-%d)
```

### Variables de Entorno: `export` / `env`

| Comando | Acción |
| --- | --- |
| `env` | Ver todas las variables de entorno |
| `unset MI_VAR` | Desasignar variable |

```bash
# Exportar variable al entorno
export PATH="/nuevo/ruta:$PATH"
export MI_VAR="valor"
# Ver todas las variables de entorno
env
# Ver variable específica
echo $HOME
echo $PATH
# Desasignar variable
unset MI_VAR
```

### Variables Especiales

| Comando | Acción |
| --- | --- |
| `$0` | Nombre del script |
| `$1, $2, $3...` | Primer, segundo, tercer argumento |
| `$#` | Número de argumentos |
| `$@` | Todos los argumentos como palabras separadas |
| `$*` | Todos los argumentos como una sola palabra |
| `$?` | Estado de salida del último comando |
| `$$` | PID del shell actual |
| `$!` | PID del último comando en segundo plano |

### Expansión de Parámetros

| Comando | Acción |
| --- | --- |
| `${name:-Guest}` | Técnicas avanzadas de manipulación de variables. |

```bash
# Valores predeterminados
${var:-predeterminado}  # Usar predeterminado si var está vacío
${var:=predeterminado}  # Establecer var a predeterminado si está vacío
# Manipulación de cadenas
${var#patron}   # Eliminar la coincidencia más corta del
principio
${var##patron}  # Eliminar la coincidencia más larga del
principio
${var%patron}   # Eliminar la coincidencia más corta del final
${var%%patron}  # Eliminar la coincidencia más larga del final
```

## Conceptos Básicos de Scripting

### Estructura del Script

| Comando | Acción |
| --- | --- |
| `chmod +x script.sh` | Hacer el script ejecutable |
| `./script.sh` | Ejecutar script |

```bash
#!/bin/bash
# Esto es un comentario
# Variables
saludo="¡Hola, Mundo!"
usuario=$(whoami)
# Salida
echo $saludo
echo "Usuario actual: $usuario"
# Hacer el script ejecutable:
chmod +x script.sh
# Ejecutar script:
./script.sh
```

### Sentencias Condicionales: `if`

| Comando | Acción |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | Controla el flujo del script con condiciones. |

```bash
#!/bin/bash
if [ -f "archivo.txt" ]; then
    echo "El archivo existe"
elif [ -d "directorio" ]; then
    echo "El directorio existe"
else
    echo "Ninguno existe"
fi
# Comparación de cadenas
if [ "$USER" = "root" ]; then
    echo "Ejecutando como root"
fi
# Comparación numérica
if [ $contador -gt 10 ]; then
    echo "El contador es mayor que 10"
fi
```

### Bucles: `for` / `while`

| Comando | Acción |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | Repite comandos usando bucles. |

```bash
#!/bin/bash
# Bucle for con rango
for i in {1..5}; do
    echo "Número: $i"
done
# Bucle for con archivos
for archivo in *.txt; do
    echo "Procesando: $archivo"
done
# Bucle while
contador=1
while [ $contador -le 5 ]; do
    echo "Contador: $contador"
    contador=$((contador + 1))
done
```

### Funciones

| Comando | Acción |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | Crea bloques de código reutilizables. |

```bash
#!/bin/bash
# Definir función
saludar() {
    local nombre=$1
    echo "Hola, $nombre!"
}
# Función con valor de retorno
sumar_numeros() {
    local suma=$(($1 + $2))
    echo $suma
}
# Llamar funciones
saludar "Alicia"
resultado=$(sumar_numeros 5 3)
echo "Suma: $resultado"
```

## Comandos de Red y Sistema

### Comandos de Red

| Comando | Acción |
| --- | --- |
| `ping -c 4 google.com` | Enviar solo 4 paquetes |
| `dig google.com` | Configuración de red |
| `ip addr show` | Mostrar direcciones IP |
| `ip route show` | Mostrar tabla de enrutamiento |

```bash
# Probar conectividad de red
ping google.com
ping -c 4 google.com  # Enviar solo 4 paquetes
# Búsqueda DNS
nslookup google.com
dig google.com
# Configuración de red
ip addr show  # Mostrar direcciones IP
ip route show # Mostrar tabla de enrutamiento
# Descargar archivos
wget https://ejemplo.com/archivo.txt
curl -O https://ejemplo.com/archivo.txt
```

### Información del Sistema: `uname` / `whoami` / `date`

| Comando | Acción |
| --- | --- |
| `uname -a` | Toda la información del sistema |
| `uname -r` | Versión del kernel |
| `hostname` | Nombre del equipo |
| `whoami` | Nombre de usuario actual |
| `id` | ID y grupos de usuario |
| `date` | Fecha/hora actual |
| `date +%Y-%m-%d` | Formato personalizado |
| `uptime` | Tiempo de actividad del sistema |

### Archivo y Compresión: `tar` / `zip`

| Comando | Acción |
| --- | --- |
| `tar -czf archivo.tar.gz directorio/` | Crear archivo tar |
| `tar -xzf archivo.tar.gz` | Extraer archivo tar |
| `zip -r archivo.zip directorio/` | Crear archivo zip |
| `unzip archivo.zip` | Extraer archivo zip |

```bash
# Crear archivo tar
tar -czf archivo.tar.gz directorio/
# Extraer archivo tar
tar -xzf archivo.tar.gz
# Crear archivo zip
zip -r archivo.zip directorio/
# Extraer archivo zip
unzip archivo.zip
# Ver contenido del archivo
tar -tzf archivo.tar.gz
unzip -l archivo.zip
```

### Transferencia de Archivos: `scp` / `rsync`

| Comando | Acción |
| --- | --- |
| `scp archivo.txt usuario@servidor:/ruta/al/destino` | Copiar archivo a servidor remoto |
| `scp usuario@servidor:/ruta/al/archivo.txt .` | Copiar desde servidor remoto |
| `rsync -avz dir_local/ usuario@servidor:/dir_remoto/` | Sincronizar directorios (local a remoto) |
| `rsync -avz --delete dir_local/ usuario@servidor:/dir_remoto/` | Sincronizar con eliminación (espejo) |

## Historial de Comandos y Atajos

### Historial de Comandos: `history`

| Comando | Acción |
| --- | --- |
| `history` | Mostrar historial de comandos |
| `history 10` | Mostrar los últimos 10 comandos |
| `!!` | Ejecutar comando anterior |
| `!123` | Ejecutar comando por número |
| `!ls` | Ejecutar el último comando que comienza con 'ls' |
| `Ctrl+R` | Buscar en el historial interactivamente |

### Expansión del Historial

| Comando | Acción |
| --- | --- |
| `!$` | Último argumento del comando anterior |
| `!^` | Primer argumento del comando anterior |
| `!*` | Todos los argumentos del comando anterior |
| `cd !$` | Va a /ruta/muy/larga/a/archivo.txt |

```bash
# Argumentos del último comando
!$    # Último argumento del comando anterior
!^    # Primer argumento del comando anterior
!*    # Todos los argumentos del comando anterior
# Ejemplo de uso:
ls /ruta/muy/larga/a/archivo.txt
cd !$  # Va a /ruta/muy/larga/a/archivo.txt
```

### Atajos de Teclado

| Comando | Acción |
| --- | --- |
| `Ctrl+A` | Mover al principio de la línea |
| `Ctrl+E` | Mover al final de la línea |
| `Ctrl+F` | Mover un carácter hacia adelante |
| `Ctrl+B` | Mover un carácter hacia atrás |
| `Alt+F` | Mover una palabra hacia adelante |
| `Alt+B` | Mover una palabra hacia atrás |
| `Ctrl+U` | Borrar línea antes del cursor |
| `Ctrl+K` | Borrar línea después del cursor |
| `Ctrl+W` | Borrar palabra antes del cursor |
| `Ctrl+Y` | Pegar texto borrado recientemente |
| `Ctrl+C` | Interrumpir comando actual |
| `Ctrl+Z` | Suspender comando actual |
| `Ctrl+D` | Salir del shell o EOF |

## Combinaciones y Consejos de Comandos

### Combinaciones de Comandos Útiles

| Comando | Acción |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/antiguo/nuevo/g' {} \;` | Buscar y reemplazar texto en múltiples archivos |
| `du -ah . \| sort -rh \| head -10` | Encontrar los archivos más grandes en el directorio actual |
| `tail -f /var/log/syslog \| grep "ERROR"` | Monitorear archivo de registro en busca de un patrón específico |
| `ls -1 \| wc -l` | Contar archivos en el directorio |
| `cp archivo.txt archivo.txt.backup.$(date +%Y%m%d-%H%M%S)` | Crear copia de seguridad con marca de tiempo |

### Alias y Funciones

| Comando | Acción |
| --- | --- |
| `alias ll='ls -la'` | Crea atajos para comandos usados frecuentemente. |

```bash
# Crear alias (añadir a ~/.bashrc)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# Ver todos los alias
alias
# Crear alias persistentes en ~/.bashrc:
echo "alias micomando='comando largo aquí'" >>
~/.bashrc
source ~/.bashrc
```

### Control de Trabajos y Sesiones de Pantalla

| Comando | Acción |
| --- | --- |
| `nohup comando_larga_ejecucion &` | Iniciar comando en segundo plano |
| `screen -S mi_sesion` | Iniciar sesión de screen |
| `screen -r mi_sesion` | Reconectarse a screen |
| `screen -ls` | Listar sesiones de screen |
| `tmux new -s mi_sesion` | Alternativa: tmux |

```bash
# Iniciar comando en segundo plano
nohup comando_larga_ejecucion &
# Iniciar sesión de screen
screen -S mi_sesion
# Desconectarse de screen: Ctrl+A seguido de D
# Reconectarse a screen
screen -r mi_sesion
# Listar sesiones de screen
screen -ls
# Alternativa: tmux
tmux new -s mi_sesion
# Desconectarse: Ctrl+B seguido de D
tmux attach -t mi_sesion
```

### Mantenimiento del Sistema

| Comando | Acción |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | Actualizar listas de paquetes (Ubuntu/Debian) |
| `dpkg -l \| grep nombre_paquete` | Buscar paquetes instalados |

```bash
# Verificar uso de disco
df -h
du -sh /*
# Verificar uso de memoria
free -h
cat /proc/meminfo
# Verificar servicios en ejecución
systemctl status nombre_servicio
systemctl list-units --type=service
# Actualizar listas de paquetes (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# Buscar paquetes instalados
dpkg -l | grep nombre_paquete
```

## Enlaces Relevantes

- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Guía rápida de tmux](./tmux.md)
- [Hoja de Trucos de Red Hat Enterprise Linux](./rhel.md)
- [Hoja de Trucos de Git](./git.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
- [Guía rápida de comandos de PowerShell](./powershell.md)
- [Guía rápida de jq](./jq.md)
