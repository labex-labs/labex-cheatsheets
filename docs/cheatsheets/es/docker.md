---
reference: commands
title: 'Hoja de trucos de comandos Docker | LabEx'
description: 'Lista los contenedores, abre una shell y consulta las últimas 50 líneas del registro. Sustituye web por el nombre o ID de tu contenedor.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Hoja de trucos de comandos Docker

> [Practica comandos Docker con laboratorios prácticos](https://labex.io/es/learn/docker)
>
> Use esta hoja de trucos de comandos Docker como referencia rápida para instalar Docker, ejecutar contenedores, gestionar imágenes, leer logs, ejecutar comandos, crear Dockerfiles, configurar volúmenes y redes, usar Docker Compose y limpiar recursos locales.

## Instalación y Configuración

### Instalación en Linux

| Comando | Acción |
| --- | --- |
| `sudo apt update` | Actualizar gestor de paquetes |
| `sudo apt update && sudo apt install docker-ce` | Instalar Docker |

```bash
# Actualizar gestor de paquetes
sudo apt update
# Instalar prerrequisitos
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Añadir la clave GPG oficial de Docker
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Añadir repositorio de Docker
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Instalar Docker
sudo apt update && sudo apt install docker-ce
# Iniciar servicio Docker
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows y macOS

| Comando | Acción |
| --- | --- |
| `brew install --cask docker` | Instalar Docker Desktop para gestión basada en GUI. |

```bash
# Windows: Descargar Docker Desktop desde docker.com
# macOS: Usar Homebrew o descargar desde docker.com
brew install --cask docker
# O descargar directamente desde:
# https://www.docker.com/products/docker-desktop
```

### Configuración Post-Instalación

| Comando | Acción |
| --- | --- |
| `docker run hello-world` | Configurar Docker para uso sin root y verificar la instalación. |

```bash
# Añadir usuario al grupo docker (Linux)
sudo usermod -aG docker $USER
# Cerrar sesión y volver a iniciar para cambios de grupo
# Verificar instalación de Docker
docker --version
docker run hello-world
```

### Instalación de Docker Compose

| Comando | Acción |
| --- | --- |
| `docker compose version` | Instalar Docker Compose para aplicaciones multi-contenedor. |

```bash
# Linux: Instalar vía curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Verificar instalación
docker-compose --version
# Nota: Docker Desktop incluye Compose
```

## Comandos Básicos de Docker

### Información del Sistema: `docker version` / `docker system info`

<!-- quick: docker info -->

| Comando | Acción |
| --- | --- |
| `docker info` | Comprobar los detalles de la instalación y el entorno de Docker. |

```bash
# Mostrar información de la versión de Docker
docker version
# Mostrar información del sistema Docker
information
docker system info
# Mostrar ayuda para comandos Docker
docker help
docker <comando> --help
```

### Ejecutar Contenedores: `docker run`

| Comando | Acción |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Ejecutar un contenedor interactivamente |
| `docker run -p 8080:80 nginx` | Ejecutar con mapeo de puertos |
| `docker run --rm hello-world` | Ejecutar con auto-eliminación después de salir |

```bash
# Ejecutar un contenedor interactivamente
docker run -it ubuntu:latest bash
# Ejecutar contenedor en segundo plano
(detached)
docker run -d --name mi-contenedor
nginx
# Ejecutar con mapeo de puertos
docker run -p 8080:80 nginx
# Ejecutar con auto-eliminación después de salir
docker run --rm hello-world
```

:::quiz docker-run-1
¿Qué hace `docker run -d`?

- [ ] Ejecuta el contenedor en modo depuración
- [ ] Elimina el contenedor después de que se detiene
- [x] Ejecuta el contenedor en modo separado (background)
- [ ] Ejecuta el contenedor con la configuración predeterminada

El flag `-d` ejecuta el contenedor en modo separado, lo que significa que se ejecuta en segundo plano y devuelve el control a la terminal inmediatamente. Esto es útil para servicios de larga ejecución.
:::

### Listar Contenedores: `docker ps`

<!-- quick: docker ps -a -->

| Comando | Acción |
| --- | --- |
| `docker ps` | Listar contenedores en ejecución |
| `docker ps -a` | Listar todos los contenedores (incluidos los detenidos) |
| `docker ps -q` | Listar solo IDs de contenedores |
| `docker ps -l` | Mostrar el último contenedor creado |

## Gestión de Contenedores

### Ciclo de Vida del Contenedor: `start` / `stop` / `restart`

| Comando | Acción |
| --- | --- |
| `docker stop nombre_contenedor` | Detener un contenedor en ejecución |
| `docker start nombre_contenedor` | Iniciar un contenedor detenido |
| `docker restart nombre_contenedor` | Reiniciar un contenedor |

```bash
# Detener un contenedor en ejecución
docker stop nombre_contenedor
# Iniciar un contenedor detenido
docker start nombre_contenedor
# Reiniciar un contenedor
docker restart nombre_contenedor
# Pausar/reanudar procesos del contenedor
docker pause nombre_contenedor
docker unpause nombre_contenedor
```

### Ejecutar Comandos: `docker exec`

<!-- quick: docker exec -it web sh -->

| Comando | Acción |
| --- | --- |
| `docker exec -it nombre_contenedor bash` | Ejecutar shell bash interactiva |
| `docker exec nombre_contenedor ls -la` | Ejecutar un solo comando |
| `docker exec -u root nombre_contenedor whoami` | Ejecutar como usuario diferente |
| `docker exec -w /app nombre_contenedor pwd` | Ejecutar en directorio específico |

### Eliminación de Contenedores: `docker rm`

| Comando | Acción |
| --- | --- |
| `docker rm nombre_contenedor` | Eliminar un contenedor detenido |
| `docker rm -f nombre_contenedor` | Eliminar forzosamente un contenedor en ejecución |
| `docker rm contenedor1 contenedor2` | Eliminar múltiples contenedores |
| `docker container prune` | Eliminar todos los contenedores detenidos |

### Registros de Contenedores: `docker logs`

<!-- quick: docker logs --tail 50 web -->

| Comando | Acción |
| --- | --- |
| `docker logs nombre_contenedor` | Ver registros del contenedor |
| `docker logs -f nombre_contenedor` | Seguir registros en tiempo real |
| `docker logs --tail 50 nombre_contenedor` | Mostrar solo registros recientes |
| `docker logs -t nombre_contenedor` | Mostrar registros con marcas de tiempo |

## Gestión de Imágenes

### Construcción de Imágenes: `docker build`

| Comando | Acción |
| --- | --- |
| `docker build .` | Construir imagen desde el directorio actual |
| `docker build -t mi_app:latest .` | Construir y etiquetar una imagen |
| `docker build --build-arg VERSION=1.0 -t mi_app .` | Construir con argumentos de construcción |
| `docker build --no-cache -t mi_app .` | Construir sin usar caché |

:::quiz docker-build-1
¿Qué hace `docker build -t mi_app:latest .`?

- [x] Construye una imagen Docker con la etiqueta "mi_app:latest" desde el directorio actual
- [ ] Ejecuta un contenedor llamado "mi_app"
- [ ] Descarga la imagen "mi_app:latest" de Docker Hub
- [ ] Elimina la imagen "mi_app:latest"

El flag `-t` etiqueta la imagen con el nombre "mi_app:latest", y el `.` especifica el contexto de construcción (directorio actual). Este comando construye una nueva imagen a partir de un Dockerfile en el directorio actual.
:::

### Inspección de Imágenes: `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| Comando | Acción |
| --- | --- |
| `docker images` | Listar todas las imágenes locales |
| `docker images nginx` | Listar imágenes con filtros específicos |
| `docker inspect nombre_imagen` | Mostrar detalles de la imagen |
| `docker history nombre_imagen` | Ver historial de construcción de la imagen |

### Operaciones de Registro: `docker pull` / `docker push`

| Comando | Acción |
| --- | --- |
| `docker pull nginx:latest` | Descargar imagen de Docker Hub |
| `docker pull ubuntu:20.04` | Descargar versión específica |
| `docker push miusuario/mi_app:latest` | Subir imagen al registro |
| `docker tag mi_app:latest miusuario/mi_app:v1.0` | Etiquetar imagen antes de subir |

### Limpieza de Imágenes: `docker rmi` / `docker image prune`

| Comando | Acción |
| --- | --- |
| `docker rmi nombre_imagen` | Eliminar una imagen específica |
| `docker image prune` | Eliminar imágenes no utilizadas |
| `docker image prune -a` | Eliminar todas las imágenes no utilizadas (no solo las colgantes) |
| `docker rmi -f nombre_imagen` | Eliminar forzosamente la imagen |

## Conceptos Básicos de Dockerfile

### Instrucciones Esenciales

| Comando | Acción |
| --- | --- |
| `FROM node:22` | Comandos principales de Dockerfile para construir imágenes. |

```dockerfile
# Imagen base
FROM ubuntu:20.04
# Establecer información del mantenedor
LABEL maintainer="usuario@ejemplo.com"
# Instalar paquetes
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Copiar archivos del host al contenedor
COPY app.py /app/
# Establecer directorio de trabajo
WORKDIR /app
# Exponer puerto
EXPOSE 8000
```

:::quiz dockerfile-1
¿Cuál es el propósito de la instrucción `FROM` en un Dockerfile?

- [ ] Copia archivos del host al contenedor
- [x] Especifica la imagen base sobre la cual construir
- [ ] Establece variables de entorno
- [ ] Define el comando a ejecutar cuando el contenedor arranca

La instrucción `FROM` debe ser la primera instrucción no comentada en un Dockerfile. Especifica la imagen base sobre la cual se construirá su imagen, proporcionando la base para su contenedor.
:::

### Configuración de Ejecución

| Comando | Acción |
| --- | --- |
| `CMD ["node", "server.js"]` | Configurar cómo se ejecuta el contenedor. |

```dockerfile
# Establecer variables de entorno
ENV PYTHON_ENV=production
ENV PORT=8000
# Crear usuario para seguridad
RUN groupadd -r appuser && useradd -r -g appuser appuser
USER appuser
# Definir comando de inicio
CMD ["python3", "app.py"]
# O usar ENTRYPOINT para comandos fijos
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Establecer comprobación de salud
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Comandos Básicos de Compose: `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| Comando | Acción |
| --- | --- |
| `docker-compose up` | Iniciar servicios en primer plano |
| `docker-compose up -d` | Iniciar servicios en segundo plano |
| `docker-compose up --build` | Construir e iniciar servicios |
| `docker-compose down` | Detener y eliminar servicios |
| `docker-compose down -v` | Detener y eliminar con volúmenes |

:::quiz docker-compose-1
¿Qué hace `docker-compose up -d`?

- [ ] Detiene todos los contenedores en ejecución
- [ ] Construye imágenes sin iniciar contenedores
- [ ] Muestra los registros de todos los servicios
- [x] Inicia todos los servicios definidos en docker-compose.yml en modo separado

El flag `-d` ejecuta los contenedores en modo separado (background). `docker-compose up` lee el archivo docker-compose.yml e inicia todos los servicios definidos, facilitando la gestión de aplicaciones multi-contenedor.
:::

### Gestión de Servicios

| Comando | Acción |
| --- | --- |
| `docker-compose ps` | Listar servicios en ejecución |
| `docker-compose logs nombre_servicio` | Ver registros de un servicio |
| `docker-compose logs -f` | Seguir registros para todos los servicios |
| `docker-compose restart nombre_servicio` | Reiniciar un servicio específico |

### Ejemplo de docker-compose.yml

| Comando | Acción |
| --- | --- |
| `docker compose config` | Configuración de ejemplo para una aplicación multi-servicio. |

```yaml
version: '3.8'
services:
  web:
    build: .
    ports:
      - "8000:8000"
    environment:
      -
DATABASE_URL=postgresql://user:pass@db:5432/myapp
    depends_on:
      - db
    volumes:
      - .:/app

  db:
    image: postgres:13
    environment:
      POSTGRES_DB: myapp
      POSTGRES_USER: user
      POSTGRES_PASSWORD: pass
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
```

## Redes y Volúmenes

### Redes de Contenedores

| Comando | Acción |
| --- | --- |
| `docker network ls` | Listar redes |
| `docker network create mi_red` | Crear una red personalizada |
| `docker run --network mi_red nginx` | Ejecutar contenedor en red específica |
| `docker network connect mi_red nombre_contenedor` | Conectar contenedor en ejecución a la red |
| `docker network inspect mi_red` | Inspeccionar detalles de la red |

### Mapeo de Puertos

| Comando | Acción |
| --- | --- |
| `docker run -p 8080:80 nginx` | Mapear un solo puerto |
| `docker run -p 8080:80 -p 8443:443 nginx` | Mapear múltiples puertos |
| `docker run -p 127.0.0.1:8080:80 nginx` | Mapear a una interfaz de host específica |
| `docker run -P nginx` | Exponer todos los puertos definidos en la imagen |

:::quiz docker-port-1
En `docker run -p 8080:80 nginx`, ¿qué significan los números de puerto?

- [x] 8080 es el puerto del host, 80 es el puerto del contenedor
- [ ] 80 es el puerto del host, 8080 es el puerto del contenedor
- [ ] Ambos puertos son puertos de contenedor
- [ ] Ambos puertos son puertos de host

El formato es `-p puerto_host:puerto_contenedor`. El puerto 8080 en su máquina host se mapea al puerto 80 dentro del contenedor, lo que le permite acceder al servidor web nginx que se ejecuta en el contenedor a través de localhost:8080.
:::

### Volúmenes de Datos: `docker volume`

<!-- quick: docker volume ls -->

| Comando | Acción |
| --- | --- |
| `docker volume create mi_volumen` | Crear un volumen con nombre |
| `docker volume ls` | Listar todos los volúmenes |
| `docker volume inspect mi_volumen` | Inspeccionar detalles del volumen |
| `docker volume rm mi_volumen` | Eliminar volumen |
| `docker volume prune` | Eliminar volúmenes no utilizados |

### Montaje de Volúmenes

| Comando | Acción |
| --- | --- |
| `docker run -v mi_volumen:/data nginx` | Montar volumen con nombre |
| `docker run -v /ruta/en/host:/ruta/en/contenedor nginx` | Montar directorio del host (bind mount) |
| `docker run -v $(pwd):/app nginx` | Montar directorio actual |
| `docker run -v /ruta/en/host:/ruta/en/contenedor:ro nginx` | Montaje de solo lectura |

## Inspección y Depuración de Contenedores

### Detalles del Contenedor: `docker inspect`

| Comando | Acción |
| --- | --- |
| `docker inspect nombre_contenedor` | Inspeccionar configuración del contenedor |
| `docker inspect --format='{{.Mounts}}' nombre_contenedor` | Obtener volúmenes montados |

```bash
# Inspeccionar configuración del contenedor
docker inspect nombre_contenedor
# Obtener información específica usando formato
docker inspect --format='{{.State.Status}}'
nombre_contenedor
# Obtener dirección IP
docker inspect --format='{{.NetworkSettings.IPAddress}}'
nombre_contenedor
# Obtener volúmenes montados
docker inspect --format='{{.Mounts}}' nombre_contenedor
```

### Monitoreo de Recursos

<!-- quick: docker stats --no-stream -->

| Comando | Acción |
| --- | --- |
| `docker top nombre_contenedor` | Mostrar procesos en ejecución en el contenedor |
| `docker stats` | Mostrar estadísticas de uso de recursos en vivo |
| `docker stats nombre_contenedor` | Mostrar estadísticas para un contenedor específico |
| `docker events` | Monitorear eventos en tiempo real |

### Operaciones de Archivos: `docker cp`

| Comando | Acción |
| --- | --- |
| `docker cp nombre_contenedor:/ruta/al/archivo ./` | Copiar archivo del contenedor al host |
| `docker cp ./archivo nombre_contenedor:/ruta/al/destino` | Copiar archivo del host al contenedor |
| `docker cp -a ./directorio nombre_contenedor:/ruta/` | Copiar con modo archivo para preservar permisos |

```bash
# Copiar archivo del contenedor al host
docker cp nombre_contenedor:/ruta/al/archivo ./
# Copiar archivo del host al contenedor
docker cp ./archivo nombre_contenedor:/ruta/al/destino
# Copiar directorio
docker cp ./directorio
nombre_contenedor:/ruta/al/destino/
# Copiar con modo archivo para preservar permisos
docker cp -a ./directorio nombre_contenedor:/ruta/
```

### Solución de Problemas

| Comando | Acción |
| --- | --- |
| `docker exec nombre_contenedor ps aux` | Ver procesos del contenedor |
| `docker exec nombre_contenedor ping google.com` | Probar conectividad de red |
| `docker exec nombre_contenedor df -h` | Comprobar uso de disco |

```bash
# Comprobar código de salida del contenedor
docker inspect --format='{{.State.ExitCode}}'
nombre_contenedor
# Ver procesos del contenedor
docker exec nombre_contenedor ps aux
# Probar conectividad de red
docker exec nombre_contenedor ping google.com
# Comprobar uso de disco
docker exec nombre_contenedor df -h
```

## Registro y Autenticación

### Operaciones de Docker Hub: `docker login` / `docker search`

| Comando | Acción |
| --- | --- |
| `docker login` | Iniciar sesión en Docker Hub |
| `docker login registry.ejemplo.com` | Iniciar sesión en registro específico |
| `docker search nginx` | Buscar imágenes en Docker Hub |
| `docker search --filter stars=100 nginx` | Buscar con filtro |

### Etiquetado y Publicación de Imágenes

| Comando | Acción |
| --- | --- |
| `docker push miusuario/mi_app:v1.0` | Subir a Docker Hub |
| `docker push registry.ejemplo.com/mi_app:latest` | Subir a registro privado |

```bash
# Etiquetar imagen para el registro
docker tag mi_app:latest miusuario/mi_app:v1.0
docker tag mi_app:latest
registry.ejemplo.com/mi_app:latest
# Subir a Docker Hub
docker push miusuario/mi_app:v1.0
# Subir a registro privado
docker push registry.ejemplo.com/mi_app:latest
```

### Registro Privado

| Comando | Acción |
| --- | --- |
| `docker pull registry.empresa.com/mi_app:latest` | Descargar de registro privado |
| `docker run -d -p 5000:5000 --name registro registry:2` | Ejecutar registro local |

```bash
# Descargar de registro privado
docker pull registry.empresa.com/mi_app:latest
# Ejecutar registro local
docker run -d -p 5000:5000 --name registro registry:2
# Subir al registro local
docker tag mi_app localhost:5000/mi_app
docker push localhost:5000/mi_app
```

### Seguridad de Imágenes

| Comando | Acción |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Habilitar la Confianza de Contenido de Docker |
| `docker push miusuario/mi_app:signed` | Firmar y subir imagen |
| `docker trust inspect miusuario/mi_app:signed` | Inspeccionar firmas de imágenes |
| `docker scan mi_app:latest` | Escanear imágenes en busca de vulnerabilidades |

## Limpieza y Mantenimiento del Sistema

### Limpieza del Sistema: `docker system prune`

| Comando | Acción |
| --- | --- |
| `docker system prune` | Eliminar contenedores, redes, imágenes no utilizadas |
| `docker system prune -a --volumes` | Incluir volúmenes no utilizados en la limpieza |
| `docker system prune -a -f` | Eliminar todo (usar con precaución) |
| `docker system df` | Mostrar uso de espacio |

### Limpieza Dirigida

| Comando | Acción |
| --- | --- |
| `docker container prune` | Eliminar contenedores detenidos |
| `docker image prune -a` | Eliminar imágenes no utilizadas |
| `docker volume prune` | Eliminar volúmenes no utilizados |
| `docker network prune` | Eliminar redes no utilizadas |

### Operaciones Masivas

| Comando | Acción |
| --- | --- |
| `docker stop $(docker ps -q)` | Detener todos los contenedores en ejecución |
| `docker rm $(docker ps -aq)` | Eliminar todos los contenedores |
| `docker rmi $(docker images -q)` | Eliminar todas las imágenes |
| `docker rmi $(docker images -f "dangling=true" -q)` | Eliminar solo imágenes colgantes (dangling) |

### Límites de Recursos

| Comando | Acción |
| --- | --- |
| `docker run --memory=512m nginx` | Limitar el uso de memoria |
| `docker run --cpus="1.5" nginx` | Limitar el uso de CPU |
| `docker run --memory=1g --cpus="2.0" nginx` | Limitar tanto CPU como memoria |
| `docker run --restart=always nginx` | Establecer política de reinicio |

## Configuración y Ajustes de Docker

### Configuración del Daemon

| Comando | Acción |
| --- | --- |
| `docker info` | Configurar el daemon de Docker para uso en producción. |

```bash
# Editar configuración del daemon
sudo nano
/etc/docker/daemon.json
# Configuración de ejemplo:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Reiniciar servicio Docker
sudo systemctl restart docker
```

### Variables de Entorno

| Comando | Acción |
| --- | --- |
| `printenv DOCKER_HOST` | Configurar el comportamiento del cliente Docker con variables de entorno. |

```bash
# Establecer host de Docker
export
DOCKER_HOST=tcp://docker-remoto:2376
# Habilitar verificación TLS
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/ruta/a/cert
# Establecer registro predeterminado
export
DOCKER_REGISTRY=registry.empresa.com
# Salida de depuración
export DOCKER_BUILDKIT=1
```

### Ajuste de Rendimiento

| Comando | Acción |
| --- | --- |
| `docker stats --no-stream` | Optimizar Docker para un mejor rendimiento. |

```bash
# Habilitar características experimentales
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Opciones del controlador de almacenamiento
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Configurar logging
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.empresa.com:514"}
}
```

## Mejores Prácticas

### Mejores Prácticas de Seguridad

| Comando | Acción |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Mantener sus contenedores seguros y listos para producción. |

```dockerfile
# Ejecutar como usuario no root en Dockerfile
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Usar etiquetas de imagen específicas, no 'latest'
FROM node:16.20.0-alpine
# Usar sistemas de archivos de solo lectura cuando sea posible
docker run --read-only nginx
```

### Optimización del Rendimiento

| Comando | Acción |
| --- | --- |
| `docker system df` | Optimizar contenedores para velocidad y eficiencia de recursos. |

```dockerfile
# Usar compilaciones multi-etapa para reducir el tamaño de la imagen
FROM node:16 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
FROM node:16-alpine
WORKDIR /app
COPY --from=builder /app/node_modules
./node_modules
COPY . .
CMD ["node", "server.js"]
```

## Enlaces Relevantes

- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Hoja de Trucos de Shell](./shell.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de Git](./git.md)
- [Hoja de Trucos de Red Hat Enterprise Linux](./rhel.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
