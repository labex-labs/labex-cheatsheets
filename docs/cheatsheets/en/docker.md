---
reference: commands
title: 'Docker Commands Cheat Sheet | LabEx'
description: 'List containers, open a shell and read the last 50 log lines. Replace web in the examples with your container name or ID.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Docker Commands Cheat Sheet

> [Practice Docker Commands with Hands-On Labs](https://labex.io/learn/docker)
>
> Use this Docker commands cheat sheet as a fast reference for installing Docker, running containers, managing images, reading logs, executing commands, building Dockerfiles, configuring volumes and networks, using Docker Compose, and cleaning up local resources.

## Installation & Setup

### Linux Installation

| Command | Task |
| --- | --- |
| `sudo apt update` | Update package manager |
| `sudo apt update && sudo apt install docker-ce` | Install Docker |

```bash
# Update package manager
sudo apt update
# Install prerequisites
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Add Docker's official GPG key
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Add Docker repository
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Install Docker
sudo apt update && sudo apt install docker-ce
# Start Docker service
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows & macOS

| Command | Task |
| --- | --- |
| `brew install --cask docker` | Install Docker Desktop for GUI-based management. |

```bash
# Windows: Download Docker Desktop from docker.com
# macOS: Use Homebrew or download from docker.com
brew install --cask docker
# Or download directly from:
# https://www.docker.com/products/docker-desktop
```

### Post-Installation Setup

| Command | Task |
| --- | --- |
| `docker run hello-world` | Configure Docker for non-root usage and verify installation. |

```bash
# Add user to docker group (Linux)
sudo usermod -aG docker $USER
# Log out and back in for group changes
# Verify Docker installation
docker --version
docker run hello-world
```

### Docker Compose Installation

| Command | Task |
| --- | --- |
| `docker compose version` | Install Docker Compose for multi-container applications. |

```bash
# Linux: Install via curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Verify installation
docker-compose --version
# Note: Docker Desktop includes Compose
```

## Basic Docker Commands

### System Information: `docker version` / `docker system info`

<!-- quick[Docker environment]: docker info -->

| Command | Task |
| --- | --- |
| `docker info` | Check Docker installation and environment details. |

```bash
# Display Docker version information
docker version
# Show system-wide Docker
information
docker system info
# Display help for Docker commands
docker help
docker <command> --help
```

### Running Containers: `docker run`

| Command | Task |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Run a container interactively |
| `docker run -p 8080:80 nginx` | Run with port mapping |
| `docker run --rm hello-world` | Run with auto-removal after exit |

```bash
# Run a container interactively
docker run -it ubuntu:latest bash
# Run container in background
(detached)
docker run -d --name my-container
nginx
# Run with port mapping
docker run -p 8080:80 nginx
# Run with auto-removal after exit
docker run --rm hello-world
```

:::quiz docker-run-1
What does `docker run -d` do?

- [ ] Runs the container in debug mode
- [ ] Deletes the container after it stops
- [x] Runs the container in detached mode (background)
- [ ] Runs the container with default settings

The `-d` flag runs the container in detached mode, meaning it runs in the background and returns control to the terminal immediately. This is useful for long-running services.
:::

### List Containers: `docker ps`

<!-- quick[All containers]: docker ps -a -->

| Command | Task |
| --- | --- |
| `docker ps` | List running containers |
| `docker ps -q` | List container IDs only |
| `docker ps -l` | Show latest created container |

```bash
# List running containers
docker ps
# List all containers (including
stopped)
docker ps -a
# List container IDs only
docker ps -q
# Show latest created container
docker ps -l
```

## Container Management

### Container Lifecycle: `start` / `stop` / `restart`

| Command | Task |
| --- | --- |
| `docker stop container_name` | Stop a running container |
| `docker start container_name` | Start a stopped container |
| `docker restart container_name` | Restart a container |

```bash
# Stop a running container
docker stop container_name
# Start a stopped container
docker start container_name
# Restart a container
docker restart container_name
# Pause/unpause container processes
docker pause container_name
docker unpause container_name
```

### Execute Commands: `docker exec`

<!-- quick[Open a shell]: docker exec -it web sh -->

| Command | Task |
| --- | --- |
| `docker exec -it container_name bash` | Execute interactive bash shell |
| `docker exec container_name ls -la` | Execute a single command |
| `docker exec -u root container_name whoami` | Execute as different user |
| `docker exec -w /app container_name pwd` | Execute in specific directory |

### Container Removal: `docker rm`

| Command | Task |
| --- | --- |
| `docker rm container_name` | Remove a stopped container |
| `docker rm -f container_name` | Force remove a running container |
| `docker rm container1 container2` | Remove multiple containers |
| `docker container prune` | Remove all stopped containers |

### Container Logs: `docker logs`

<!-- quick[Last 50 log lines]: docker logs --tail 50 web -->

| Command | Task |
| --- | --- |
| `docker logs container_name` | View container logs |
| `docker logs -f container_name` | Follow logs in real-time |
| `docker logs --tail 50 container_name` | Show only recent logs |
| `docker logs -t container_name` | Show logs with timestamps |

## Image Management

### Building Images: `docker build`

| Command | Task |
| --- | --- |
| `docker build .` | Build image from current directory |
| `docker build -t myapp:latest .` | Build and tag an image |
| `docker build --build-arg VERSION=1.0 -t myapp .` | Build with build arguments |
| `docker build --no-cache -t myapp .` | Build without using cache |

:::quiz docker-build-1
What does `docker build -t myapp:latest .` do?

- [x] Builds a Docker image with the tag "myapp:latest" from the current directory
- [ ] Runs a container named "myapp"
- [ ] Pulls the "myapp:latest" image from Docker Hub
- [ ] Deletes the "myapp:latest" image

The `-t` flag tags the image with the name "myapp:latest", and the `.` specifies the build context (current directory). This command builds a new image from a Dockerfile in the current directory.
:::

### Image Inspection: `docker images` / `docker inspect`

<!-- quick[Local images]: docker image ls -->

| Command | Task |
| --- | --- |
| `docker images` | List all local images |
| `docker images nginx` | List images with specific filters |
| `docker inspect image_name` | Show image details |
| `docker history image_name` | View image build history |

### Registry Operations: `docker pull` / `docker push`

| Command | Task |
| --- | --- |
| `docker pull nginx:latest` | Pull image from Docker Hub |
| `docker pull ubuntu:20.04` | Pull specific version |
| `docker push myusername/myapp:latest` | Push image to registry |
| `docker tag myapp:latest myusername/myapp:v1.0` | Tag image before pushing |

### Image Cleanup: `docker rmi` / `docker image prune`

| Command | Task |
| --- | --- |
| `docker rmi image_name` | Remove a specific image |
| `docker image prune` | Remove unused images |
| `docker image prune -a` | Remove all unused images (not just dangling) |
| `docker rmi -f image_name` | Force remove image |

## Dockerfile Basics

### Essential Instructions

| Command | Task |
| --- | --- |
| `FROM node:22` | Core Dockerfile commands for building images. |

```dockerfile
# Base image
FROM ubuntu:20.04
# Set maintainer information
LABEL maintainer="user@example.com"
# Install packages
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Copy files from host to container
COPY app.py /app/
# Set working directory
WORKDIR /app
# Expose port
EXPOSE 8000
```

:::quiz dockerfile-1
What is the purpose of the `FROM` instruction in a Dockerfile?

- [ ] It copies files from the host to the container
- [x] It specifies the base image to build upon
- [ ] It sets environment variables
- [ ] It defines the command to run when the container starts

The `FROM` instruction must be the first non-comment instruction in a Dockerfile. It specifies the base image that your image will be built upon, providing the foundation for your container.
:::

### Runtime Configuration

| Command | Task |
| --- | --- |
| `CMD ["node", "server.js"]` | Configure how the container runs. |

```dockerfile
# Set environment variables
ENV PYTHON_ENV=production
ENV PORT=8000
# Create user for security
RUN useradd -m appuser
USER appuser
# Define startup command
CMD ["python3", "app.py"]
# Or use ENTRYPOINT for fixed commands
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Set health check
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Basic Compose Commands: `docker-compose up` / `docker-compose down`

<!-- quick[Compose services]: docker compose ps -->

| Command | Task |
| --- | --- |
| `docker-compose up` | Start services in foreground |
| `docker-compose up -d` | Start services in background |
| `docker-compose up --build` | Build and start services |
| `docker-compose down` | Stop and remove services |
| `docker-compose down -v` | Stop and remove with volumes |

:::quiz docker-compose-1
What does `docker-compose up -d` do?

- [ ] Stops all running containers
- [ ] Builds images without starting containers
- [ ] Shows logs from all services
- [x] Starts all services defined in docker-compose.yml in detached mode

The `-d` flag runs containers in detached mode (background). `docker-compose up` reads the docker-compose.yml file and starts all defined services, making it easy to manage multi-container applications.
:::

### Service Management

| Command | Task |
| --- | --- |
| `docker-compose ps` | List running services |
| `docker-compose logs service_name` | View service logs |
| `docker-compose logs -f` | Follow logs for all services |
| `docker-compose restart service_name` | Restart a specific service |

### Sample docker-compose.yml

| Command | Task |
| --- | --- |
| `docker compose config` | Example multi-service application configuration. |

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

## Networking & Volumes

### Container Networking

| Command | Task |
| --- | --- |
| `docker network ls` | List networks |
| `docker network create mynetwork` | Create a custom network |
| `docker run --network mynetwork nginx` | Run container on specific network |
| `docker network connect mynetwork container_name` | Connect running container to network |
| `docker network inspect mynetwork` | Inspect network details |

### Port Mapping

| Command | Task |
| --- | --- |
| `docker run -p 8080:80 nginx` | Map single port |
| `docker run -p 8080:80 -p 8443:443 nginx` | Map multiple ports |
| `docker run -p 127.0.0.1:8080:80 nginx` | Map to specific host interface |
| `docker run -P nginx` | Expose all ports defined in image |

:::quiz docker-port-1
In `docker run -p 8080:80 nginx`, what do the port numbers mean?

- [x] 8080 is the host port, 80 is the container port
- [ ] 80 is the host port, 8080 is the container port
- [ ] Both ports are container ports
- [ ] Both ports are host ports

The format is `-p host_port:container_port`. Port 8080 on your host machine is mapped to port 80 inside the container, allowing you to access the nginx web server running in the container via localhost:8080.
:::

### Data Volumes: `docker volume`

<!-- quick[List volumes]: docker volume ls -->

| Command | Task |
| --- | --- |
| `docker volume create myvolume` | Create a named volume |
| `docker volume ls` | List all volumes |
| `docker volume inspect myvolume` | Inspect volume details |
| `docker volume rm myvolume` | Remove volume |
| `docker volume prune` | Remove unused volumes |

### Volume Mounting

| Command | Task |
| --- | --- |
| `docker run -v myvolume:/data nginx` | Mount named volume |
| `docker run -v /host/path:/container/path nginx` | Mount host directory (bind mount) |
| `docker run -v $(pwd):/app nginx` | Mount current directory |
| `docker run -v /host/path:/container/path:ro nginx` | Read-only mount |

## Container Inspection & Debugging

### Container Details: `docker inspect`

| Command | Task |
| --- | --- |
| `docker inspect container_name` | Inspect container configuration |
| `docker inspect --format='{{.Mounts}}' container_name` | Get mounted volumes |

```bash
# Inspect container configuration
docker inspect container_name
# Get specific information using format
docker inspect --format='{{.State.Status}}'
container_name
# Get IP address
docker inspect --format='{{.NetworkSettings.IPAddress}}'
container_name
# Get mounted volumes
docker inspect --format='{{.Mounts}}' container_name
```

### Resource Monitoring

<!-- quick[Resource snapshot]: docker stats --no-stream -->

| Command | Task |
| --- | --- |
| `docker top container_name` | Show running processes in container |
| `docker stats` | Display live resource usage statistics |
| `docker stats container_name` | Show stats for specific container |
| `docker events` | Monitor events in real-time |

### File Operations: `docker cp`

| Command | Task |
| --- | --- |
| `docker cp container_name:/path/to/file ./` | Copy file from container to host |
| `docker cp ./file container_name:/path/to/destination` | Copy file from host to container |
| `docker cp -a ./directory container_name:/path/` | Copy with archive mode to preserve permissions |

```bash
# Copy file from container to host
docker cp container_name:/path/to/file ./
# Copy file from host to container
docker cp ./file container_name:/path/to/destination
# Copy directory
docker cp ./directory
container_name:/path/to/destination/
# Copy with archive mode to preserve permissions
docker cp -a ./directory container_name:/path/
```

### Troubleshooting

| Command | Task |
| --- | --- |
| `docker exec container_name ps aux` | View container processes |
| `docker exec container_name ping google.com` | Test network connectivity |
| `docker exec container_name df -h` | Check disk usage |

```bash
# Check container exit code
docker inspect --format='{{.State.ExitCode}}'
container_name
# View container processes
docker exec container_name ps aux
# Test network connectivity
docker exec container_name ping google.com
# Check disk usage
docker exec container_name df -h
```

## Registry & Authentication

### Docker Hub Operations: `docker login` / `docker search`

| Command | Task |
| --- | --- |
| `docker login` | Login to Docker Hub |
| `docker login registry.example.com` | Login to specific registry |
| `docker search nginx` | Search for images on Docker Hub |
| `docker search --filter stars=100 nginx` | Search with filter |

### Image Tagging & Publishing

| Command | Task |
| --- | --- |
| `docker push username/myapp:v1.0` | Push to Docker Hub |
| `docker push registry.example.com/myapp:latest` | Push to private registry |

```bash
# Tag image for registry
docker tag myapp:latest username/myapp:v1.0
docker tag myapp:latest
registry.example.com/myapp:latest
# Push to Docker Hub
docker push username/myapp:v1.0
# Push to private registry
docker push registry.example.com/myapp:latest
```

### Private Registry

| Command | Task |
| --- | --- |
| `docker pull registry.company.com/myapp:latest` | Pull from private registry |
| `docker run -d -p 5000:5000 --name registry registry:2` | Run private registry locally |

```bash
# Pull from private registry
docker pull registry.company.com/myapp:latest
# Run private registry locally
docker run -d -p 5000:5000 --name registry registry:2
# Push to local registry
docker tag myapp localhost:5000/myapp
docker push localhost:5000/myapp
```

### Image Security

| Command | Task |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Enable Docker Content Trust |
| `docker push username/myapp:signed` | Sign and push image |
| `docker trust inspect username/myapp:signed` | Verify image signatures |
| `docker scan myapp:latest` | Scan images for vulnerabilities |

## System Cleanup & Maintenance

### System Cleanup: `docker system prune`

| Command | Task |
| --- | --- |
| `docker system prune` | Remove unused containers, networks, images |
| `docker system prune -a --volumes` | Include unused volumes in cleanup |
| `docker system prune -a -f` | Remove everything (use with caution) |
| `docker system df` | Show space usage |

### Targeted Cleanup

| Command | Task |
| --- | --- |
| `docker container prune` | Remove stopped containers |
| `docker image prune -a` | Remove unused images |
| `docker volume prune` | Remove unused volumes |
| `docker network prune` | Remove unused networks |

### Bulk Operations

| Command | Task |
| --- | --- |
| `docker stop $(docker ps -q)` | Stop all running containers |
| `docker rm $(docker ps -aq)` | Remove all containers |
| `docker rmi $(docker images -q)` | Remove all images |
| `docker rmi $(docker images -f "dangling=true" -q)` | Remove dangling images only |

### Resource Limits

| Command | Task |
| --- | --- |
| `docker run --memory=512m nginx` | Limit memory usage |
| `docker run --cpus="1.5" nginx` | Limit CPU usage |
| `docker run --memory=1g --cpus="2.0" nginx` | Limit both CPU and memory |
| `docker run --restart=always nginx` | Set restart policy |

## Docker Configuration & Settings

### Daemon Configuration

| Command | Task |
| --- | --- |
| `docker info` | Configure the Docker daemon for production use. |

```bash
# Edit daemon configuration
sudo nano
/etc/docker/daemon.json
# Example configuration:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Restart Docker service
sudo systemctl restart docker
```

### Environment Variables

| Command | Task |
| --- | --- |
| `printenv DOCKER_HOST` | Configure Docker client behavior with environment variables. |

```bash
# Set Docker host
export
DOCKER_HOST=tcp://remote-docker:2376
# Enable TLS verification
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/path/to/c
erts
# Set default registry
export
DOCKER_REGISTRY=registry.co
mpany.com
# Debug output
export DOCKER_BUILDKIT=1
```

### Performance Tuning

| Command | Task |
| --- | --- |
| `docker stats --no-stream` | Optimize Docker for better performance. |

```bash
# Enable experimental features
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Set storage driver options
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Configure logging
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## Best Practices

### Security Best Practices

| Command | Task |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Keep your containers secure and production-ready. |

```dockerfile
# Run as non-root user in Dockerfile
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Use specific image tags, not 'latest'
FROM node:16.20.0-alpine
# Use read-only filesystems when possible
docker run --read-only nginx
```

### Performance Optimization

| Command | Task |
| --- | --- |
| `docker system df` | Optimize containers for speed and resource efficiency. |

```dockerfile
# Use multi-stage builds to reduce image size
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

## Relevant Links

- [Kubernetes Commands Cheat Sheet](./kubernetes.md)
- [Ubuntu Commands Cheat Sheet](./ubuntu.md)
- [Bash Commands Cheat Sheet](./shell.md)
- [DevOps Cheat Sheet](./devops.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Git Commands Cheat Sheet](./git.md)
- [Red Hat Enterprise Linux Cheat Sheet](./rhel.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
