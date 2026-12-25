---
reference: commands
title: 'Docker Befehle Spickzettel | LabEx'
description: 'Liste Container auf, öffne eine Shell und lies die letzten 50 Logzeilen. Ersetze web durch den Namen oder die ID deines Containers.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Docker Befehle Spickzettel

> [Docker-Befehle mit praktischen Labs üben](https://labex.io/de/learn/docker)
>
> Nutzen Sie diesen Docker Befehle Spickzettel als schnelle Referenz für Docker-Installation, Container ausführen, Images verwalten, Logs lesen, Befehle ausführen, Dockerfiles bauen, Volumes und Netzwerke konfigurieren, Docker Compose verwenden und lokale Ressourcen bereinigen.

## Installation & Einrichtung

### Linux Installation

| Befehl | Aufgabe |
| --- | --- |
| `sudo apt update` | Paketmanager aktualisieren |
| `sudo apt update && sudo apt install docker-ce` | Docker installieren |

```bash
# Paketmanager aktualisieren
sudo apt update
# Voraussetzungen installieren
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# GPG-Schlüssel von Docker hinzufügen
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Docker-Repository hinzufügen
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Docker installieren
sudo apt update && sudo apt install docker-ce
# Docker-Dienst starten
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows & macOS

| Befehl | Aufgabe |
| --- | --- |
| `brew install --cask docker` | Docker Desktop für GUI-basierte Verwaltung installieren. |

```bash
# Windows: Docker Desktop von docker.com herunterladen
# macOS: Homebrew verwenden oder direkt von docker.com herunterladen
brew install --cask docker
# Oder direkt herunterladen von:
# https://www.docker.com/products/docker-desktop
```

### Nachinstallations-Setup

| Befehl | Aufgabe |
| --- | --- |
| `docker run hello-world` | Docker für die Nutzung ohne Root-Rechte konfigurieren und Installation überprüfen. |

```bash
# Benutzer zur Docker-Gruppe hinzufügen (Linux)
sudo usermod -aG docker $USER
# Abmelden und erneut anmelden, damit Gruppenänderungen wirksam werden
# Docker-Installation überprüfen
docker --version
docker run hello-world
```

### Docker Compose Installation

| Befehl | Aufgabe |
| --- | --- |
| `docker compose version` | Docker Compose für Multi-Container-Anwendungen installieren. |

```bash
# Linux: Installation via curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Installation überprüfen
docker-compose --version
# Hinweis: Docker Desktop beinhaltet Compose
```

## Grundlegende Docker-Befehle

### Systeminformationen: `docker version` / `docker system info`

<!-- quick: docker info -->

| Befehl | Aufgabe |
| --- | --- |
| `docker info` | Docker-Installations- und Umgebungsdetails prüfen. |

```bash
# Docker Versionsinformationen anzeigen
docker version
# Systemweite Docker-Informationen anzeigen
information
docker system info
# Hilfe für Docker-Befehle anzeigen
docker help
docker <command> --help
```

### Container ausführen: `docker run`

| Befehl | Aufgabe |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Container interaktiv ausführen |
| `docker run -p 8080:80 nginx` | Container mit Port-Mapping ausführen |
| `docker run --rm hello-world` | Container mit automatischer Entfernung nach Beendigung ausführen |

```bash
# Container interaktiv ausführen
docker run -it ubuntu:latest bash
# Container im Hintergrund ausführen
(detached)
docker run -d --name my-container
nginx
# Container mit Port-Mapping ausführen
docker run -p 8080:80 nginx
# Container mit automatischer Entfernung nach Beendigung ausführen
docker run --rm hello-world
```

:::quiz docker-run-1
Was bewirkt `docker run -d`?

- [ ] Führt den Container im Debug-Modus aus
- [ ] Löscht den Container, nachdem er gestoppt wurde
- [x] Führt den Container im getrennten Modus (Hintergrund) aus
- [ ] Führt den Container mit Standardeinstellungen aus

Das Flag `-d` führt den Container im getrennten Modus aus, d.h. er läuft im Hintergrund und gibt die Kontrolle sofort an das Terminal zurück. Dies ist nützlich für langlebige Dienste.
:::

### Container auflisten: `docker ps`

<!-- quick: docker ps -a -->

| Befehl | Aufgabe |
| --- | --- |
| `docker ps` | Laufende Container auflisten |
| `docker ps -a` | Alle Container auflisten (einschließlich gestoppter) |
| `docker ps -q` | Nur Container-IDs auflisten |
| `docker ps -l` | Zuletzt erstellten Container anzeigen |

## Container-Verwaltung

### Container-Lebenszyklus: `start` / `stop` / `restart`

| Befehl | Aufgabe |
| --- | --- |
| `docker stop container_name` | Einen laufenden Container stoppen |
| `docker start container_name` | Einen gestoppten Container starten |
| `docker restart container_name` | Einen Container neu starten |

```bash
# Einen laufenden Container stoppen
docker stop container_name
# Einen gestoppten Container starten
docker start container_name
# Einen Container neu starten
docker restart container_name
# Container-Prozesse pausieren/fortsetzen
docker pause container_name
docker unpause container_name
```

### Befehle ausführen: `docker exec`

<!-- quick: docker exec -it web sh -->

| Befehl | Aufgabe |
| --- | --- |
| `docker exec -it container_name bash` | Interaktive Bash-Shell ausführen |
| `docker exec container_name ls -la` | Einen einzelnen Befehl ausführen |
| `docker exec -u root container_name whoami` | Als anderer Benutzer ausführen |
| `docker exec -w /app container_name pwd` | In einem bestimmten Verzeichnis ausführen |

### Container entfernen: `docker rm`

| Befehl | Aufgabe |
| --- | --- |
| `docker rm container_name` | Einen gestoppten Container entfernen |
| `docker rm -f container_name` | Einen laufenden Container zwangsweise entfernen |
| `docker rm container1 container2` | Mehrere Container entfernen |
| `docker container prune` | Alle gestoppten Container entfernen |

### Container-Logs: `docker logs`

<!-- quick: docker logs --tail 50 web -->

| Befehl | Aufgabe |
| --- | --- |
| `docker logs container_name` | Container-Logs anzeigen |
| `docker logs -f container_name` | Logs in Echtzeit verfolgen |
| `docker logs --tail 50 container_name` | Nur die letzten Logs anzeigen |
| `docker logs -t container_name` | Logs mit Zeitstempeln anzeigen |

## Image-Verwaltung

### Images bauen: `docker build`

| Befehl | Aufgabe |
| --- | --- |
| `docker build .` | Image aus dem aktuellen Verzeichnis bauen |
| `docker build -t myapp:latest .` | Image bauen und taggen |
| `docker build --build-arg VERSION=1.0 -t myapp .` | Bauen mit Build-Argumenten |
| `docker build --no-cache -t myapp .` | Bauen ohne Cache zu verwenden |

:::quiz docker-build-1
Was bewirkt `docker build -t myapp:latest .`?

- [x] Baut ein Docker-Image mit dem Tag "myapp:latest" aus dem aktuellen Verzeichnis
- [ ] Startet einen Container namens "myapp"
- [ ] Zieht das Image "myapp:latest" von Docker Hub
- [ ] Löscht das Image "myapp:latest"

Das Flag `-t` taggt das Image mit dem Namen "myapp:latest", und der Punkt (`.`) gibt den Build-Kontext (aktuelles Verzeichnis) an. Dieser Befehl baut ein neues Image aus einer Dockerfile im aktuellen Verzeichnis.
:::

### Image-Inspektion: `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| Befehl | Aufgabe |
| --- | --- |
| `docker images` | Alle lokalen Images auflisten |
| `docker images nginx` | Images mit spezifischen Filtern auflisten |
| `docker inspect image_name` | Image-Details anzeigen |
| `docker history image_name` | Image-Bauhistorie anzeigen |

### Registry-Operationen: `docker pull` / `docker push`

| Befehl | Aufgabe |
| --- | --- |
| `docker pull nginx:latest` | Image von Docker Hub ziehen |
| `docker pull ubuntu:20.04` | Spezifische Version ziehen |
| `docker push myusername/myapp:latest` | Image in Registry pushen |
| `docker tag myapp:latest myusername/myapp:v1.0` | Image vor dem Pushen taggen |

### Image-Bereinigung: `docker rmi` / `docker image prune`

| Befehl | Aufgabe |
| --- | --- |
| `docker rmi image_name` | Ein spezifisches Image entfernen |
| `docker image prune` | Unbenutzte Images entfernen |
| `docker image prune -a` | Alle unbenutzten Images entfernen (nicht nur hängende) |
| `docker rmi -f image_name` | Image zwangsweise entfernen |

## Dockerfile-Grundlagen

### Wesentliche Anweisungen

| Befehl | Aufgabe |
| --- | --- |
| `FROM node:22` | Kernbefehle der Dockerfile zum Erstellen von Images. |

```dockerfile
# Basis-Image
FROM ubuntu:20.04
# Wartungsinformationen festlegen
LABEL maintainer="user@example.com"
# Pakete installieren
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Dateien vom Host in den Container kopieren
COPY app.py /app/
# Arbeitsverzeichnis festlegen
WORKDIR /app
# Port freigeben
EXPOSE 8000
```

:::quiz dockerfile-1
Was ist der Zweck der `FROM`-Anweisung in einer Dockerfile?

- [ ] Kopiert Dateien vom Host in den Container
- [x] Gibt das Basis-Image an, auf dem aufgebaut werden soll
- [ ] Setzt Umgebungsvariablen
- [ ] Definiert den Befehl, der beim Start des Containers ausgeführt wird

Die `FROM`-Anweisung muss die erste Nicht-Kommentar-Anweisung in einer Dockerfile sein. Sie gibt das Basis-Image an, auf dem Ihr Image aufgebaut wird, und bildet die Grundlage für Ihren Container.
:::

### Laufzeitkonfiguration

| Befehl | Aufgabe |
| --- | --- |
| `CMD ["node", "server.js"]` | Konfigurieren, wie der Container ausgeführt wird. |

```dockerfile
# Umgebungsvariablen setzen
ENV PYTHON_ENV=production
ENV PORT=8000
# Benutzer für Sicherheit erstellen
RUN useradd -m appuser
USER appuser
# Startbefehl definieren
CMD ["python3", "app.py"]
# Oder ENTRYPOINT für feste Befehle verwenden
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Health Check festlegen
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Grundlegende Compose-Befehle: `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| Befehl | Aufgabe |
| --- | --- |
| `docker-compose up` | Dienste im Vordergrund starten |
| `docker-compose up -d` | Dienste im Hintergrund starten |
| `docker-compose up --build` | Dienste bauen und starten |
| `docker-compose down` | Dienste stoppen und entfernen |
| `docker-compose down -v` | Stoppen und mit Volumes entfernen |

:::quiz docker-compose-1
Was bewirkt `docker-compose up -d`?

- [ ] Stoppt alle laufenden Container
- [ ] Baut Images ohne Container zu starten
- [ ] Zeigt Logs aller Dienste an
- [x] Startet alle in docker-compose.yml definierten Dienste im getrennten Modus

Das Flag `-d` führt Container im getrennten Modus (Hintergrund) aus. `docker-compose up` liest die docker-compose.yml-Datei und startet alle definierten Dienste, was die Verwaltung von Multi-Container-Anwendungen vereinfacht.
:::

### Dienstverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `docker-compose ps` | Laufende Dienste auflisten |
| `docker-compose logs service_name` | Dienst-Logs anzeigen |
| `docker-compose logs -f` | Logs für alle Dienste verfolgen |
| `docker-compose restart service_name` | Einen spezifischen Dienst neu starten |

### Beispiel docker-compose.yml

| Befehl | Aufgabe |
| --- | --- |
| `docker compose config` | Konfiguration einer Beispiel-Multi-Service-Anwendung. |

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

### Container-Netzwerk

| Befehl | Aufgabe |
| --- | --- |
| `docker network ls` | Netzwerke auflisten |
| `docker network create mynetwork` | Ein benutzerdefiniertes Netzwerk erstellen |
| `docker run --network mynetwork nginx` | Container in spezifischem Netzwerk ausführen |
| `docker network connect mynetwork container_name` | Laufenden Container mit Netzwerk verbinden |
| `docker network inspect mynetwork` | Netzwerkdetails inspizieren |

### Port-Mapping

| Befehl | Aufgabe |
| --- | --- |
| `docker run -p 8080:80 nginx` | Einzelnen Port mappen |
| `docker run -p 8080:80 -p 8443:443 nginx` | Mehrere Ports mappen |
| `docker run -p 127.0.0.1:8080:80 nginx` | Auf eine spezifische Host-Schnittstelle mappen |
| `docker run -P nginx` | Alle im Image definierten Ports freigeben |

:::quiz docker-port-1
In `docker run -p 8080:80 nginx`, was bedeuten die Portnummern?

- [x] 8080 ist der Host-Port, 80 ist der Container-Port
- [ ] 80 ist der Host-Port, 8080 ist der Container-Port
- [ ] Beide Ports sind Container-Ports
- [ ] Beide Ports sind Host-Ports

Das Format ist `-p host_port:container_port`. Port 8080 auf Ihrem Host-System wird auf Port 80 im Container abgebildet, sodass Sie über localhost:8080 auf den Nginx-Webserver im Container zugreifen können.
:::

### Daten-Volumes: `docker volume`

<!-- quick: docker volume ls -->

| Befehl | Aufgabe |
| --- | --- |
| `docker volume create myvolume` | Ein benanntes Volume erstellen |
| `docker volume ls` | Alle Volumes auflisten |
| `docker volume inspect myvolume` | Volume-Details inspizieren |
| `docker volume rm myvolume` | Volume entfernen |
| `docker volume prune` | Unbenutzte Volumes entfernen |

### Volume-Mounting

| Befehl | Aufgabe |
| --- | --- |
| `docker run -v myvolume:/data nginx` | Benanntes Volume mounten |
| `docker run -v /host/path:/container/path nginx` | Host-Verzeichnis mounten (Bind Mount) |
| `docker run -v $(pwd):/app nginx` | Aktuelles Verzeichnis mounten |
| `docker run -v /host/path:/container/path:ro nginx` | Nur Lesezugriff mounten |

## Container-Inspektion & Debugging

### Container-Details: `docker inspect`

| Befehl | Aufgabe |
| --- | --- |
| `docker inspect container_name` | Container-Konfiguration inspizieren |
| `docker inspect --format='{{.Mounts}}' container_name` | Gemountete Volumes abrufen |

```bash
# Container-Konfiguration inspizieren
docker inspect container_name
# Spezifische Informationen mit Format abrufen
docker inspect --format='{{.State.Status}}'
container_name
# IP-Adresse abrufen
docker inspect --format='{{.NetworkSettings.IPAddress}}'
container_name
# Gemountete Volumes abrufen
docker inspect --format='{{.Mounts}}' container_name
```

### Ressourcenüberwachung

<!-- quick: docker stats --no-stream -->

| Befehl | Aufgabe |
| --- | --- |
| `docker top container_name` | Laufende Prozesse im Container anzeigen |
| `docker stats` | Live-Ressourcennutzungsstatistiken anzeigen |
| `docker stats container_name` | Statistiken für einen spezifischen Container anzeigen |
| `docker events` | Ereignisse in Echtzeit überwachen |

### Dateioperationen: `docker cp`

| Befehl | Aufgabe |
| --- | --- |
| `docker cp container_name:/path/to/file ./` | Datei vom Container zum Host kopieren |
| `docker cp ./file container_name:/path/to/destination` | Datei vom Host in den Container kopieren |
| `docker cp -a ./directory container_name:/path/` | Kopieren mit Archivmodus, um Berechtigungen zu erhalten |

```bash
# Datei vom Container zum Host kopieren
docker cp container_name:/path/to/file ./
# Datei vom Host in den Container kopieren
docker cp ./file container_name:/path/to/destination
# Verzeichnis kopieren
docker cp ./directory
container_name:/path/to/destination/
# Kopieren mit Archivmodus, um Berechtigungen zu erhalten
docker cp -a ./directory container_name:/path/
```

### Fehlerbehebung

| Befehl | Aufgabe |
| --- | --- |
| `docker exec container_name ps aux` | Container-Prozesse anzeigen |
| `docker exec container_name ping google.com` | Netzwerkverbindung testen |
| `docker exec container_name df -h` | Festplattennutzung prüfen |

```bash
# Exit-Code des Containers prüfen
docker inspect --format='{{.State.ExitCode}}'
container_name
# Container-Prozesse anzeigen
docker exec container_name ps aux
# Netzwerkverbindung testen
docker exec container_name ping google.com
# Festplattennutzung prüfen
docker exec container_name df -h
```

## Registry & Authentifizierung

### Docker Hub Operationen: `docker login` / `docker search`

| Befehl | Aufgabe |
| --- | --- |
| `docker login` | Bei Docker Hub anmelden |
| `docker login registry.example.com` | Bei spezifischer Registry anmelden |
| `docker search nginx` | Nach Images auf Docker Hub suchen |
| `docker search --filter stars=100 nginx` | Suche mit Filter |

### Image-Tagging & Veröffentlichung

| Befehl | Aufgabe |
| --- | --- |
| `docker push username/myapp:v1.0` | Auf Docker Hub pushen |
| `docker push registry.example.com/myapp:latest` | Auf private Registry pushen |

```bash
# Image für Registry taggen
docker tag myapp:latest username/myapp:v1.0
docker tag myapp:latest
registry.example.com/myapp:latest
# Auf Docker Hub pushen
docker push username/myapp:v1.0
# Auf private Registry pushen
docker push registry.example.com/myapp:latest
```

### Private Registry

| Befehl | Aufgabe |
| --- | --- |
| `docker pull registry.company.com/myapp:latest` | Von privater Registry ziehen |
| `docker run -d -p 5000:5000 --name registry registry:2` | Lokale Registry ausführen |

```bash
# Von privater Registry ziehen
docker pull registry.company.com/myapp:latest
# Lokale Registry ausführen
docker run -d -p 5000:5000 --name registry registry:2
# Auf lokale Registry pushen
docker tag myapp localhost:5000/myapp
docker push localhost:5000/myapp
```

### Image-Sicherheit

| Befehl | Aufgabe |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Docker Content Trust aktivieren |
| `docker push username/myapp:signed` | Image signieren und pushen |
| `docker trust inspect username/myapp:signed` | Image-Signaturen überprüfen |
| `docker scan myapp:latest` | Images auf Schwachstellen scannen |

## Systembereinigung & Wartung

### Systembereinigung: `docker system prune`

| Befehl | Aufgabe |
| --- | --- |
| `docker system prune` | Unbenutzte Container, Netzwerke, Images entfernen |
| `docker system prune -a --volumes` | Unbenutzte Volumes in die Bereinigung einbeziehen |
| `docker system prune -a -f` | Alles entfernen (mit Vorsicht verwenden) |
| `docker system df` | Speicherplatznutzung anzeigen |

### Gezielte Bereinigung

| Befehl | Aufgabe |
| --- | --- |
| `docker container prune` | Gestoppte Container entfernen |
| `docker image prune -a` | Unbenutzte Images entfernen |
| `docker volume prune` | Unbenutzte Volumes entfernen |
| `docker network prune` | Unbenutzte Netzwerke entfernen |

### Massenoperationen

| Befehl | Aufgabe |
| --- | --- |
| `docker stop $(docker ps -q)` | Alle laufenden Container stoppen |
| `docker rm $(docker ps -aq)` | Alle Container entfernen |
| `docker rmi $(docker images -q)` | Alle Images entfernen |
| `docker rmi $(docker images -f "dangling=true" -q)` | Nur hängende Images entfernen |

### Ressourcengrenzen

| Befehl | Aufgabe |
| --- | --- |
| `docker run --memory=512m nginx` | Speichernutzung begrenzen |
| `docker run --cpus="1.5" nginx` | CPU-Nutzung begrenzen |
| `docker run --memory=1g --cpus="2.0" nginx` | Sowohl CPU als auch Speicher begrenzen |
| `docker run --restart=always nginx` | Neustartrichtlinie festlegen |

## Docker-Konfiguration & Einstellungen

### Daemon-Konfiguration

| Befehl | Aufgabe |
| --- | --- |
| `docker info` | Den Docker-Daemon für den Produktionseinsatz konfigurieren. |

```bash
# Daemon-Konfiguration bearbeiten
sudo nano
/etc/docker/daemon.json
# Beispielkonfiguration:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Docker-Dienst neu starten
sudo systemctl restart docker
```

### Umgebungsvariablen

| Befehl | Aufgabe |
| --- | --- |
| `printenv DOCKER_HOST` | Das Verhalten des Docker-Clients über Umgebungsvariablen konfigurieren. |

```bash
# Docker-Host festlegen
export
DOCKER_HOST=tcp://remote-docker:2376
# TLS-Überprüfung aktivieren
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/path/to/c
erts
# Standard-Registry festlegen
export
DOCKER_REGISTRY=registry.co
mpany.com
# Debug-Ausgabe
export DOCKER_BUILDKIT=1
```

### Performance-Tuning

| Befehl | Aufgabe |
| --- | --- |
| `docker stats --no-stream` | Docker für bessere Leistung optimieren. |

```bash
# Experimentelle Funktionen aktivieren
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Speicher-Treiber-Optionen konfigurieren
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Protokollierung konfigurieren
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## Best Practices

### Sicherheits-Best Practices

| Befehl | Aufgabe |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Container sicher und produktionsreif halten. |

```dockerfile
# Als Nicht-Root-Benutzer in der Dockerfile ausführen
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Spezifische Image-Tags verwenden, nicht 'latest'
FROM node:16.20.0-alpine
# Read-only Dateisysteme verwenden, wann immer möglich
docker run --read-only nginx
```

### Performance-Optimierung

| Befehl | Aufgabe |
| --- | --- |
| `docker system df` | Container für Geschwindigkeit und Ressourceneffizienz optimieren. |

```dockerfile
# Multi-Stage Builds verwenden, um die Image-Größe zu reduzieren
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

## Relevante Links

- [Kubernetes Spickzettel](./kubernetes.md)
- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [DevOps Spickzettel](./devops.md)
- [Ansible Spickzettel](./ansible.md)
- [Git Spickzettel](./git.md)
- [Red Hat Enterprise Linux Spickzettel](./rhel.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
