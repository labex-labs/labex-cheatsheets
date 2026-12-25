---
reference: commands
title: 'Шпаргалка по командам Docker | LabEx'
description: 'Выведите список контейнеров, откройте оболочку и прочитайте последние 50 строк журнала. Замените web на имя или ID контейнера.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Шпаргалка по командам Docker

> [Практикуйте команды Docker в лабораториях](https://labex.io/ru/learn/docker)
>
> Используйте эту шпаргалку по командам Docker как быстрый справочник по установке Docker, запуску контейнеров, управлению образами, чтению логов, выполнению команд, сборке Dockerfile, настройке томов и сетей, Docker Compose и очистке локальных ресурсов.

## Установка и Настройка

### Установка в Linux

| Команда | Действие |
| --- | --- |
| `sudo apt update` | Обновить менеджер пакетов |
| `sudo apt update && sudo apt install docker-ce` | Установить Docker |

```bash
# Обновить менеджер пакетов
sudo apt update
# Установить предварительные требования
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Добавить официальный GPG ключ Docker
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Добавить репозиторий Docker
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Установить Docker
sudo apt update && sudo apt install docker-ce
# Запустить службу Docker
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows и macOS

| Команда | Действие |
| --- | --- |
| `brew install --cask docker` | Установите Docker Desktop для управления с помощью графического интерфейса. |

```bash
# Windows: Скачать Docker Desktop с docker.com
# macOS: Использовать Homebrew или скачать с docker.com
brew install --cask docker
# Или скачать напрямую с:
# https://www.docker.com/products/docker-desktop
```

### Настройка после установки

| Команда | Действие |
| --- | --- |
| `docker run hello-world` | Настройка Docker для использования без прав root и проверка установки. |

```bash
# Добавить пользователя в группу docker (Linux)
sudo usermod -aG docker $USER
# Выйти и войти снова для применения изменений группы
# Проверить установку Docker
docker --version
docker run hello-world
```

### Установка Docker Compose

| Команда | Действие |
| --- | --- |
| `docker compose version` | Установка Docker Compose для многоконтейнерных приложений. |

```bash
# Linux: Установка через curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Проверить установку
docker-compose --version
# Примечание: Docker Desktop включает Compose
```

## Основные команды Docker

### Информация о системе: `docker version` / `docker system info`

<!-- quick: docker info -->

| Команда | Действие |
| --- | --- |
| `docker info` | Проверить детали установки и среды Docker. |

```bash
# Показать информацию о версии Docker
docker version
# Показать системную информацию Docker
information
docker system info
# Показать справку по командам Docker
docker help
docker <command> --help
```

### Запуск контейнеров: `docker run`

| Команда | Действие |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Запустить контейнер интерактивно |
| `docker run -p 8080:80 nginx` | Запустить с сопоставлением портов |
| `docker run --rm hello-world` | Запустить с автоматическим удалением после завершения работы |

```bash
# Запустить контейнер интерактивно
docker run -it ubuntu:latest bash
# Запустить контейнер в фоновом режиме
(detached)
docker run -d --name my-container
nginx
# Запустить с сопоставлением портов
docker run -p 8080:80 nginx
# Запустить с автоматическим удалением после завершения работы
docker run --rm hello-world
```

:::quiz docker-run-1
Что делает `docker run -d`?

- [ ] Запускает контейнер в режиме отладки
- [ ] Удаляет контейнер после его остановки
- [x] Запускает контейнер в фоновом режиме (detached mode)
- [ ] Запускает контейнер с настройками по умолчанию

Флаг `-d` запускает контейнер в фоновом режиме, что означает, что он работает в фоновом режиме и немедленно возвращает управление терминалу. Это полезно для долго работающих служб.
:::

### Список контейнеров: `docker ps`

<!-- quick: docker ps -a -->

| Команда | Действие |
| --- | --- |
| `docker ps` | Список запущенных контейнеров |
| `docker ps -q` | Список только идентификаторов контейнеров |
| `docker ps -l` | Показать последний созданный контейнер |

```bash
# Список запущенных контейнеров
docker ps
# Список всех контейнеров (включая
остановленные)
docker ps -a
# Список только идентификаторов контейнеров
docker ps -q
# Показать последний созданный контейнер
docker ps -l
```

## Управление контейнерами

### Жизненный цикл контейнера: `start` / `stop` / `restart`

| Команда | Действие |
| --- | --- |
| `docker stop container_name` | Остановить запущенный контейнер |
| `docker start container_name` | Запустить остановленный контейнер |
| `docker restart container_name` | Перезапустить контейнер |

```bash
# Остановить запущенный контейнер
docker stop container_name
# Запустить остановленный контейнер
docker start container_name
# Перезапустить контейнер
docker restart container_name
# Приостановить/возобновить процессы контейнера
docker pause container_name
docker unpause container_name
```

### Выполнение команд: `docker exec`

<!-- quick: docker exec -it web sh -->

| Команда | Действие |
| --- | --- |
| `docker exec -it container_name bash` | Выполнить интерактивную оболочку bash |
| `docker exec container_name ls -la` | Выполнить одну команду |
| `docker exec -u root container_name whoami` | Выполнить от имени другого пользователя |
| `docker exec -w /app container_name pwd` | Выполнить в определенной директории |

### Удаление контейнеров: `docker rm`

| Команда | Действие |
| --- | --- |
| `docker rm container_name` | Удалить остановленный контейнер |
| `docker rm -f container_name` | Принудительно удалить запущенный контейнер |
| `docker rm container1 container2` | Удалить несколько контейнеров |
| `docker container prune` | Удалить все остановленные контейнеры |

### Логи контейнеров: `docker logs`

<!-- quick: docker logs --tail 50 web -->

| Команда | Действие |
| --- | --- |
| `docker logs container_name` | Просмотр логов контейнера |
| `docker logs -f container_name` | Следить за логами в реальном времени |
| `docker logs --tail 50 container_name` | Показать только недавние логи |
| `docker logs -t container_name` | Показать логи с временными метками |

## Управление образами

### Сборка образов: `docker build`

| Команда | Действие |
| --- | --- |
| `docker build .` | Собрать образ из текущей директории |
| `docker build -t myapp:latest .` | Собрать и пометить образ |
| `docker build --build-arg VERSION=1.0 -t myapp .` | Собрать с аргументами сборки |
| `docker build --no-cache -t myapp .` | Собрать без использования кэша |

:::quiz docker-build-1
Что делает `docker build -t myapp:latest .`?

- [x] Собирает образ Docker с тегом "myapp:latest" из текущей директории
- [ ] Запускает контейнер с именем "myapp"
- [ ] Загружает образ "myapp:latest" из Docker Hub
- [ ] Удаляет образ "myapp:latest"

Флаг `-t` помечает образ именем "myapp:latest", а `.` указывает на контекст сборки (текущая директория). Эта команда собирает новый образ из Dockerfile в текущей директории.
:::

### Инспекция образов: `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| Команда | Действие |
| --- | --- |
| `docker images` | Список всех локальных образов |
| `docker images nginx` | Список образов с определенными фильтрами |
| `docker inspect image_name` | Показать детали образа |
| `docker history image_name` | Посмотреть историю сборки образа |

### Операции с реестром: `docker pull` / `docker push`

| Команда | Действие |
| --- | --- |
| `docker pull nginx:latest` | Загрузить образ из Docker Hub |
| `docker pull ubuntu:20.04` | Загрузить конкретную версию |
| `docker push myusername/myapp:latest` | Выгрузить образ в реестр |
| `docker tag myapp:latest myusername/myapp:v1.0` | Пометить образ перед выгрузкой |

### Очистка образов: `docker rmi` / `docker image prune`

| Команда | Действие |
| --- | --- |
| `docker rmi image_name` | Удалить конкретный образ |
| `docker image prune` | Удалить неиспользуемые образы |
| `docker image prune -a` | Удалить все неиспользуемые образы (не только висячие) |
| `docker rmi -f image_name` | Принудительно удалить образ |

## Основы Dockerfile

### Основные инструкции

| Команда | Действие |
| --- | --- |
| `FROM node:22` | Основные команды Dockerfile для сборки образов. |

```dockerfile
# Базовый образ
FROM ubuntu:20.04
# Установить информацию о сопровождающем
LABEL maintainer="user@example.com"
# Установить пакеты
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Скопировать файлы с хоста в контейнер
COPY app.py /app/
# Установить рабочую директорию
WORKDIR /app
# Открыть порт
EXPOSE 8000
```

:::quiz dockerfile-1
Каково назначение инструкции `FROM` в Dockerfile?

- [ ] Она копирует файлы с хоста в контейнер
- [x] Она указывает базовый образ, на котором будет производиться сборка
- [ ] Она устанавливает переменные окружения
- [ ] Она определяет команду, которая будет выполняться при запуске контейнера

Инструкция `FROM` должна быть первой инструкцией, не являющейся комментарием, в Dockerfile. Она указывает базовый образ, на котором будет построен ваш образ, предоставляя основу для вашего контейнера.
:::

### Конфигурация времени выполнения

| Команда | Действие |
| --- | --- |
| `CMD ["node", "server.js"]` | Настройка того, как запускается контейнер. |

```dockerfile
# Установить переменные окружения
ENV PYTHON_ENV=production
ENV PORT=8000
# Создать пользователя для безопасности
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Определить команду запуска
CMD ["python3", "app.py"]
# Или использовать ENTRYPOINT для фиксированных команд
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Установить проверку работоспособности
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Основные команды Compose: `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| Команда | Действие |
| --- | --- |
| `docker-compose up` | Запустить службы в режиме вывода в консоль |
| `docker-compose up -d` | Запустить службы в фоновом режиме |
| `docker-compose up --build` | Собрать и запустить службы |
| `docker-compose down` | Остановить и удалить службы |
| `docker-compose down -v` | Остановить и удалить с томами |

:::quiz docker-compose-1
Что делает `docker-compose up -d`?

- [ ] Останавливает все запущенные контейнеры
- [ ] Собирает образы без запуска контейнеров
- [ ] Показывает логи всех служб
- [x] Запускает все службы, определенные в docker-compose.yml, в фоновом режиме

Флаг `-d` запускает контейнеры в фоновом режиме. `docker-compose up` считывает файл docker-compose.yml и запускает все определенные службы, что упрощает управление многоконтейнерными приложениями.
:::

### Управление службами

| Команда | Действие |
| --- | --- |
| `docker-compose ps` | Список запущенных служб |
| `docker-compose logs service_name` | Просмотр логов службы |
| `docker-compose logs -f` | Следить за логами всех служб |
| `docker-compose restart service_name` | Перезапустить службу |

### Пример docker-compose.yml

| Команда | Действие |
| --- | --- |
| `docker compose config` | Пример конфигурации многосервисного приложения. |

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

## Сетевое взаимодействие и тома

### Сетевое взаимодействие контейнеров

| Команда | Действие |
| --- | --- |
| `docker network ls` | Список сетей |
| `docker network create mynetwork` | Создать пользовательскую сеть |
| `docker run --network mynetwork nginx` | Запустить контейнер в определенной сети |
| `docker network connect mynetwork container_name` | Подключить запущенный контейнер к сети |
| `docker network inspect mynetwork` | Проверить детали сети |

### Сопоставление портов

| Команда | Действие |
| --- | --- |
| `docker run -p 8080:80 nginx` | Сопоставление одного порта |
| `docker run -p 8080:80 -p 8443:443 nginx` | Сопоставление нескольких портов |
| `docker run -p 127.0.0.1:8080:80 nginx` | Сопоставление с определенным интерфейсом хоста |
| `docker run -P nginx` | Открыть все порты, определенные в образе |

:::quiz docker-port-1
В команде `docker run -p 8080:80 nginx`, что означают номера портов?

- [x] 8080 — это порт хоста, 80 — это порт контейнера
- [ ] 80 — это порт хоста, 8080 — это порт контейнера
- [ ] Оба порта — порты контейнера
- [ ] Оба порта — порты хоста

Формат: `-p host_port:container_port`. Порт 8080 на вашей хост-машине сопоставлен порту 80 внутри контейнера, что позволяет вам получить доступ к веб-серверу nginx, работающему в контейнере, через localhost:8080.
:::

### Тома данных: `docker volume`

<!-- quick: docker volume ls -->

| Команда | Действие |
| --- | --- |
| `docker volume create myvolume` | Создать именованный том |
| `docker volume ls` | Список всех томов |
| `docker volume inspect myvolume` | Проверить детали тома |
| `docker volume rm myvolume` | Удалить том |
| `docker volume prune` | Удалить неиспользуемые тома |

### Монтирование томов

| Команда | Действие |
| --- | --- |
| `docker run -v myvolume:/data nginx` | Смонтировать именованный том |
| `docker run -v /host/path:/container/path nginx` | Смонтировать директорию хоста (bind mount) |
| `docker run -v $(pwd):/app nginx` | Смонтировать текущую директорию |
| `docker run -v /host/path:/container/path:ro nginx` | Монтирование только для чтения |

## Инспекция и отладка контейнеров

### Детали контейнера: `docker inspect`

| Команда | Действие |
| --- | --- |
| `docker inspect container_name` | Проверить конфигурацию контейнера |
| `docker inspect --format='{{.Mounts}}' container_name` | Получить смонтированные тома |

```bash
# Проверить конфигурацию контейнера
docker inspect container_name
# Получить конкретную информацию с использованием формата
docker inspect --format='{{.State.Status}}'
container_name
# Получить IP-адрес
docker inspect --format='{{.NetworkSettings.IPAddress}}'
container_name
# Получить смонтированные тома
docker inspect --format='{{.Mounts}}' container_name
```

### Мониторинг ресурсов

<!-- quick: docker stats --no-stream -->

| Команда | Действие |
| --- | --- |
| `docker top container_name` | Показать запущенные процессы в контейнере |
| `docker stats` | Отобразить статистику использования ресурсов в реальном времени |
| `docker stats container_name` | Показать статистику для конкретного контейнера |
| `docker events` | Мониторинг событий в реальном времени |

### Операции с файлами: `docker cp`

| Команда | Действие |
| --- | --- |
| `docker cp container_name:/path/to/file ./` | Скопировать файл из контейнера на хост |
| `docker cp ./file container_name:/path/to/destination` | Скопировать файл с хоста в контейнер |
| `docker cp -a ./directory container_name:/path/` | Копировать с архивированием для сохранения разрешений |

```bash
# Скопировать файл из контейнера на хост
docker cp container_name:/path/to/file ./
# Скопировать файл с хоста в контейнер
docker cp ./file container_name:/path/to/destination
# Скопировать директорию
docker cp ./directory
container_name:/path/to/destination/
# Копировать с архивированием для сохранения разрешений
docker cp -a ./directory container_name:/path/
```

### Устранение неполадок

| Команда | Действие |
| --- | --- |
| `docker exec container_name ps aux` | Просмотреть процессы контейнера |
| `docker exec container_name ping google.com` | Проверить сетевое подключение |
| `docker exec container_name df -h` | Проверить использование диска |

```bash
# Проверить код выхода контейнера
docker inspect --format='{{.State.ExitCode}}'
container_name
# Просмотреть процессы контейнера
docker exec container_name ps aux
# Проверить сетевое подключение
docker exec container_name ping google.com
# Проверить использование диска
docker exec container_name df -h
```

## Реестр и аутентификация

### Операции с Docker Hub: `docker login` / `docker search`

| Команда | Действие |
| --- | --- |
| `docker login` | Войти в Docker Hub |
| `docker login registry.example.com` | Войти в конкретный реестр |
| `docker search nginx` | Поиск образов в Docker Hub |
| `docker search --filter stars=100 nginx` | Поиск с фильтром |

### Тегирование и публикация образов

| Команда | Действие |
| --- | --- |
| `docker push username/myapp:v1.0` | Выгрузить в Docker Hub |
| `docker push registry.example.com/myapp:latest` | Выгрузить в частный реестр |

```bash
# Пометить образ для реестра
docker tag myapp:latest username/myapp:v1.0
docker tag myapp:latest
registry.example.com/myapp:latest
# Выгрузить в Docker Hub
docker push username/myapp:v1.0
# Выгрузить в частный реестр
docker push registry.example.com/myapp:latest
```

### Частный реестр

| Команда | Действие |
| --- | --- |
| `docker pull registry.company.com/myapp:latest` | Загрузить из частного реестра |
| `docker run -d -p 5000:5000 --name registry registry:2` | Запустить локальный реестр |

```bash
# Загрузить из частного реестра
docker pull registry.company.com/myapp:latest
# Запустить локальный реестр
docker run -d -p 5000:5000 --name registry registry:2
# Выгрузить в локальный реестр
docker tag myapp localhost:5000/myapp
docker push localhost:5000/myapp
```

### Безопасность образов

| Команда | Действие |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Включить доверие к содержимому Docker |
| `docker push username/myapp:signed` | Подписать и выгрузить образ |
| `docker trust inspect username/myapp:signed` | Проверить подписи образов |
| `docker scan myapp:latest` | Сканировать образы на уязвимости |

## Очистка и обслуживание системы

### Очистка системы: `docker system prune`

| Команда | Действие |
| --- | --- |
| `docker system prune` | Удалить неиспользуемые контейнеры, сети, образы |
| `docker system prune -a --volumes` | Включить неиспользуемые тома в очистку |
| `docker system prune -a -f` | Удалить все (использовать с осторожностью) |
| `docker system df` | Показать использование дискового пространства |

### Целевая очистка

| Команда | Действие |
| --- | --- |
| `docker container prune` | Удалить остановленные контейнеры |
| `docker image prune -a` | Удалить неиспользуемые образы |
| `docker volume prune` | Удалить неиспользуемые тома |
| `docker network prune` | Удалить неиспользуемые сети |

### Массовые операции

| Команда | Действие |
| --- | --- |
| `docker stop $(docker ps -q)` | Остановить все запущенные контейнеры |
| `docker rm $(docker ps -aq)` | Удалить все контейнеры |
| `docker rmi $(docker images -q)` | Удалить все образы |
| `docker rmi $(docker images -f "dangling=true" -q)` | Удалить только висячие образы |

### Ограничение ресурсов

| Команда | Действие |
| --- | --- |
| `docker run --memory=512m nginx` | Ограничить использование памяти |
| `docker run --cpus="1.5" nginx` | Ограничить использование ЦП |
| `docker run --memory=1g --cpus="2.0" nginx` | Ограничить и ЦП, и память |
| `docker run --restart=always nginx` | Установить политику перезапуска |

## Конфигурация и настройки Docker

### Конфигурация демона

| Команда | Действие |
| --- | --- |
| `docker info` | Настройка демона Docker для производственного использования. |

```bash
# Отредактировать конфигурацию демона
sudo nano
/etc/docker/daemon.json
# Пример конфигурации:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Перезапустить службу Docker
sudo systemctl restart docker
```

### Переменные окружения

| Команда | Действие |
| --- | --- |
| `printenv DOCKER_HOST` | Настройка поведения клиента Docker с помощью переменных окружения. |

```bash
# Установить хост Docker
export
DOCKER_HOST=tcp://remote-docker:2376
# Включить проверку TLS
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/path/to/c
erts
# Установить реестр по умолчанию
export
DOCKER_REGISTRY=registry.co
mpany.com
# Вывод отладки
export DOCKER_BUILDKIT=1
```

### Настройка производительности

| Команда | Действие |
| --- | --- |
| `docker stats --no-stream` | Оптимизация Docker для лучшей производительности. |

```bash
# Включить экспериментальные функции
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Опции драйвера хранения
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Настройка логирования
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## Лучшие практики

### Рекомендации по безопасности

| Команда | Действие |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Поддержание безопасности контейнеров и их готовности к производству. |

```dockerfile
# Запуск от имени пользователя без прав root в Dockerfile
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Использовать конкретные теги образов, а не 'latest'
FROM node:16.20.0-alpine
# Использовать файловые системы только для чтения, когда это возможно
docker run --read-only nginx
```

### Оптимизация производительности

| Команда | Действие |
| --- | --- |
| `docker system df` | Оптимизация контейнеров для скорости и эффективности использования ресурсов. |

```dockerfile
# Использовать многоэтапную сборку для уменьшения размера образа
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

## Связанные ссылки

- [Шпаргалка по Kubernetes](./kubernetes.md)
- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по DevOps](./devops.md)
- [Шпаргалка по Ansible](./ansible.md)
- [Шпаргалка по Git](./git.md)
- [Шпаргалка по Red Hat Enterprise Linux](./rhel.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
