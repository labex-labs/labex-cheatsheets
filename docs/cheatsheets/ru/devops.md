---
reference: commands
title: 'Шпаргалка по DevOps | LabEx'
description: 'Изучите практики DevOps с помощью этой комплексной шпаргалки. Краткий справочник по CI/CD, автоматизации, инфраструктуре как коду, мониторингу, контейнеризации и современным рабочим процессам доставки ПО.'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# DevOps Шпаргалка

> [Изучите DevOps с практическими лабораториями](https://labex.io/ru/learn/devops)
>
> Изучите практики DevOps с помощью практических лабораторий и сценариев реального мира. LabEx предлагает комплексные курсы по DevOps, охватывающие основные операции, управление инфраструктурой, конвейеры CI/CD, контейнеризацию, мониторинг и автоматизацию. Научитесь развертывать приложения, управлять инфраструктурой как кодом, автоматизировать рабочие процессы и внедрять современные практики DevOps для эффективной поставки программного обеспечения.

## Infrastructure as Code (IaC)

### Terraform: Provisioning Инфраструктуры

<!-- quick: terraform validate -->

| Команда | Действие |
| --- | --- |
| `terraform init` | Инициализация Terraform |
| `terraform plan` | Планирование изменений инфраструктуры |
| `terraform apply` | Применение изменений инфраструктуры |
| `terraform destroy` | Уничтожение инфраструктуры |
| `terraform fmt` | Форматирование файлов конфигурации |
| `terraform validate` | Проверка конфигурации |

:::quiz devops-terraform-1
Что делает команда `terraform plan`?

- [ ] Немедленно применяет изменения инфраструктуры
- [x] Показывает, какие изменения будут внесены, без их применения
- [ ] Уничтожает всю инфраструктуру
- [ ] Инициализирует Terraform

`terraform plan` создает план выполнения, показывающий, что Terraform сделает при запуске `terraform apply`. Это пробный запуск, который помогает просмотреть изменения перед их применением.
:::

### Ansible: Управление Конфигурацией

<!-- quick: ansible --version -->

| Команда | Действие |
| --- | --- |
| `ansible-playbook site.yml` | Запуск плейбука |
| `ansible-playbook -i inventory site.yml` | Запуск плейбука на определенных хостах |
| `ansible-playbook --syntax-check site.yml` | Проверка синтаксиса |
| `ansible-playbook -u ubuntu site.yml` | Запуск с указанием пользователя |

### CloudFormation: Собственный IaC для AWS

| Команда | Действие |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Создание стека |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Обновление стека |
| `aws cloudformation delete-stack --stack-name mystack` | Удаление стека |

## Управление Контейнерами

### Docker: Контейнеризация

<!-- quick: docker compose config --services -->

| Команда | Действие |
| --- | --- |
| `docker build -t myapp:latest .` | Сборка образа |
| `docker run -d -p 8080:80 myapp:latest` | Запуск контейнера |
| `docker ps` | Список запущенных контейнеров |
| `docker stop container_id` | Остановка контейнера |
| `docker rm container_id` | Удаление контейнера |

### Kubernetes: Оркестрация Контейнеров

<!-- quick: kubectl config get-contexts -->

| Команда | Действие |
| --- | --- |
| `kubectl apply -f deployment.yml` | Применение конфигурации |
| `kubectl get pods` | Получение подов |
| `kubectl scale deployment myapp --replicas=5` | Масштабирование развертывания |
| `kubectl logs pod_name` | Просмотр логов |
| `kubectl delete -f deployment.yml` | Удаление ресурсов |

:::quiz devops-k8s-1
Что делает команда `kubectl apply -f deployment.yml`?

- [x] Создает или обновляет ресурсы, определенные в YAML-файле
- [ ] Удаляет все ресурсы в кластере
- [ ] Создает только новые ресурсы
- [ ] Показывает, что будет создано, без применения

`kubectl apply` — это декларативная команда, которая создает ресурсы, если они не существуют, или обновляет их, если существуют. Она идемпотентна, то есть ее можно безопасно запускать несколько раз.
:::

### Helm: Менеджер Пакетов Kubernetes

<!-- quick: helm list -->

| Команда | Действие |
| --- | --- |
| `helm install myrelease stable/nginx` | Установка чарта |
| `helm upgrade myrelease stable/nginx` | Обновление релиза |
| `helm list` | Список релизов |
| `helm uninstall myrelease` | Удаление релиза |

## Управление CI/CD Конвейерами

### Jenkins: Автоматизация Сборки

| Команда | Действие |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | Настройка и управление конвейерами непрерывной интеграции. |

```groovy
// Пример Jenkinsfile
pipeline {
    agent any
    stages {
        stage('Build') {
            steps {
                sh 'mvn clean compile'
            }
        }
        stage('Test') {
            steps {
                sh 'mvn test'
            }
        }
        stage('Deploy') {
            steps {
                sh './deploy.sh'
            }
        }
    }
}
```

### GitHub Actions: Облачный CI/CD

| Команда | Действие |
| --- | --- |
| `runs-on: ubuntu-latest` | Автоматизация рабочих процессов непосредственно из репозиториев GitHub. |

```yaml
# .github/workflows/ci.yml
name: CI
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Setup Node
        uses: actions/setup-node@v2
        with:
          node-version: '14'
      - run: npm install
      - run: npm test
```

### GitLab CI: Интегрированный DevOps

| Команда | Действие |
| --- | --- |
| `stages: [build, test, deploy]` | Использование встроенных возможностей CI/CD GitLab для полных рабочих процессов DevOps. |

```yaml
# .gitlab-ci.yml
stages:
  - build
  - test
  - deploy
build_job:
  stage: build
  script:
    - echo "Building the app"
test_job:
  stage: test
  script:
    - echo "Running tests"
```

## Контроль Версий и Сотрудничество

### Git: Система Контроля Версий

<!-- quick: git status -sb -->

| Команда | Действие |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Клонирование репозитория |
| `git status` | Проверка статуса |
| `git add .` | Добавление изменений |
| `git commit -m "Add feature"` | Фиксация изменений |
| `git push origin main` | Отправка на удаленный репозиторий |
| `git pull origin main` | Получение последних изменений |

:::quiz devops-git-1
В чем разница между `git pull` и `git fetch`?

- [ ] Разницы нет
- [ ] git pull отправляет изменения, git fetch получает изменения
- [ ] git pull работает локально, git fetch работает удаленно
- [x] git fetch загружает изменения без слияния, git pull загружает и сливает изменения

`git fetch` загружает изменения из удаленного репозитория, но не сливает их в вашу текущую ветку. `git pull` выполняет обе операции: он получает, а затем сливает изменения.
:::

### Управление Ветками

| Команда | Действие |
| --- | --- |
| `git checkout -b feature-branch` | Создание ветки |
| `git merge feature-branch` | Слияние ветки |
| `git branch -a` | Список веток |
| `git checkout main` | Переключение ветки |
| `git branch -d feature-branch` | Удаление ветки |
| `git reset --hard HEAD~1` | Сброс к предыдущему коммиту |
| `git log --oneline` | Просмотр истории коммитов |

### GitHub: Хостинг Кода и Сотрудничество

| Команда | Действие |
| --- | --- |
| `gh pr list` | Размещение репозиториев и управление совместной разработкой. |

```bash
# Команды GitHub CLI
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# Создание pull request
git push -u origin feature-branch
# Затем создание PR на GitHub/GitLab
```

### Code Review и Качество Кода

| Команда | Действие |
| --- | --- |
| `gh pr diff` | Обеспечение качества кода посредством взаимного обзора и автоматизированных проверок. |

```bash
# Пример pre-commit хуков
#!/bin/sh
# Запуск тестов перед коммитом
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## Мониторинг и Наблюдаемость

### Prometheus: Сбор Метрик

| Команда | Действие |
| --- | --- |
| `rate(http_requests_total[5m])` | Мониторинг метрик системы и приложений с помощью данных временных рядов. |

```promql
# Использование ЦП
cpu_usage_percent{instance="server1"}
# Использование памяти
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# Частота HTTP-запросов
rate(http_requests_total[5m])
# Пример правил оповещения
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Панели Визуализации

| Команда | Действие |
| --- | --- |
| `grafana-server -v` | Создание панелей и визуализаций для данных мониторинга. |

```bash
# Создание панели
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Получение панели
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### Стек ELK: Управление Логами

| Команда | Действие |
| --- | --- |
| `GET /_cluster/health` | Сбор, поиск и анализ данных логов в инфраструктуре. |

```json
# Запросы Elasticsearch
# Поиск логов
GET /logs/_search
{
  "query": {
    "match": {
      "message": "error"
    }
  }
}
```

```ruby
# Конфигурация Logstash
input {
  file {
    path => "/var/log/app.log"
  }
}
filter {
  grok {
    match => { "message" => "%{TIMESTAMP_ISO8601:timestamp}" }
  }
}
output {
  elasticsearch {
    hosts => ["localhost:9200"]
  }
}
```

### Мониторинг Производительности Приложений

Отслеживание производительности приложений и метрик пользовательского опыта.

```ruby
# Настройка агента New Relic
# Добавить в приложение
require 'newrelic_rpm'
```

```python
# Метрики Datadog
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Управление Облачными Платформами

### AWS CLI: Amazon Web Services

| Команда | Действие |
| --- | --- |
| `aws configure` | Настройка AWS CLI |
| `aws ec2 describe-instances` | Список инстансов EC2 |
| `aws s3 mb s3://my-bucket-name` | Создание бакета S3 |
| `aws ecs list-services --cluster my-cluster` | Список запущенных сервисов |

```bash
# Настройка AWS CLI
aws configure
# Список инстансов EC2
aws ec2 describe-instances
# Создание бакета S3
aws s3 mb s3://my-bucket-name
# Развертывание функции Lambda
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# Список запущенных сервисов
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Команда | Действие |
| --- | --- |
| `az login` | Вход в Azure |
| `az group create --name myResourceGroup --location eastus` | Создание группы ресурсов |
| `az webapp list` | Список веб-приложений |

```bash
# Вход в Azure
az login
# Создание группы ресурсов
az group create --name myResourceGroup --location eastus
# Создание виртуальной машины
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Список веб-приложений
az webapp list
```

### Google Cloud: GCP

| Команда | Действие |
| --- | --- |
| `gcloud auth login` | Аутентификация в GCP |
| `gcloud config set project my-project-id` | Установка проекта |
| `gcloud app deploy` | Развертывание приложения App Engine |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Создание инстанса Compute Engine |
| `gcloud container clusters create my-cluster --num-nodes=3` | Управление кластером Kubernetes |

### Мультиоблачное Управление

| Команда | Действие |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | Создание бакета AWS S3 |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | Создание бакета GCP storage |

```python
# Pulumi (мультиоблачный IaC)
import pulumi_aws as aws
import pulumi_gcp as gcp
# Создание бакета AWS S3
bucket = aws.s3.Bucket("my-bucket")
# Создание бакета GCP storage
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Управление Безопасностью и Секретами

### HashiCorp Vault: Управление Секретами

| Команда | Действие |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Запись секрета |
| `vault kv get secret/myapp/config` | Чтение секрета |
| `vault kv delete secret/myapp/config` | Удаление секрета |
| `vault auth enable kubernetes` | Включение метода аутентификации |
| `vault policy write myapp-policy myapp-policy.hcl` | Создание политики |

### Сканирование Безопасности: Trivy & SonarQube

| Команда | Действие |
| --- | --- |
| `trivy image nginx:latest` | Сканирование контейнера Trivy |
| `trivy fs /path/to/project` | Сканирование файловой системы |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | Анализ SonarQube |

### Управление SSL/TLS Сертификатами

| Команда | Действие |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt с Certbot |
| `certbot renew` | Продление сертификатов |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Проверка срока действия сертификата |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Генерация самоподписанного сертификата |

### Безопасность Контейнеров

| Команда | Действие |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Запуск контейнера от имени непривилегированного пользователя |
| `docker scan myapp:latest` | Сканирование образа на уязвимости |

```bash
# Запуск контейнера от имени непривилегированного пользователя
docker run --user 1000:1000 myapp
# Сканирование образа на уязвимости
docker scan myapp:latest
```

```dockerfile
# Использование образов distroless
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Оптимизация Производительности

### Мониторинг Производительности Системы

| Команда | Действие |
| --- | --- |
| `htop` | Использование ЦП и памяти |
| `df -h` | Использование диска |
| `netstat -tulpn` | Сетевые подключения |
| `ps aux \| grep process_name` | Мониторинг процессов |
| `uptime` | Нагрузка системы |
| `free -h` | Детали памяти |

### Настройка Производительности Приложений

| Команда | Действие |
| --- | --- |
| `jstat -gc -t PID 1s` | Мониторинг производительности JVM |
| `node --inspect app.js` | Производительность Node.js |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Оптимизация запросов к базе данных |
| `nginx -t && nginx -s reload` | Настройка Nginx |

### Тестирование Нагрузки и Бенчмаркинг

| Команда | Действие |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP benchmarking |
| `artillery run load-test.yml` | Artillery load testing |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Kubernetes horizontal pod autoscaler |

### Производительность Базы Данных

| Команда | Действие |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Мониторинг и оптимизация производительности и запросов базы данных. |

```sql
# Производительность MySQL
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# Мониторинг PostgreSQL
SELECT * FROM pg_stat_activity;
```

```bash
# Мониторинг Redis
redis-cli --latency
redis-cli info memory
```

## Установка Инструментов

### Менеджеры Пакетов

| Команда | Действие |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Установка Среды Выполнения Контейнеров

| Команда | Действие |
| --- | --- |
| `docker info` | Настройка Docker и инструментов оркестрации контейнеров. |

```bash
# Установка Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Установка Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Инструменты Командной Строки Облачных Платформ

| Команда | Действие |
| --- | --- |
| `curl -sL https://aka.ms/InstallAzureCLIDeb \| bash` | Azure CLI |
| `curl https://sdk.cloud.google.com \| bash` | Google Cloud SDK |

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && ./aws/install
# Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | bash
# Google Cloud SDK
curl https://sdk.cloud.google.com | bash
```

## Конфигурация Окружения

### Управление Переменными Окружения

| Команда | Действие |
| --- | --- |
| `export $(cat .env \| xargs)` | Загрузка переменных окружения |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Переменные окружения Docker |
| `kubectl create configmap app-config --from-env-file=.env` | Kubernetes configmap |

```bash
# Пример файла .env
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Загрузка переменных окружения
export $(cat .env | xargs)
# Переменные окружения Docker
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Kubernetes configmap
kubectl create configmap app-config --from-env-file=.env
```

### Обнаружение Сервисов и Конфигурация

| Команда | Действие |
| --- | --- |
| `consul services register myservice.json` | Регистрация сервиса Consul |
| `consul health service web` | Проверка здоровья сервиса |

```bash
# Регистрация сервиса Consul
consul services register myservice.json
# Проверка здоровья сервиса
consul health service web
# Хранилище ключ-значение Etcd
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Настройка Среды Разработки

| Команда | Действие |
| --- | --- |
| `docker compose up -d` | Настройка согласованных сред разработки с использованием контейнеров. |

```dockerfile
# Dockerfile для разработки
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose для разработки
version: '3.8'
services:
  app:
    build: .
    ports:
      - '3000:3000'
    volumes:
      - .:/app
      - /app/node_modules
  database:
    image: postgres:13
    environment:
      POSTGRES_DB: myapp
```

### Укрепление Производственной Среды

| Команда | Действие |
| --- | --- |
| `After=network.target` | Защита и оптимизация производственных сред. |

```ini
# Конфигурация сервиса Systemd
[Unit]
Description=My Application
After=network.target
[Service]
Type=simple
User=myapp
WorkingDirectory=/opt/myapp
ExecStart=/opt/myapp/bin/start
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
```

## Автоматизация и Оркестрация

### Автоматизация Инфраструктуры с Ansible

| Команда | Действие |
| --- | --- |
| `terraform plan` | Автоматизация предоставления инфраструктуры и управления конфигурацией. |

```yaml
# Пример плейбука Ansible
---
- hosts: webservers
  become: yes
  tasks:
    - name: Install nginx
      apt:
        name: nginx
        state: present
    - name: Start nginx
      service:
        name: nginx
        state: started
        enabled: yes
    - name: Deploy application
      copy:
        src: /local/app
        dest: /var/www/html
```

### Оркестрация Рабочих Процессов

| Команда | Действие |
| --- | --- |
| `airflow dags list` | Оркестрация сложных рабочих процессов и конвейеров данных. |

```python
# Пример DAG Apache Airflow
from airflow import DAG
from airflow.operators.bash_operator import BashOperator
from datetime import datetime

dag = DAG('data_pipeline',
          start_date=datetime(2023, 1, 1),
          schedule_interval='@daily')

extract = BashOperator(task_id='extract_data',
                       bash_command='extract.sh',
                       dag=dag)
transform = BashOperator(task_id='transform_data',
                         bash_command='transform.sh',
                         dag=dag)
extract >> transform
```

### Автоматизация на Основе Событий

| Команда | Действие |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Запуск автоматизации на основе системных событий и вебхуков. |

```bash
# Обработчик вебхука GitHub
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Вебхук Prometheus alertmanager
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### Интеграция ChatOps

| Команда | Действие |
| --- | --- |
| `/status` | Интеграция операций DevOps с платформами чата для совместной автоматизации. |

```bash
# Пример команды бота Slack
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Вебхук Microsoft Teams
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## Соответствующие Ссылки

- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Шпаргалка по Shell](./shell.md)
- [Шпаргалка по Git](./git.md)
- [Шпаргалка по Docker](./docker.md)
- [Шпаргалка по Kubernetes](./kubernetes.md)
- [Шпаргалка по Ansible](./ansible.md)
- [Шпаргалка по Jenkins](./jenkins.md)
- [Шпаргалка по Python](https://labex.io/pythoncheatsheet/ru)
