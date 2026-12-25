---
reference: commands
title: 'Hoja de Trucos de DevOps | LabEx'
description: 'Aprenda prácticas de DevOps con esta hoja de trucos completa. Referencia rápida para CI/CD, automatización, infraestructura como código, monitoreo, contenerización y flujos de trabajo modernos de entrega de software.'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# Hoja de Trucos de DevOps

> [Aprenda DevOps con Laboratorios Prácticos](https://labex.io/es/learn/devops)
>
> Aprenda prácticas de DevOps a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de DevOps que cubren operaciones esenciales, gestión de infraestructura, pipelines de CI/CD, contenerización, monitoreo y automatización. Aprenda a desplegar aplicaciones, gestionar infraestructura como código, automatizar flujos de trabajo e implementar prácticas modernas de DevOps para una entrega de software eficiente.

## Infraestructura como Código (IaC)

### Terraform: Aprovisionamiento de Infraestructura

<!-- quick: terraform validate -->

| Comando | Acción |
| --- | --- |
| `terraform init` | Inicializar Terraform |
| `terraform plan` | Planificar cambios de infraestructura |
| `terraform apply` | Aplicar cambios de infraestructura |
| `terraform destroy` | Destruir infraestructura |
| `terraform fmt` | Formatear archivos de configuración |
| `terraform validate` | Validar configuración |

:::quiz devops-terraform-1
¿Qué hace `terraform plan`?

- [ ] Aplica cambios de infraestructura inmediatamente
- [x] Muestra qué cambios se realizarán sin aplicarlos
- [ ] Destruye toda la infraestructura
- [ ] Inicializa Terraform

`terraform plan` crea un plan de ejecución que muestra lo que Terraform hará cuando ejecute `terraform apply`. Es una simulación (dry-run) que le ayuda a revisar los cambios antes de aplicarlos.
:::

### Ansible: Gestión de Configuración

<!-- quick: ansible --version -->

| Comando | Acción |
| --- | --- |
| `ansible-playbook site.yml` | Ejecutar playbook |
| `ansible-playbook -i inventory site.yml` | Ejecutar playbook en hosts específicos |
| `ansible-playbook --syntax-check site.yml` | Verificar sintaxis |
| `ansible-playbook -u ubuntu site.yml` | Ejecutar con usuario específico |

### CloudFormation: IaC Nativo de AWS

| Comando | Acción |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Crear stack |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Actualizar stack |
| `aws cloudformation delete-stack --stack-name mystack` | Eliminar stack |

## Gestión de Contenedores

### Docker: Contenerización

<!-- quick: docker compose config --services -->

| Comando | Acción |
| --- | --- |
| `docker build -t myapp:latest .` | Construir imagen |
| `docker run -d -p 8080:80 myapp:latest` | Ejecutar contenedor |
| `docker ps` | Listar contenedores en ejecución |
| `docker stop container_id` | Detener contenedor |
| `docker rm container_id` | Eliminar contenedor |

### Kubernetes: Orquestación de Contenedores

<!-- quick: kubectl config get-contexts -->

| Comando | Acción |
| --- | --- |
| `kubectl apply -f deployment.yml` | Aplicar configuración |
| `kubectl get pods` | Obtener pods |
| `kubectl scale deployment myapp --replicas=5` | Escalar despliegue |
| `kubectl logs pod_name` | Ver logs |
| `kubectl delete -f deployment.yml` | Eliminar recursos |

:::quiz devops-k8s-1
¿Qué hace `kubectl apply -f deployment.yml`?

- [x] Crea o actualiza los recursos definidos en el archivo YAML
- [ ] Elimina todos los recursos en el clúster
- [ ] Solo crea nuevos recursos
- [ ] Muestra lo que se crearía sin aplicar

`kubectl apply` es un comando declarativo que crea recursos si no existen o los actualiza si ya existen. Es idempotente, lo que significa que puede ejecutarlo varias veces de forma segura.
:::

### Helm: Gestor de Paquetes de Kubernetes

<!-- quick: helm list -->

| Comando | Acción |
| --- | --- |
| `helm install myrelease stable/nginx` | Instalar chart |
| `helm upgrade myrelease stable/nginx` | Actualizar release |
| `helm list` | Listar releases |
| `helm uninstall myrelease` | Desinstalar release |

## Gestión de Pipelines CI/CD

### Jenkins: Automatización de Construcción

| Comando | Acción |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | Configure y gestione pipelines de integración continua. |

```groovy
// Ejemplo de Jenkinsfile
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

### GitHub Actions: CI/CD en la Nube

| Comando | Acción |
| --- | --- |
| `runs-on: ubuntu-latest` | Automatice flujos de trabajo directamente desde repositorios de GitHub. |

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

### GitLab CI: DevOps Integrado

| Comando | Acción |
| --- | --- |
| `stages: [build, test, deploy]` | Utilice las capacidades de CI/CD integradas de GitLab para flujos de trabajo DevOps completos. |

```yaml
# .gitlab-ci.yml
stages:
  - build
  - test
  - deploy
build_job:
  stage: build
  script:
    - echo "Construyendo la aplicación"
test_job:
  stage: test
  script:
    - echo "Ejecutando pruebas"
```

## Control de Versiones y Colaboración

### Git: Sistema de Control de Versiones

<!-- quick: git status -sb -->

| Comando | Acción |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clonar repositorio |
| `git status` | Verificar estado |
| `git add .` | Añadir cambios |
| `git commit -m "Añadir característica"` | Confirmar cambios |
| `git push origin main` | Subir a remoto |
| `git pull origin main` | Bajar últimos cambios |

:::quiz devops-git-1
¿Cuál es la diferencia entre `git pull` y `git fetch`?

- [ ] No hay diferencia
- [ ] git pull sube cambios, git fetch baja cambios
- [ ] git pull funciona localmente, git fetch funciona remotamente
- [x] git fetch descarga cambios sin fusionar, git pull descarga y fusiona cambios

`git fetch` descarga cambios del repositorio remoto pero no los fusiona en su rama actual. `git pull` realiza ambas operaciones: obtiene y luego fusiona los cambios.
:::

### Gestión de Ramas

| Comando | Acción |
| --- | --- |
| `git checkout -b feature-branch` | Crear rama |
| `git merge feature-branch` | Fusionar rama |
| `git branch -a` | Listar ramas |
| `git checkout main` | Cambiar rama |
| `git branch -d feature-branch` | Eliminar rama |
| `git reset --hard HEAD~1` | Revertir al commit anterior |
| `git log --oneline` | Ver historial de commits |

### GitHub: Alojamiento y Colaboración de Código

| Comando | Acción |
| --- | --- |
| `gh pr list` | Aloje repositorios y gestione el desarrollo colaborativo. |

```bash
# Comandos de GitHub CLI
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "Nueva característica"
gh pr list
gh pr merge 123
gh issue create --title "Reporte de error"
gh release create v1.0.0
# Crear pull request
git push -u origin feature-branch
# Luego crear PR en GitHub/GitLab
```

### Revisión de Código y Calidad

| Comando | Acción |
| --- | --- |
| `gh pr diff` | Asegure la calidad del código a través de la revisión por pares y comprobaciones automatizadas. |

```bash
# Ejemplo de ganchos pre-commit
#!/bin/sh
# Ejecutar pruebas antes de confirmar
npm test
if [ $? -ne 0 ]; then
  echo "Las pruebas fallaron"
  exit 1
fi
```

## Monitoreo y Observabilidad

### Prometheus: Recolección de Métricas

| Comando | Acción |
| --- | --- |
| `rate(http_requests_total[5m])` | Monitoree métricas de sistema y aplicación con datos de series temporales. |

```promql
# Uso de CPU
cpu_usage_percent{instance="server1"}
# Uso de memoria
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# Tasa de solicitudes HTTP
rate(http_requests_total[5m])
# Ejemplo de reglas de alerta
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Panel de Visualización

| Comando | Acción |
| --- | --- |
| `grafana-server -v` | Cree paneles y visualizaciones para datos de monitoreo. |

```bash
# Crear panel
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Obtener panel
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### Pila ELK: Gestión de Logs

| Comando | Acción |
| --- | --- |
| `GET /_cluster/health` | Recopile, busque y analice datos de logs en toda la infraestructura. |

```json
# Consultas de Elasticsearch
# Buscar logs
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
# Configuración de Logstash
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

### Monitoreo del Rendimiento de Aplicaciones

Rastree el rendimiento de la aplicación y las métricas de experiencia del usuario.

```ruby
# Configuración del agente New Relic
# Añadir a la aplicación
require 'newrelic_rpm'
```

```python
# Métricas de Datadog
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Gestión de Plataformas en la Nube

### AWS CLI: Amazon Web Services

| Comando | Acción |
| --- | --- |
| `aws configure` | Configurar AWS CLI |
| `aws ec2 describe-instances` | Listar instancias EC2 |
| `aws s3 mb s3://my-bucket-name` | Crear bucket S3 |
| `aws ecs list-services --cluster my-cluster` | Listar servicios en ejecución |

```bash
# Configurar AWS CLI
aws configure
# Listar instancias EC2
aws ec2 describe-instances
# Crear bucket S3
aws s3 mb s3://my-bucket-name
# Desplegar función Lambda
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# Listar servicios en ejecución
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Comando | Acción |
| --- | --- |
| `az login` | Iniciar sesión en Azure |
| `az group create --name myResourceGroup --location eastus` | Crear grupo de recursos |
| `az webapp list` | Listar aplicaciones web |

```bash
# Iniciar sesión en Azure
az login
# Crear grupo de recursos
az group create --name myResourceGroup --location eastus
# Crear máquina virtual
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Listar aplicaciones web
az webapp list
```

### Google Cloud: GCP

| Comando | Acción |
| --- | --- |
| `gcloud auth login` | Autenticar con GCP |
| `gcloud config set project my-project-id` | Establecer proyecto |
| `gcloud app deploy` | Desplegar aplicación App Engine |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Crear instancia de Compute Engine |
| `gcloud container clusters create my-cluster --num-nodes=3` | Gestionar clúster de Kubernetes |

### Gestión Multi-Nube

| Comando | Acción |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | Crear bucket S3 de AWS |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | Crear bucket de almacenamiento de GCP |

```python
# Pulumi (IaC multi-nube)
import pulumi_aws as aws
import pulumi_gcp as gcp
# Crear bucket S3 de AWS
bucket = aws.s3.Bucket("my-bucket")
# Crear bucket de almacenamiento de GCP
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Gestión de Seguridad y Secretos

### HashiCorp Vault: Gestión de Secretos

| Comando | Acción |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Escribir un secreto |
| `vault kv get secret/myapp/config` | Leer un secreto |
| `vault kv delete secret/myapp/config` | Eliminar un secreto |
| `vault auth enable kubernetes` | Habilitar método de autenticación |
| `vault policy write myapp-policy myapp-policy.hcl` | Crear política |

### Escaneo de Seguridad: Trivy y SonarQube

| Comando | Acción |
| --- | --- |
| `trivy image nginx:latest` | Escaneo de contenedores con Trivy |
| `trivy fs /path/to/project` | Escanear sistema de archivos |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | Análisis de SonarQube |

### Gestión de Certificados SSL/TLS

| Comando | Acción |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt con Certbot |
| `certbot renew` | Renovar certificados |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Verificar caducidad del certificado |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Generar certificado autofirmado |

### Seguridad de Contenedores

| Comando | Acción |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Ejecutar contenedor como usuario no root |
| `docker scan myapp:latest` | Escanear imagen en busca de vulnerabilidades |

```bash
# Ejecutar contenedor como usuario no root
docker run --user 1000:1000 myapp
# Escanear imagen en busca de vulnerabilidades
docker scan myapp:latest
```

```dockerfile
# Usar imágenes distroless
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Optimización del Rendimiento

### Monitoreo del Rendimiento del Sistema

| Comando | Acción |
| --- | --- |
| `htop` | Uso de CPU y memoria |
| `df -h` | Uso de disco |
| `netstat -tulpn` | Conexiones de red |
| `ps aux \| grep process_name` | Monitoreo de procesos |
| `uptime` | Carga del sistema |
| `free -h` | Detalles de memoria |

### Ajuste del Rendimiento de Aplicaciones

| Comando | Acción |
| --- | --- |
| `jstat -gc -t PID 1s` | Monitoreo de rendimiento de JVM |
| `node --inspect app.js` | Rendimiento de Node.js |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Optimización de consultas de base de datos |
| `nginx -t && nginx -s reload` | Ajuste de rendimiento de Nginx |

### Pruebas de Carga y Benchmarking

| Comando | Acción |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP benchmarking |
| `artillery run load-test.yml` | Pruebas de carga con Artillery |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Autoscaler horizontal de pods de Kubernetes |

### Rendimiento de Bases de Datos

| Comando | Acción |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Monitoree y optimice el rendimiento y las consultas de la base de datos. |

```sql
# Rendimiento de MySQL
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# Monitoreo de PostgreSQL
SELECT * FROM pg_stat_activity;
```

```bash
# Monitoreo de Redis
redis-cli --latency
redis-cli info memory
```

## Instalación de Herramientas DevOps

### Gestores de Paquetes

| Comando | Acción |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Instalación de Entornos de Ejecución de Contenedores

| Comando | Acción |
| --- | --- |
| `docker info` | Configure Docker y herramientas de orquestación de contenedores. |

```bash
# Instalar Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Instalar Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Herramientas de Línea de Comandos de la Nube

| Comando | Acción |
| --- | --- |
| `curl -sL https://aka.ms/InstallAzureCLIDeb \| bash` | Azure CLI |
| `curl https://sdk.cloud.google.com \| bash` | SDK de Google Cloud |

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && ./aws/install
# Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | bash
# SDK de Google Cloud
curl https://sdk.cloud.google.com | bash
```

## Configuración del Entorno

### Gestión de Variables de Entorno

| Comando | Acción |
| --- | --- |
| `export $(cat .env \| xargs)` | Cargar variables de entorno |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Variables de entorno de Docker |
| `kubectl create configmap app-config --from-env-file=.env` | Configmap de Kubernetes |

```bash
# Ejemplo de archivo .env
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Cargar variables de entorno
export $(cat .env | xargs)
# Variables de entorno de Docker
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Configmap de Kubernetes
kubectl create configmap app-config --from-env-file=.env
```

### Descubrimiento de Servicios y Configuración

| Comando | Acción |
| --- | --- |
| `consul services register myservice.json` | Registro de servicio de Consul |
| `consul health service web` | Obtener salud del servicio |

```bash
# Registro de servicio de Consul
consul services register myservice.json
# Obtener salud del servicio
consul health service web
# Almacén de clave-valor de Etcd
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Configuración del Entorno de Desarrollo

| Comando | Acción |
| --- | --- |
| `docker compose up -d` | Configure entornos de desarrollo consistentes utilizando contenedores. |

```dockerfile
# Dockerfile de Desarrollo
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose para desarrollo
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

### Endurecimiento del Entorno de Producción

| Comando | Acción |
| --- | --- |
| `After=network.target` | Asegure y optimice los entornos de producción. |

```ini
# Configuración de servicio Systemd
[Unit]
Description=Mi Aplicación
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

## Automatización y Orquestación

### Automatización de Infraestructura con Ansible

| Comando | Acción |
| --- | --- |
| `terraform plan` | Automatice el aprovisionamiento de infraestructura y la gestión de configuración. |

```yaml
# Ejemplo de playbook de Ansible
---
- hosts: webservers
  become: yes
  tasks:
    - name: Instalar nginx
      apt:
        name: nginx
        state: present
    - name: Iniciar nginx
      service:
        name: nginx
        state: started
        enabled: yes
    - name: Desplegar aplicación
      copy:
        src: /local/app
        dest: /var/www/html
```

### Orquestación de Flujos de Trabajo

| Comando | Acción |
| --- | --- |
| `airflow dags list` | Orqueste flujos de trabajo complejos y pipelines de datos. |

```python
# Ejemplo de DAG de Apache Airflow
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

### Automatización Basada en Eventos

| Comando | Acción |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Active la automatización basada en eventos del sistema y webhooks. |

```bash
# Manejador de webhook de GitHub
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Webhook de alerta de Prometheus alertmanager
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### Integración ChatOps

| Comando | Acción |
| --- | --- |
| `/status` | Integre operaciones DevOps con plataformas de chat para automatización colaborativa. |

```bash
# Ejemplo de comando de bot de Slack
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Webhook de Microsoft Teams
curl -H "Content-Type: application/json" \
  -d '{"text": "Despliegue completado con éxito"}' \
  $TEAMS_WEBHOOK_URL
```

## Enlaces Relevantes

- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Hoja de Trucos de Shell](./shell.md)
- [Hoja de Trucos de Git](./git.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de Jenkins](./jenkins.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
