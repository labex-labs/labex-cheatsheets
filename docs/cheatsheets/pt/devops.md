---
reference: commands
title: 'Guia Rápido DevOps | LabEx'
description: 'Aprenda práticas DevOps com este guia rápido abrangente. Referência rápida para CI/CD, automação, infraestrutura como código, monitoramento, conteinerização e fluxos de trabalho modernos de entrega de software.'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# Folha de Dicas DevOps

> [Aprenda DevOps com Laboratórios Práticos](https://labex.io/pt/learn/devops)
>
> Aprenda práticas de DevOps através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de DevOps que cobrem operações essenciais, gerenciamento de infraestrutura, pipelines de CI/CD, conteinerização, monitoramento e automação. Aprenda a implantar aplicações, gerenciar infraestrutura como código, automatizar fluxos de trabalho e implementar práticas modernas de DevOps para entrega eficiente de software.

## Infraestrutura como Código (IaC)

### Terraform: Provisionamento de Infraestrutura

<!-- quick: terraform validate -->

| Comando | Ação |
| --- | --- |
| `terraform init` | Inicializar Terraform |
| `terraform plan` | Planejar mudanças na infraestrutura |
| `terraform apply` | Aplicar mudanças na infraestrutura |
| `terraform destroy` | Destruir infraestrutura |
| `terraform fmt` | Formatar arquivos de configuração |
| `terraform validate` | Validar configuração |

:::quiz devops-terraform-1
O que `terraform plan` faz?

- [ ] Aplica mudanças na infraestrutura imediatamente
- [x] Mostra quais mudanças serão feitas sem aplicá-las
- [ ] Destrói toda a infraestrutura
- [ ] Inicializa o Terraform

`terraform plan` cria um plano de execução mostrando o que o Terraform fará quando você executar `terraform apply`. É uma simulação (dry-run) que ajuda você a revisar as mudanças antes de aplicá-las.
:::

### Ansible: Gerenciamento de Configuração

<!-- quick: ansible --version -->

| Comando | Ação |
| --- | --- |
| `ansible-playbook site.yml` | Executar playbook |
| `ansible-playbook -i inventory site.yml` | Executar playbook em hosts específicos |
| `ansible-playbook --syntax-check site.yml` | Verificar sintaxe |
| `ansible-playbook -u ubuntu site.yml` | Executar com usuário específico |

### CloudFormation: IaC Nativo da AWS

| Comando | Ação |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Criar stack |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Atualizar stack |
| `aws cloudformation delete-stack --stack-name mystack` | Deletar stack |

## Gerenciamento de Contêineres

### Docker: Conteinerização

<!-- quick: docker compose config --services -->

| Comando | Ação |
| --- | --- |
| `docker build -t myapp:latest .` | Construir imagem |
| `docker run -d -p 8080:80 myapp:latest` | Executar contêiner |
| `docker ps` | Listar contêineres em execução |
| `docker stop container_id` | Parar contêiner |
| `docker rm container_id` | Remover contêiner |

### Kubernetes: Orquestração de Contêineres

<!-- quick: kubectl config get-contexts -->

| Comando | Ação |
| --- | --- |
| `kubectl apply -f deployment.yml` | Aplicar configuração |
| `kubectl get pods` | Obter pods |
| `kubectl scale deployment myapp --replicas=5` | Escalar deployment |
| `kubectl logs pod_name` | Visualizar logs |
| `kubectl delete -f deployment.yml` | Deletar recursos |

:::quiz devops-k8s-1
O que `kubectl apply -f deployment.yml` faz?

- [x] Cria ou atualiza recursos definidos no arquivo YAML
- [ ] Deleta todos os recursos no cluster
- [ ] Apenas cria novos recursos
- [ ] Mostra o que seria criado sem aplicar

`kubectl apply` é um comando declarativo que cria recursos se eles não existirem ou os atualiza se existirem. É idempotente, o que significa que você pode executá-lo várias vezes com segurança.
:::

### Helm: Gerenciador de Pacotes Kubernetes

<!-- quick: helm list -->

| Comando | Ação |
| --- | --- |
| `helm install myrelease stable/nginx` | Instalar chart |
| `helm upgrade myrelease stable/nginx` | Atualizar release |
| `helm list` | Listar releases |
| `helm uninstall myrelease` | Desinstalar release |

## Gerenciamento de Pipeline CI/CD

### Jenkins: Automação de Build

| Comando | Ação |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | Configure e gerencie pipelines de integração contínua. |

```groovy
// Exemplo de Jenkinsfile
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

### GitHub Actions: CI/CD em Nuvem

| Comando | Ação |
| --- | --- |
| `runs-on: ubuntu-latest` | Automatize fluxos de trabalho diretamente de repositórios GitHub. |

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

| Comando | Ação |
| --- | --- |
| `stages: [build, test, deploy]` | Use as capacidades de CI/CD integradas do GitLab para fluxos de trabalho DevOps completos. |

```yaml
# .gitlab-ci.yml
stages:
  - build
  - test
  - deploy
build_job:
  stage: build
  script:
    - echo "Construindo a aplicação"
test_job:
  stage: test
  script:
    - echo "Executando testes"
```

## Controle de Versão e Colaboração

### Git: Sistema de Controle de Versão

<!-- quick: git status -sb -->

| Comando | Ação |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clonar repositório |
| `git status` | Verificar status |
| `git add .` | Adicionar mudanças |
| `git commit -m "Adiciona funcionalidade"` | Comitar mudanças |
| `git push origin main` | Enviar para remoto |
| `git pull origin main` | Puxar últimas mudanças |

:::quiz devops-git-1
Qual é a diferença entre `git pull` e `git fetch`?

- [ ] Não há diferença
- [ ] git pull envia mudanças, git fetch puxa mudanças
- [ ] git pull funciona localmente, git fetch funciona remotamente
- [x] git fetch baixa mudanças sem mesclar, git pull baixa e mescla mudanças

`git fetch` baixa mudanças do repositório remoto, mas não as mescla no seu branch atual. `git pull` executa ambas as operações: ele busca e depois mescla as mudanças.
:::

### Gerenciamento de Branch

| Comando | Ação |
| --- | --- |
| `git checkout -b feature-branch` | Criar branch |
| `git merge feature-branch` | Mesclar branch |
| `git branch -a` | Listar branches |
| `git checkout main` | Mudar branch |
| `git branch -d feature-branch` | Deletar branch |
| `git reset --hard HEAD~1` | Resetar para commit anterior |
| `git log --oneline` | Visualizar histórico de commits |

### GitHub: Hospedagem de Código e Colaboração

| Comando | Ação |
| --- | --- |
| `gh pr list` | Hospede repositórios e gerencie o desenvolvimento colaborativo. |

```bash
# Comandos do GitHub CLI
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "Nova funcionalidade"
gh pr list
gh pr merge 123
gh issue create --title "Relatório de bug"
gh release create v1.0.0
# Criar pull request
git push -u origin feature-branch
# Então crie PR no GitHub/GitLab
```

### Revisão de Código e Qualidade

| Comando | Ação |
| --- | --- |
| `gh pr diff` | Garanta a qualidade do código através de revisão por pares e verificações automatizadas. |

```bash
# Exemplo de hooks pre-commit
#!/bin/sh
# Executar testes antes do commit
npm test
if [ $? -ne 0 ]; then
  echo "Testes falharam"
  exit 1
fi
```

## Monitoramento e Observabilidade

### Prometheus: Coleta de Métricas

| Comando | Ação |
| --- | --- |
| `rate(http_requests_total[5m])` | Monitore métricas de sistema e aplicação com dados de séries temporais. |

```promql
# Uso da CPU
cpu_usage_percent{instance="server1"}
# Uso de memória
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# Taxa de requisições HTTP
rate(http_requests_total[5m])
# Exemplo de regras de alerta
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Dashboard de Visualização

| Comando | Ação |
| --- | --- |
| `grafana-server -v` | Crie dashboards e visualizações para dados de monitoramento. |

```bash
# Criar dashboard
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Obter dashboard
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### ELK Stack: Gerenciamento de Logs

| Comando | Ação |
| --- | --- |
| `GET /_cluster/health` | Colete, pesquise e analise dados de log em toda a infraestrutura. |

```json
# Consultas Elasticsearch
# Pesquisar logs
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
# Configuração Logstash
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

### Monitoramento de Desempenho de Aplicações

Rastreie o desempenho da aplicação e métricas de experiência do usuário.

```ruby
# Configuração do agente New Relic
# Adicionar à aplicação
require 'newrelic_rpm'
```

```python
# Métricas Datadog
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Gerenciamento de Plataforma em Nuvem

### AWS CLI: Amazon Web Services

| Comando | Ação |
| --- | --- |
| `aws configure` | Configurar AWS CLI |
| `aws ec2 describe-instances` | Listar instâncias EC2 |
| `aws s3 mb s3://my-bucket-name` | Criar bucket S3 |
| `aws ecs list-services --cluster my-cluster` | Listar serviços em execução |

```bash
# Configurar AWS CLI
aws configure
# Listar instâncias EC2
aws ec2 describe-instances
# Criar bucket S3
aws s3 mb s3://my-bucket-name
# Implantar função Lambda
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# Listar serviços em execução
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Comando | Ação |
| --- | --- |
| `az login` | Fazer login no Azure |
| `az group create --name myResourceGroup --location eastus` | Criar grupo de recursos |
| `az webapp list` | Listar web apps |

```bash
# Fazer login no Azure
az login
# Criar grupo de recursos
az group create --name myResourceGroup --location eastus
# Criar máquina virtual
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Listar web apps
az webapp list
```

### Google Cloud: GCP

| Comando | Ação |
| --- | --- |
| `gcloud auth login` | Autenticar com GCP |
| `gcloud config set project my-project-id` | Definir projeto |
| `gcloud app deploy` | Implantar aplicação App Engine |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Criar instância Compute Engine |
| `gcloud container clusters create my-cluster --num-nodes=3` | Gerenciar cluster Kubernetes |

### Gerenciamento Multi-Cloud

| Comando | Ação |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | Criar bucket S3 AWS |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | Criar bucket de armazenamento GCP |

```python
# Pulumi (IaC multi-cloud)
import pulumi_aws as aws
import pulumi_gcp as gcp
# Criar bucket S3 AWS
bucket = aws.s3.Bucket("my-bucket")
# Criar bucket de armazenamento GCP
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Gerenciamento de Segurança e Segredos

### HashiCorp Vault: Gerenciamento de Segredos

| Comando | Ação |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Escrever um segredo |
| `vault kv get secret/myapp/config` | Ler um segredo |
| `vault kv delete secret/myapp/config` | Deletar um segredo |
| `vault auth enable kubernetes` | Habilitar método de autenticação |
| `vault policy write myapp-policy myapp-policy.hcl` | Criar política |

### Verificação de Segurança: Trivy & SonarQube

| Comando | Ação |
| --- | --- |
| `trivy image nginx:latest` | Verificação de contêiner Trivy |
| `trivy fs /path/to/project` | Verificar sistema de arquivos |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | Análise SonarQube |

### Gerenciamento de Certificados SSL/TLS

| Comando | Ação |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt com Certbot |
| `certbot renew` | Renovar certificados |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Verificar expiração do certificado |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Gerar certificado autoassinado |

### Segurança de Contêineres

| Comando | Ação |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Executar contêiner como usuário não-root |
| `docker scan myapp:latest` | Verificar imagem em busca de vulnerabilidades |

```bash
# Executar contêiner como usuário não-root
docker run --user 1000:1000 myapp
# Verificar imagem em busca de vulnerabilidades
docker scan myapp:latest
```

```dockerfile
# Usar imagens distroless
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Otimização de Desempenho

### Monitoramento de Desempenho do Sistema

| Comando | Ação |
| --- | --- |
| `htop` | Uso de CPU e memória |
| `df -h` | Uso de disco |
| `netstat -tulpn` | Conexões de rede |
| `ps aux \| grep process_name` | Monitoramento de processos |
| `uptime` | Carga do sistema |
| `free -h` | Detalhes da memória |

### Ajuste Fino de Desempenho de Aplicações

| Comando | Ação |
| --- | --- |
| `jstat -gc -t PID 1s` | Monitoramento de desempenho JVM |
| `node --inspect app.js` | Desempenho Node.js |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Otimização de consulta de banco de dados |
| `nginx -t && nginx -s reload` | Ajuste fino do Nginx |

### Teste de Carga e Benchmarking

| Comando | Ação |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP benchmarking |
| `artillery run load-test.yml` | Teste de carga Artillery |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Horizontal Pod Autoscaler do Kubernetes |

### Desempenho do Banco de Dados

| Comando | Ação |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Monitore e otimize o desempenho e as consultas do banco de dados. |

```sql
# Desempenho MySQL
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# Monitoramento PostgreSQL
SELECT * FROM pg_stat_activity;
```

```bash
# Monitoramento Redis
redis-cli --latency
redis-cli info memory
```

## Instalação de Ferramentas DevOps

### Gerenciadores de Pacotes

| Comando | Ação |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Instalação de Runtime de Contêiner

| Comando | Ação |
| --- | --- |
| `docker info` | Configure Docker e ferramentas de orquestração de contêineres. |

```bash
# Instalar Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Instalar Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Ferramentas de Linha de Comando da Nuvem

| Comando | Ação |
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

## Configuração de Ambiente

### Gerenciamento de Variáveis de Ambiente

| Comando | Ação |
| --- | --- |
| `export $(cat .env \| xargs)` | Carregar variáveis de ambiente |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Variáveis de ambiente Docker |
| `kubectl create configmap app-config --from-env-file=.env` | Configmap do Kubernetes |

```bash
# Exemplo de arquivo .env
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Carregar variáveis de ambiente
export $(cat .env | xargs)
# Variáveis de ambiente Docker
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Configmap do Kubernetes
kubectl create configmap app-config --from-env-file=.env
```

### Descoberta de Serviço e Configuração

| Comando | Ação |
| --- | --- |
| `consul services register myservice.json` | Registro de serviço Consul |
| `consul health service web` | Obter saúde do serviço |

```bash
# Registro de serviço Consul
consul services register myservice.json
# Obter saúde do serviço
consul health service web
# Armazenamento chave-valor Etcd
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Configuração de Ambiente de Desenvolvimento

| Comando | Ação |
| --- | --- |
| `docker compose up -d` | Configure ambientes de desenvolvimento consistentes usando contêineres. |

```dockerfile
# Dockerfile de Desenvolvimento
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose para desenvolvimento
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

### Endurecimento do Ambiente de Produção

| Comando | Ação |
| --- | --- |
| `After=network.target` | Proteja e otimize ambientes de produção. |

```ini
# Configuração de serviço Systemd
[Unit]
Description=Minha Aplicação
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

## Automação e Orquestração

### Automação de Infraestrutura com Ansible

| Comando | Ação |
| --- | --- |
| `terraform plan` | Automatize o provisionamento de infraestrutura e o gerenciamento de configuração. |

```yaml
# Exemplo de playbook Ansible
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
    - name: Implantar aplicação
      copy:
        src: /local/app
        dest: /var/www/html
```

### Orquestração de Fluxo de Trabalho

| Comando | Ação |
| --- | --- |
| `airflow dags list` | Orquestre fluxos de trabalho complexos e pipelines de dados. |

```python
# Exemplo de DAG Apache Airflow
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

### Automação Orientada a Eventos

| Comando | Ação |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Acione a automação com base em eventos do sistema e webhooks. |

```bash
# Manipulador de webhook do GitHub
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Webhook de alerta Prometheus
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### Integração ChatOps

| Comando | Ação |
| --- | --- |
| `/status` | Integre operações DevOps com plataformas de chat para automação colaborativa. |

```bash
# Exemplo de comando de bot Slack
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Webhook do Microsoft Teams
curl -H "Content-Type: application/json" \
  -d '{"text": "Implantação concluída com sucesso"}' \
  $TEAMS_WEBHOOK_URL
```

## Links Relevantes

- [Guia rápido de comandos do Linux](https://linux-commands.labex.io/pt)
- [Folha de Dicas Shell](./shell.md)
- [Folha de Dicas Git](./git.md)
- [Folha de Dicas Docker](./docker.md)
- [Folha de Dicas Kubernetes](./kubernetes.md)
- [Folha de Dicas Ansible](./ansible.md)
- [Folha de Dicas Jenkins](./jenkins.md)
- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
