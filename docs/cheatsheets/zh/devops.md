---
reference: commands
title: 'DevOps 速查表 | LabEx'
description: '部署前检查 Terraform 配置、列出 Docker Compose 服务，确认 Kubernetes 上下文和 Helm 发布记录。'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# DevOps 速查表

> [通过实战实验学习 DevOps](https://labex.io/zh/learn/devops)
>
> 通过实战实验和真实场景学习 DevOps 实践。LabEx 提供全面的 DevOps 课程，涵盖基本操作、基础设施管理、CI/CD 流水线、容器化、监控和自动化。学习部署应用程序、管理基础设施即代码、自动化工作流程以及实施现代 DevOps 实践以实现高效的软件交付。

## 基础设施即代码 (IaC)

### Terraform: 基础设施配置

<!-- quick: terraform validate -->

| 命令 | 操作 |
| --- | --- |
| `terraform init` | 初始化 Terraform |
| `terraform plan` | 规划基础设施变更 |
| `terraform apply` | 应用基础设施变更 |
| `terraform destroy` | 销毁基础设施 |
| `terraform fmt` | 格式化配置文件 |
| `terraform validate` | 验证配置 |

:::quiz devops-terraform-1
`terraform plan` 的作用是什么？

- [ ] 立即应用基础设施变更
- [x] 显示将要进行的变更，但不应用它们
- [ ] 销毁所有基础设施
- [ ] 初始化 Terraform

`terraform plan` 创建一个执行计划，显示运行 `terraform apply` 时 Terraform 将要执行的操作。这是一个预演，可帮助您在应用之前审查变更。
:::

### Ansible: 配置管理

<!-- quick: ansible --version -->

| 命令 | 操作 |
| --- | --- |
| `ansible-playbook site.yml` | 运行 playbook |
| `ansible-playbook -i inventory site.yml` | 在特定主机上运行 playbook |
| `ansible-playbook --syntax-check site.yml` | 检查语法 |
| `ansible-playbook -u ubuntu site.yml` | 使用特定用户运行 |

### CloudFormation: AWS 原生 IaC

| 命令 | 操作 |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | 创建堆栈 |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | 更新堆栈 |
| `aws cloudformation delete-stack --stack-name mystack` | 删除堆栈 |

## 容器管理

### Docker: 容器化

<!-- quick: docker compose config --services -->

| 命令 | 操作 |
| --- | --- |
| `docker build -t myapp:latest .` | 构建镜像 |
| `docker run -d -p 8080:80 myapp:latest` | 运行容器 |
| `docker ps` | 列出正在运行的容器 |
| `docker stop container_id` | 停止容器 |
| `docker rm container_id` | 删除容器 |

### Kubernetes: 容器编排

<!-- quick: kubectl config get-contexts -->

| 命令 | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yml` | 应用配置 |
| `kubectl get pods` | 获取 Pod |
| `kubectl scale deployment myapp --replicas=5` | 扩展部署 |
| `kubectl logs pod_name` | 查看日志 |
| `kubectl delete -f deployment.yml` | 删除资源 |

:::quiz devops-k8s-1
`kubectl apply -f deployment.yml` 的作用是什么？

- [x] 创建或更新 YAML 文件中定义的资源
- [ ] 删除集群中的所有资源
- [ ] 只创建新资源
- [ ] 显示将要创建的内容，但不应用

`kubectl apply` 是一个声明式命令，如果资源不存在则创建它们，如果存在则更新它们。它是幂等的，意味着可以安全地多次运行。
:::

### Helm: Kubernetes 包管理器

<!-- quick: helm list -->

| 命令 | 操作 |
| --- | --- |
| `helm install myrelease stable/nginx` | 安装 Chart |
| `helm upgrade myrelease stable/nginx` | 升级发布 |
| `helm list` | 列出发布 |
| `helm uninstall myrelease` | 卸载发布 |

## CI/CD 流水线管理

### Jenkins: 构建自动化

| 命令 | 操作 |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | 设置和管理持续集成流水线。 |

```groovy
// Jenkinsfile 示例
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

### GitHub Actions: 云 CI/CD

| 命令 | 操作 |
| --- | --- |
| `runs-on: ubuntu-latest` | 直接从 GitHub 仓库自动化工作流程。 |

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

### GitLab CI: 集成 DevOps

| 命令 | 操作 |
| --- | --- |
| `stages: [build, test, deploy]` | 使用 GitLab 内置的 CI/CD 功能实现完整的 DevOps 工作流程。 |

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

## 版本控制与协作

### Git: 版本控制系统

<!-- quick: git status -sb -->

| 命令 | 操作 |
| --- | --- |
| `git clone https://github.com/user/repo.git` | 克隆仓库 |
| `git status` | 检查状态 |
| `git add .` | 添加变更 |
| `git commit -m "Add feature"` | 提交变更 |
| `git push origin main` | 推送到远程 |
| `git pull origin main` | 拉取最新变更 |

:::quiz devops-git-1
`git pull` 和 `git fetch` 有什么区别？

- [ ] 没有区别
- [ ] git pull 推送变更，git fetch 拉取变更
- [ ] git pull 在本地工作，git fetch 在远程工作
- [x] git fetch 下载变更但不合并，git pull 下载并合并变更

`git fetch` 从远程仓库下载变更，但不会将它们合并到您当前的分支中。`git pull` 执行这两个操作：它会获取并随后合并变更。
:::

### 分支管理

| 命令 | 操作 |
| --- | --- |
| `git checkout -b feature-branch` | 创建分支 |
| `git merge feature-branch` | 合并分支 |
| `git branch -a` | 列出分支 |
| `git checkout main` | 切换分支 |
| `git branch -d feature-branch` | 删除分支 |
| `git reset --hard HEAD~1` | 重置到上一个提交 |
| `git log --oneline` | 查看提交历史 |

### GitHub: 代码托管与协作

| 命令 | 操作 |
| --- | --- |
| `gh pr list` | 托管仓库并管理协作开发。 |

```bash
# GitHub CLI 命令
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# 创建拉取请求
git push -u origin feature-branch
# 然后在 GitHub/GitLab 上创建 PR
```

### 代码审查与质量

| 命令 | 操作 |
| --- | --- |
| `gh pr diff` | 通过同行评审和自动化检查确保代码质量。 |

```bash
# Pre-commit hooks 示例
#!/bin/sh
# 提交前运行测试
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## 监控与可观测性

### Prometheus: 指标收集

| 命令 | 操作 |
| --- | --- |
| `rate(http_requests_total[5m])` | 使用时间序列数据监控系统和应用程序指标。 |

```promql
# CPU 使用率
cpu_usage_percent{instance="server1"}
# 内存使用率
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# HTTP 请求速率
rate(http_requests_total[5m])
# 告警规则示例
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: 可视化仪表板

| 命令 | 操作 |
| --- | --- |
| `grafana-server -v` | 为监控数据创建仪表板和可视化。 |

```bash
# 创建仪表板
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# 获取仪表板
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### ELK Stack: 日志管理

| 命令 | 操作 |
| --- | --- |
| `GET /_cluster/health` | 收集、搜索和分析跨基础设施的日志数据。 |

```json
# Elasticsearch 查询
# 搜索日志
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
# Logstash 配置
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

### 应用程序性能监控

跟踪应用程序性能和用户体验指标。

```ruby
# New Relic 代理设置
# 添加到应用程序
require 'newrelic_rpm'
```

```python
# Datadog 指标
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## 云平台管理

### AWS CLI: 亚马逊网络服务

| 命令 | 操作 |
| --- | --- |
| `aws configure` | 配置 AWS CLI |
| `aws ec2 describe-instances` | 列出 EC2 实例 |
| `aws s3 mb s3://my-bucket-name` | 创建 S3 存储桶 |
| `aws ecs list-services --cluster my-cluster` | 列出正在运行的服务 |

```bash
# 配置 AWS CLI
aws configure
# 列出 EC2 实例
aws ec2 describe-instances
# 创建 S3 存储桶
aws s3 mb s3://my-bucket-name
# 部署 Lambda 函数
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# 列出正在运行的服务
aws ecs list-services --cluster my-cluster
```

### Azure CLI: 微软 Azure

| 命令 | 操作 |
| --- | --- |
| `az login` | 登录 Azure |
| `az group create --name myResourceGroup --location eastus` | 创建资源组 |
| `az webapp list` | 列出 Web 应用 |

```bash
# 登录 Azure
az login
# 创建资源组
az group create --name myResourceGroup --location eastus
# 创建虚拟机
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# 列出 Web 应用
az webapp list
```

### Google Cloud: GCP

| 命令 | 操作 |
| --- | --- |
| `gcloud auth login` | 使用 GCP 进行身份验证 |
| `gcloud config set project my-project-id` | 设置项目 |
| `gcloud app deploy` | 部署 App Engine 应用程序 |
| `gcloud compute instances create my-instance --zone=us-central1-a` | 创建 Compute Engine 实例 |
| `gcloud container clusters create my-cluster --num-nodes=3` | 管理 Kubernetes 集群 |

### 多云管理

| 命令 | 操作 |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | 创建 AWS S3 存储桶 |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | 创建 GCP 存储桶 |

```python
# Pulumi (多云 IaC)
import pulumi_aws as aws
import pulumi_gcp as gcp
# 创建 AWS S3 存储桶
bucket = aws.s3.Bucket("my-bucket")
# 创建 GCP 存储桶
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## 安全与密钥管理

### HashiCorp Vault: 密钥管理

| 命令 | 操作 |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | 写入密钥 |
| `vault kv get secret/myapp/config` | 读取密钥 |
| `vault kv delete secret/myapp/config` | 删除密钥 |
| `vault auth enable kubernetes` | 启用认证方法 |
| `vault policy write myapp-policy myapp-policy.hcl` | 创建策略 |

### 安全扫描：Trivy & SonarQube

| 命令 | 操作 |
| --- | --- |
| `trivy image nginx:latest` | Trivy 容器扫描 |
| `trivy fs /path/to/project` | 扫描文件系统 |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | SonarQube 分析 |

### SSL/TLS 证书管理

| 命令 | 操作 |
| --- | --- |
| `certbot --nginx -d example.com` | 使用 Certbot 的 Let's Encrypt |
| `certbot renew` | 续订证书 |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | 检查证书有效期 |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | 生成自签名证书 |

### 容器安全

| 命令 | 操作 |
| --- | --- |
| `docker run --user 1000:1000 myapp` | 以非 root 用户运行容器 |
| `docker scan myapp:latest` | 扫描镜像中的漏洞 |

```bash
# 以非 root 用户运行容器
docker run --user 1000:1000 myapp
# 扫描镜像中的漏洞
docker scan myapp:latest
```

```dockerfile
# 使用 distroless 镜像
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## 性能优化

### 系统性能监控

| 命令 | 操作 |
| --- | --- |
| `htop` | CPU 和内存使用情况 |
| `df -h` | 磁盘使用情况 |
| `netstat -tulpn` | 网络连接 |
| `ps aux \| grep process_name` | 进程监控 |
| `uptime` | 系统负载 |
| `free -h` | 内存详情 |

### 应用程序性能调优

| 命令 | 操作 |
| --- | --- |
| `jstat -gc -t PID 1s` | JVM 性能监控 |
| `node --inspect app.js` | Node.js 性能 |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | 数据库查询优化 |
| `nginx -t && nginx -s reload` | Nginx 性能调优 |

### 负载测试与基准测试

| 命令 | 操作 |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP 基准测试 |
| `artillery run load-test.yml` | Artillery 负载测试 |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Kubernetes 水平 Pod 自动伸缩器 |

### 数据库性能

| 命令 | 操作 |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | 监控和优化数据库性能和查询。 |

```sql
# MySQL 性能
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# PostgreSQL 监控
SELECT * FROM pg_stat_activity;
```

```bash
# Redis 监控
redis-cli --latency
redis-cli info memory
```

## 工具安装

### 包管理器

| 命令 | 操作 |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### 容器运行时安装

| 命令 | 操作 |
| --- | --- |
| `docker info` | 设置 Docker 和容器编排工具。 |

```bash
# 安装 Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# 安装 Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### 云 CLI 工具

| 命令 | 操作 |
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

## 环境配置

### 环境变量管理

| 命令 | 操作 |
| --- | --- |
| `export $(cat .env \| xargs)` | 加载环境变量 |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Docker 环境变量 |
| `kubectl create configmap app-config --from-env-file=.env` | Kubernetes ConfigMap |

```bash
# .env 文件示例
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# 加载环境变量
export $(cat .env | xargs)
# Docker 环境变量
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Kubernetes ConfigMap
kubectl create configmap app-config --from-env-file=.env
```

### 服务发现与配置

| 命令 | 操作 |
| --- | --- |
| `consul services register myservice.json` | Consul 服务注册 |
| `consul health service web` | 获取服务健康状态 |

```bash
# Consul 服务注册
consul services register myservice.json
# 获取服务健康状态
consul health service web
# Etcd 键值存储
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### 开发环境设置

| 命令 | 操作 |
| --- | --- |
| `docker compose up -d` | 使用容器设置一致的开发环境。 |

```dockerfile
# 开发 Dockerfile
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# 用于开发的 Docker Compose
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

### 生产环境加固

| 命令 | 操作 |
| --- | --- |
| `After=network.target` | 保护和优化生产环境。 |

```ini
# Systemd 服务配置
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

## 自动化与编排

### 使用 Ansible 进行基础设施自动化

| 命令 | 操作 |
| --- | --- |
| `terraform plan` | 自动化基础设施配置和配置管理。 |

```yaml
# Ansible playbook 示例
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

### 工作流编排

| 命令 | 操作 |
| --- | --- |
| `airflow dags list` | 编排复杂的工作流程和数据管道。 |

```python
# Apache Airflow DAG 示例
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

### 事件驱动自动化

| 命令 | 操作 |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | 根据系统事件和 Webhook 触发自动化。 |

```bash
# GitHub webhook 处理程序
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Prometheus alertmanager webhook
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### ChatOps 集成

| 命令 | 操作 |
| --- | --- |
| `/status` | 将 DevOps 操作与聊天平台集成以实现协作自动化。 |

```bash
# Slack 机器人命令示例
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Microsoft Teams webhook
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## 相关链接

- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [Git 速查表](./git.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Ansible 速查表](./ansible.md)
- [Jenkins 速查表](./jenkins.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
