---
reference: commands
title: 'DevOps Cheat Sheet | LabEx'
description: 'Validate Terraform files, inspect Docker Compose services and check the active Kubernetes context before deploying.'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# DevOps Cheat Sheet

> [Learn DevOps with Hands-On Labs](https://labex.io/learn/devops)
>
> Learn DevOps practices through hands-on labs and real-world scenarios. LabEx provides comprehensive DevOps courses covering essential operations, infrastructure management, CI/CD pipelines, containerization, monitoring, and automation. Learn to deploy applications, manage infrastructure as code, automate workflows, and implement modern DevOps practices for efficient software delivery.

## Infrastructure as Code (IaC)

### Terraform: Infrastructure Provisioning

<!-- quick: terraform validate -->

| Command | Task |
| --- | --- |
| `terraform init` | Initialize Terraform |
| `terraform plan` | Plan infrastructure changes |
| `terraform apply` | Apply infrastructure changes |
| `terraform destroy` | Destroy infrastructure |
| `terraform fmt` | Format configuration files |
| `terraform validate` | Validate configuration |

:::quiz devops-terraform-1
What does `terraform plan` do?

- [ ] Applies infrastructure changes immediately
- [x] Shows what changes will be made without applying them
- [ ] Destroys all infrastructure
- [ ] Initializes Terraform

`terraform plan` creates an execution plan showing what Terraform will do when you run `terraform apply`. It's a dry-run that helps you review changes before applying them.
:::

### Ansible: Configuration Management

<!-- quick: ansible --version -->

| Command | Task |
| --- | --- |
| `ansible-playbook site.yml` | Run playbook |
| `ansible-playbook -i inventory site.yml` | Run playbook on specific hosts |
| `ansible-playbook --syntax-check site.yml` | Check syntax |
| `ansible-playbook -u ubuntu site.yml` | Run with specific user |

### CloudFormation: AWS Native IaC

| Command | Task |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Create stack |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Update stack |
| `aws cloudformation delete-stack --stack-name mystack` | Delete stack |

## Container Management

### Docker: Containerization

<!-- quick: docker compose config --services -->

| Command | Task |
| --- | --- |
| `docker build -t myapp:latest .` | Build image |
| `docker run -d -p 8080:80 myapp:latest` | Run container |
| `docker ps` | List running containers |
| `docker stop container_id` | Stop container |
| `docker rm container_id` | Remove container |

### Kubernetes: Container Orchestration

<!-- quick: kubectl config get-contexts -->

| Command | Task |
| --- | --- |
| `kubectl apply -f deployment.yml` | Apply configuration |
| `kubectl get pods` | Get pods |
| `kubectl scale deployment myapp --replicas=5` | Scale deployment |
| `kubectl logs pod_name` | View logs |
| `kubectl delete -f deployment.yml` | Delete resources |

:::quiz devops-k8s-1
What does `kubectl apply -f deployment.yml` do?

- [x] Creates or updates resources defined in the YAML file
- [ ] Deletes all resources in the cluster
- [ ] Only creates new resources
- [ ] Shows what would be created without applying

`kubectl apply` is a declarative command that creates resources if they don't exist or updates them if they do. It's idempotent, meaning you can run it multiple times safely.
:::

### Helm: Kubernetes Package Manager

<!-- quick: helm list -->

| Command | Task |
| --- | --- |
| `helm install myrelease stable/nginx` | Install chart |
| `helm upgrade myrelease stable/nginx` | Upgrade release |
| `helm list` | List releases |
| `helm uninstall myrelease` | Uninstall release |

## CI/CD Pipeline Management

### Jenkins: Build Automation

| Command | Task |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | Set up and manage continuous integration pipelines. |

```groovy
// Jenkinsfile example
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

### GitHub Actions: Cloud CI/CD

| Command | Task |
| --- | --- |
| `runs-on: ubuntu-latest` | Automate workflows directly from GitHub repositories. |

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

### GitLab CI: Integrated DevOps

| Command | Task |
| --- | --- |
| `stages: [build, test, deploy]` | Use GitLab's built-in CI/CD capabilities for complete DevOps workflows. |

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

## Version Control & Collaboration

### Git: Version Control System

<!-- quick: git status -sb -->

| Command | Task |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clone repository |
| `git status` | Check status |
| `git add .` | Add changes |
| `git commit -m "Add feature"` | Commit changes |
| `git push origin main` | Push to remote |
| `git pull origin main` | Pull latest changes |

:::quiz devops-git-1
What is the difference between `git pull` and `git fetch`?

- [ ] There is no difference
- [ ] git pull pushes changes, git fetch pulls changes
- [ ] git pull works locally, git fetch works remotely
- [x] git fetch downloads changes without merging, git pull downloads and merges changes

`git fetch` downloads changes from the remote repository but doesn't merge them into your current branch. `git pull` performs both operations: it fetches and then merges the changes.
:::

### Branch Management

| Command | Task |
| --- | --- |
| `git checkout -b feature-branch` | Create branch |
| `git merge feature-branch` | Merge branch |
| `git branch -a` | List branches |
| `git checkout main` | Switch branch |
| `git branch -d feature-branch` | Delete branch |
| `git reset --hard HEAD~1` | Reset to previous commit |
| `git log --oneline` | View commit history |

### GitHub: Code Hosting & Collaboration

| Command | Task |
| --- | --- |
| `gh pr list` | Host repositories and manage collaborative development. |

```bash
# GitHub CLI commands
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# Create pull request
git push -u origin feature-branch
# Then create PR on GitHub/GitLab
```

### Code Review & Quality

| Command | Task |
| --- | --- |
| `gh pr diff` | Ensure code quality through peer review and automated checks. |

```bash
# Pre-commit hooks example
#!/bin/sh
# Run tests before commit
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## Monitoring & Observability

### Prometheus: Metrics Collection

| Command | Task |
| --- | --- |
| `rate(http_requests_total[5m])` | Monitor system and application metrics with time-series data. |

```promql
# CPU usage
cpu_usage_percent{instance="server1"}
# Memory usage
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# HTTP request rate
rate(http_requests_total[5m])
# Alert rules example
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Visualization Dashboard

| Command | Task |
| --- | --- |
| `grafana-server -v` | Create dashboards and visualizations for monitoring data. |

```bash
# Create dashboard
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Get dashboard
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### ELK Stack: Log Management

| Command | Task |
| --- | --- |
| `GET /_cluster/health` | Collect, search, and analyze log data across infrastructure. |

```json
# Elasticsearch queries
# Search logs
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
# Logstash configuration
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

### Application Performance Monitoring

Track application performance and user experience metrics.

```ruby
# New Relic agent setup
# Add to application
require 'newrelic_rpm'
```

```python
# Datadog metrics
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Cloud Platform Management

### AWS CLI: Amazon Web Services

| Command | Task |
| --- | --- |
| `aws configure` | Configure AWS CLI |
| `aws ec2 describe-instances` | List EC2 instances |
| `aws s3 mb s3://my-bucket-name` | Create S3 bucket |
| `aws ecs list-services --cluster my-cluster` | List running services |

```bash
# Configure AWS CLI
aws configure
# List EC2 instances
aws ec2 describe-instances
# Create S3 bucket
aws s3 mb s3://my-bucket-name
# Deploy Lambda function
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# List running services
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Command | Task |
| --- | --- |
| `az login` | Login to Azure |
| `az group create --name myResourceGroup --location eastus` | Create resource group |
| `az webapp list` | List web apps |

```bash
# Login to Azure
az login
# Create resource group
az group create --name myResourceGroup --location eastus
# Create virtual machine
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# List web apps
az webapp list
```

### Google Cloud: GCP

| Command | Task |
| --- | --- |
| `gcloud auth login` | Authenticate with GCP |
| `gcloud config set project my-project-id` | Set project |
| `gcloud app deploy` | Deploy App Engine application |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Create Compute Engine instance |
| `gcloud container clusters create my-cluster --num-nodes=3` | Manage Kubernetes cluster |

### Multi-Cloud Management

| Command | Task |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | Create AWS S3 bucket |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | Create GCP storage bucket |

```python
# Pulumi (multi-cloud IaC)
import pulumi_aws as aws
import pulumi_gcp as gcp
# Create AWS S3 bucket
bucket = aws.s3.Bucket("my-bucket")
# Create GCP storage bucket
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Security & Secrets Management

### HashiCorp Vault: Secrets Management

| Command | Task |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Write a secret |
| `vault kv get secret/myapp/config` | Read a secret |
| `vault kv delete secret/myapp/config` | Delete a secret |
| `vault auth enable kubernetes` | Enable auth method |
| `vault policy write myapp-policy myapp-policy.hcl` | Create policy |

### Security Scanning: Trivy & SonarQube

| Command | Task |
| --- | --- |
| `trivy image nginx:latest` | Trivy container scanning |
| `trivy fs /path/to/project` | Scan filesystem |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | SonarQube analysis |

### SSL/TLS Certificate Management

| Command | Task |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt with Certbot |
| `certbot renew` | Renew certificates |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Check certificate expiry |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Generate self-signed certificate |

### Container Security

| Command | Task |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Run container as non-root user |
| `docker scan myapp:latest` | Scan image for vulnerabilities |

```bash
# Run container as non-root user
docker run --user 1000:1000 myapp
# Scan image for vulnerabilities
docker scan myapp:latest
```

```dockerfile
# Use distroless images
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Performance Optimization

### System Performance Monitoring

| Command | Task |
| --- | --- |
| `htop` | CPU and memory usage |
| `df -h` | Disk usage |
| `netstat -tulpn` | Network connections |
| `ps aux \| grep process_name` | Process monitoring |
| `uptime` | System load |
| `free -h` | Memory details |

### Application Performance Tuning

| Command | Task |
| --- | --- |
| `jstat -gc -t PID 1s` | JVM performance monitoring |
| `node --inspect app.js` | Node.js performance |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Database query optimization |
| `nginx -t && nginx -s reload` | Nginx performance tuning |

### Load Testing & Benchmarking

| Command | Task |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP benchmarking |
| `artillery run load-test.yml` | Artillery load testing |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Kubernetes horizontal pod autoscaler |

### Database Performance

| Command | Task |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Monitor and optimize database performance and queries. |

```sql
# MySQL performance
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# PostgreSQL monitoring
SELECT * FROM pg_stat_activity;
```

```bash
# Redis monitoring
redis-cli --latency
redis-cli info memory
```

## DevOps Tool Installation

### Package Managers

| Command | Task |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Container Runtime Installation

| Command | Task |
| --- | --- |
| `docker info` | Set up Docker and container orchestration tools. |

```bash
# Install Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Install Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Cloud CLI Tools

| Command | Task |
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

## Environment Configuration

### Environment Variables Management

| Command | Task |
| --- | --- |
| `export $(cat .env \| xargs)` | Load environment variables |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Docker environment variables |
| `kubectl create configmap app-config --from-env-file=.env` | Kubernetes configmap |

```bash
# .env file example
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Load environment variables
export $(cat .env | xargs)
# Docker environment variables
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Kubernetes configmap
kubectl create configmap app-config --from-env-file=.env
```

### Service Discovery & Configuration

| Command | Task |
| --- | --- |
| `consul services register myservice.json` | Consul service registration |
| `consul health service web` | Get service health |

```bash
# Consul service registration
consul services register myservice.json
# Get service health
consul health service web
# Etcd key-value store
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Development Environment Setup

| Command | Task |
| --- | --- |
| `docker compose up -d` | Set up consistent development environments using containers. |

```dockerfile
# Development Dockerfile
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose for development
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

### Production Environment Hardening

| Command | Task |
| --- | --- |
| `After=network.target` | Secure and optimize production environments. |

```ini
# Systemd service configuration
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

## Automation & Orchestration

### Infrastructure Automation with Ansible

| Command | Task |
| --- | --- |
| `terraform plan` | Automate infrastructure provisioning and configuration management. |

```yaml
# Ansible playbook example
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

### Workflow Orchestration

| Command | Task |
| --- | --- |
| `airflow dags list` | Orchestrate complex workflows and data pipelines. |

```python
# Apache Airflow DAG example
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

### Event-Driven Automation

| Command | Task |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Trigger automation based on system events and webhooks. |

```bash
# GitHub webhook handler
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

### ChatOps Integration

| Command | Task |
| --- | --- |
| `/status` | Integrate DevOps operations with chat platforms for collaborative automation. |

```bash
# Slack bot command example
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Microsoft Teams webhook
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## Relevant Links

- [Linux Commands Cheat Sheet](https://linux-commands.labex.io/)
- [Shell Cheat Sheet](./shell.md)
- [Git Cheat Sheet](./git.md)
- [Docker Cheat Sheet](./docker.md)
- [Kubernetes Cheat Sheet](./kubernetes.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Jenkins Cheat Sheet](./jenkins.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
