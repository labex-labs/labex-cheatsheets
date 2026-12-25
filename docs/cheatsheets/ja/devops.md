---
reference: commands
title: 'DevOps チートシート | LabEx'
description: 'この包括的なチートシートで DevOps プラクティスを習得。CI/CD、自動化、IaC、監視、コンテナ化、最新のソフトウェアデリバリーワークフローのクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# DevOps チートシート

> [ハンズオンラボで DevOps を学ぶ](https://labex.io/ja/learn/devops)
>
> ハンズオンラボと現実世界のシナリオを通じて DevOps プラクティスを学びましょう。LabEx は、必須のオペレーション、インフラストラクチャ管理、CI/CD パイプライン、コンテナ化、モニタリング、自動化を網羅した包括的な DevOps コースを提供します。アプリケーションのデプロイ、コードとしてのインフラストラクチャ管理、ワークフローの自動化、効率的なソフトウェア配信のための最新の DevOps プラクティスの実装を学びます。

## Infrastructure as Code (IaC)

### Terraform: インフラストラクチャプロビジョニング

<!-- quick: terraform validate -->

| コマンド | 操作 |
| --- | --- |
| `terraform init` | Terraformの初期化 |
| `terraform plan` | インフラストラクチャ変更の計画 |
| `terraform apply` | インフラストラクチャ変更の適用 |
| `terraform destroy` | インフラストラクチャの破棄 |
| `terraform fmt` | 設定ファイルのフォーマット |
| `terraform validate` | 設定の検証 |

:::quiz devops-terraform-1
`terraform plan`は何をしますか？

- [ ] インフラストラクチャの変更を即座に適用する
- [x] 適用せずに、何が変更されるかを表示する
- [ ] すべてのインフラストラクチャを破棄する
- [ ] Terraform を初期化する

`terraform plan`は、`terraform apply`を実行したときに Terraform が何を行うかを示す実行計画を作成します。これは、適用前に変更を確認するのに役立つドライランです。
:::

### Ansible: 構成管理

<!-- quick: ansible --version -->

| コマンド | 操作 |
| --- | --- |
| `ansible-playbook site.yml` | プレイブックの実行 |
| `ansible-playbook -i inventory site.yml` | 特定のホストでプレイブックを実行 |
| `ansible-playbook --syntax-check site.yml` | 構文チェック |
| `ansible-playbook -u ubuntu site.yml` | 特定のユーザーで実行 |

### CloudFormation: AWS ネイティブ IaC

| コマンド | 操作 |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | スタックの作成 |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | スタックの更新 |
| `aws cloudformation delete-stack --stack-name mystack` | スタックの削除 |

## コンテナ管理

### Docker: コンテナ化

<!-- quick: docker compose config --services -->

| コマンド | 操作 |
| --- | --- |
| `docker build -t myapp:latest .` | イメージのビルド |
| `docker run -d -p 8080:80 myapp:latest` | コンテナの実行 |
| `docker ps` | 実行中のコンテナの一覧表示 |
| `docker stop container_id` | コンテナの停止 |
| `docker rm container_id` | コンテナの削除 |

### Kubernetes: コンテナオーケストレーション

<!-- quick: kubectl config get-contexts -->

| コマンド | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yml` | 設定の適用 |
| `kubectl get pods` | Podの取得 |
| `kubectl scale deployment myapp --replicas=5` | デプロイメントのスケール |
| `kubectl logs pod_name` | ログの表示 |
| `kubectl delete -f deployment.yml` | リソースの削除 |

:::quiz devops-k8s-1
`kubectl apply -f deployment.yml`は何をしますか？

- [x] YAML ファイルで定義されたリソースを作成または更新する
- [ ] クラスタ内のすべてリソースを削除する
- [ ] 新しいリソースのみを作成する
- [ ] 適用せずに作成されるものを表示する

`kubectl apply`は、存在しない場合はリソースを作成し、存在する場合は更新する宣言的なコマンドです。べき等性があるため、安全に複数回実行できます。
:::

### Helm: Kubernetes パッケージマネージャー

<!-- quick: helm list -->

| コマンド | 操作 |
| --- | --- |
| `helm install myrelease stable/nginx` | チャートのインストール |
| `helm upgrade myrelease stable/nginx` | リリースのアップグレード |
| `helm list` | リリースの一覧表示 |
| `helm uninstall myrelease` | リリースのアンインストール |

## CI/CDパイプライン管理

### Jenkins: ビルド自動化

| コマンド | 操作 |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | 継続的インテグレーションパイプラインを設定および管理します。 |

```groovy
// Jenkinsfileの例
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

### GitHub Actions: クラウド CI/CD

| コマンド | 操作 |
| --- | --- |
| `runs-on: ubuntu-latest` | GitHub リポジトリから直接ワークフローを自動化します。 |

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

### GitLab CI: 統合された DevOps

| コマンド | 操作 |
| --- | --- |
| `stages: [build, test, deploy]` | GitLab の組み込み CI/CD 機能を使用して、完全な DevOps ワークフローを実現します。 |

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

## バージョン管理とコラボレーション

### Git: バージョン管理システム

<!-- quick: git status -sb -->

| コマンド | 操作 |
| --- | --- |
| `git clone https://github.com/user/repo.git` | リポジトリのクローン |
| `git status` | ステータスの確認 |
| `git add .` | 変更の追加 |
| `git commit -m "Add feature"` | 変更のコミット |
| `git push origin main` | リモートへのプッシュ |
| `git pull origin main` | 最新の変更のプル |

:::quiz devops-git-1
`git pull`と`git fetch`の違いは何ですか？

- [ ] 違いはない
- [ ] git pull は変更をプッシュし、git fetch は変更をプルする
- [ ] git pull はローカルで機能し、git fetch はリモートで機能する
- [x] git fetch はマージせずに変更をダウンロードし、git pull は変更をダウンロードしてマージする

`git fetch`はリモートリポジトリから変更をダウンロードしますが、現在のブランチにはマージしません。`git pull`は両方の操作を実行します：フェッチしてから変更をマージします。
:::

### ブランチ管理

| コマンド | 操作 |
| --- | --- |
| `git checkout -b feature-branch` | ブランチの作成 |
| `git merge feature-branch` | ブランチのマージ |
| `git branch -a` | ブランチの一覧表示 |
| `git checkout main` | ブランチの切り替え |
| `git branch -d feature-branch` | ブランチの削除 |
| `git reset --hard HEAD~1` | 以前のコミットにリセット |
| `git log --oneline` | コミット履歴の表示 |

### GitHub: コードホスティングとコラボレーション

| コマンド | 操作 |
| --- | --- |
| `gh pr list` | リポジトリをホストし、共同開発を管理します。 |

```bash
# GitHub CLI コマンド
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# プルリクエストの作成
git push -u origin feature-branch
# その後、GitHub/GitLabでPRを作成
```

### コードレビューと品質

| コマンド | 操作 |
| --- | --- |
| `gh pr diff` | ピアレビューと自動チェックを通じてコード品質を保証します。 |

```bash
# プリコミットフックの例
#!/bin/sh
# コミット前にテストを実行
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## モニタリングと可観測性

### Prometheus: メトリクス収集

| コマンド | 操作 |
| --- | --- |
| `rate(http_requests_total[5m])` | 時系列データを使用してシステムおよびアプリケーションのメトリクスを監視します。 |

```promql
# CPU使用率
cpu_usage_percent{instance="server1"}
# メモリ使用量
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# HTTPリクエスト率
rate(http_requests_total[5m])
# アラートルール例
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: 視覚化ダッシュボード

| コマンド | 操作 |
| --- | --- |
| `grafana-server -v` | 監視データのためのダッシュボードと視覚化を作成します。 |

```bash
# ダッシュボードの作成
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# ダッシュボードの取得
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### ELK Stack: ログ管理

| コマンド | 操作 |
| --- | --- |
| `GET /_cluster/health` | インフラストラクチャ全体でログデータを収集、検索、分析します。 |

```json
# Elasticsearchクエリ
# ログの検索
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
# Logstash 設定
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

### アプリケーションパフォーマンスモニタリング

アプリケーションのパフォーマンスとユーザーエクスペリエンスのメトリクスを追跡します。

```ruby
# New Relic エージェント設定
# アプリケーションへの追加
require 'newrelic_rpm'
```

```python
# Datadog メトリクス
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## クラウドプラットフォーム管理

### AWS CLI: Amazon Web Services

| コマンド | 操作 |
| --- | --- |
| `aws configure` | AWS CLIの設定 |
| `aws ec2 describe-instances` | EC2インスタンスの一覧表示 |
| `aws s3 mb s3://my-bucket-name` | S3バケットの作成 |
| `aws ecs list-services --cluster my-cluster` | 実行中のサービスの一覧表示 |

```bash
# AWS CLIの設定
aws configure
# EC2インスタンスの一覧表示
aws ec2 describe-instances
# S3バケットの作成
aws s3 mb s3://my-bucket-name
# Lambda関数のデプロイ
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# 実行中のサービスの一覧表示
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| コマンド | 操作 |
| --- | --- |
| `az login` | Azureへのログイン |
| `az group create --name myResourceGroup --location eastus` | リソースグループの作成 |
| `az webapp list` | Webアプリの一覧表示 |

```bash
# Azureへのログイン
az login
# リソースグループの作成
az group create --name myResourceGroup --location eastus
# 仮想マシンの作成
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Webアプリの一覧表示
az webapp list
```

### Google Cloud: GCP

| コマンド | 操作 |
| --- | --- |
| `gcloud auth login` | GCP認証 |
| `gcloud config set project my-project-id` | プロジェクトの設定 |
| `gcloud app deploy` | App Engineアプリケーションのデプロイ |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Compute Engineインスタンスの作成 |
| `gcloud container clusters create my-cluster --num-nodes=3` | Kubernetesクラスタの管理 |

### マルチクラウド管理

| コマンド | 操作 |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | AWS S3 バケットの作成 |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | GCP ストレージバケットの作成 |

```python
# Pulumi (マルチクラウド IaC)
import pulumi_aws as aws
import pulumi_gcp as gcp
# AWS S3 バケットの作成
bucket = aws.s3.Bucket("my-bucket")
# GCP ストレージバケットの作成
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## セキュリティとシークレット管理

### HashiCorp Vault: シークレット管理

| コマンド | 操作 |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | シークレットの書き込み |
| `vault kv get secret/myapp/config` | シークレットの読み取り |
| `vault kv delete secret/myapp/config` | シークレットの削除 |
| `vault auth enable kubernetes` | 認証メソッドの有効化 |
| `vault policy write myapp-policy myapp-policy.hcl` | ポリシーの作成 |

### セキュリティスキャン：Trivy & SonarQube

| コマンド | 操作 |
| --- | --- |
| `trivy image nginx:latest` | Trivyコンテナスキャン |
| `trivy fs /path/to/project` | ファイルシステムのスキャン |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | SonarQube分析 |

### SSL/TLS証明書管理

| コマンド | 操作 |
| --- | --- |
| `certbot --nginx -d example.com` | Certbotを使用したLet's Encrypt |
| `certbot renew` | 証明書の更新 |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | 証明書の有効期限の確認 |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | 自己署名証明書の生成 |

### コンテナセキュリティ

| コマンド | 操作 |
| --- | --- |
| `docker run --user 1000:1000 myapp` | 非rootユーザーとしてコンテナを実行 |
| `docker scan myapp:latest` | イメージの脆弱性スキャン |

```bash
# 非rootユーザーとしてコンテナを実行
docker run --user 1000:1000 myapp
# イメージの脆弱性スキャン
docker scan myapp:latest
```

```dockerfile
# distrolessイメージの使用
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## パフォーマンス最適化

### システムパフォーマンス監視

| コマンド | 操作 |
| --- | --- |
| `htop` | CPUとメモリの使用率 |
| `df -h` | ディスク使用量 |
| `netstat -tulpn` | ネットワーク接続 |
| `ps aux \| grep process_name` | プロセス監視 |
| `uptime` | システム負荷 |
| `free -h` | メモリ詳細 |

### アプリケーションパフォーマンスチューニング

| コマンド | 操作 |
| --- | --- |
| `jstat -gc -t PID 1s` | JVMパフォーマンス監視 |
| `node --inspect app.js` | Node.jsパフォーマンス |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | データベースクエリの最適化 |
| `nginx -t && nginx -s reload` | Nginxパフォーマンスチューニング |

### ロードテストとベンチマーク

| コマンド | 操作 |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTPベンチマーク |
| `artillery run load-test.yml` | Artilleryロードテスト |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Kubernetes水平Podオートスケーラー |

### データベースパフォーマンス

| コマンド | 操作 |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | データベースのパフォーマンスとクエリを監視および最適化します。 |

```sql
# MySQLパフォーマンス
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# PostgreSQL監視
SELECT * FROM pg_stat_activity;
```

```bash
# Redis監視
redis-cli --latency
redis-cli info memory
```

## DevOps ツールのインストール

### パッケージマネージャー

| コマンド | 操作 |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### コンテナランタイムのインストール

| コマンド | 操作 |
| --- | --- |
| `docker info` | Docker とコンテナオーケストレーションツールを設定します。 |

```bash
# Dockerのインストール
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Docker Composeのインストール
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### クラウド CLI ツールのインストール

| コマンド | 操作 |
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

## 環境設定

### 環境変数管理

| コマンド | 操作 |
| --- | --- |
| `export $(cat .env \| xargs)` | 環境変数のロード |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Docker環境変数 |
| `kubectl create configmap app-config --from-env-file=.env` | Kubernetes configmap |

```bash
# .env ファイルの例
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# 環境変数のロード
export $(cat .env | xargs)
# Docker環境変数
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Kubernetes configmap
kubectl create configmap app-config --from-env-file=.env
```

### サービスディスカバリと構成

| コマンド | 操作 |
| --- | --- |
| `consul services register myservice.json` | Consulサービス登録 |
| `consul health service web` | サービスヘルスチェックの取得 |

```bash
# Consulサービス登録
consul services register myservice.json
# サービスヘルスチェックの取得
consul health service web
# Etcdキーバリューストア
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### 開発環境セットアップ

| コマンド | 操作 |
| --- | --- |
| `docker compose up -d` | コンテナを使用して一貫した開発環境をセットアップします。 |

```dockerfile
# 開発用Dockerfile
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# 開発用 Docker Compose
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

### 本番環境の強化

| コマンド | 操作 |
| --- | --- |
| `After=network.target` | 本番環境を保護し、最適化します。 |

```ini
# Systemd サービス設定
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

## 自動化とオーケストレーション

### Ansible によるインフラストラクチャ自動化

| コマンド | 操作 |
| --- | --- |
| `terraform plan` | インフラストラクチャのプロビジョニングと構成管理を自動化します。 |

```yaml
# Ansible プレイブックの例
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

### ワークフローオーケストレーション

| コマンド | 操作 |
| --- | --- |
| `airflow dags list` | 複雑なワークフローとデータパイプラインをオーケストレートします。 |

```python
# Apache Airflow DAG の例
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

### イベント駆動型自動化

| コマンド | 操作 |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | システムイベントと Webhook に基づいて自動化をトリガーします。 |

```bash
# GitHub webhookハンドラ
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

### ChatOps 統合

| コマンド | 操作 |
| --- | --- |
| `/status` | 共同自動化のために DevOps 操作をチャットプラットフォームと統合します。 |

```bash
# Slackボットコマンドの例
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Microsoft Teams webhook
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [Git チートシート](./git.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Ansible チートシート](./ansible.md)
- [Jenkins チートシート](./jenkins.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
