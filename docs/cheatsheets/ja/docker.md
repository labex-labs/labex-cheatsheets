---
reference: commands
title: 'Docker コマンドチートシート | LabEx'
description: 'コンテナを一覧表示し、シェルを開いてログの末尾 50 行を確認します。例の web はコンテナ名または ID に置き換えてください。'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Docker コマンドチートシート

> [ハンズオンラボで Docker コマンドを練習](https://labex.io/ja/learn/docker)
>
> この Docker コマンドチートシートを、Docker のインストール、コンテナ実行、イメージ管理、ログ確認、コマンド実行、Dockerfile 作成、ボリュームとネットワーク設定、Docker Compose 利用、ローカルリソース整理のクイックリファレンスとして使用してください。

## インストールとセットアップ

### Linux インストール

| コマンド | 操作 |
| --- | --- |
| `sudo apt update` | パッケージマネージャーを更新 |
| `sudo apt update && sudo apt install docker-ce` | Dockerをインストール |

```bash
# パッケージマネージャーを更新
sudo apt update
# 必須パッケージをインストール
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Dockerの公式GPGキーを追加
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Dockerリポジトリを追加
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Dockerをインストール
sudo apt update && sudo apt install docker-ce
# Dockerサービスを開始
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows & macOS

| コマンド | 操作 |
| --- | --- |
| `brew install --cask docker` | GUI ベースの管理のために Docker Desktop をインストールします。 |

```bash
# Windows: docker.comからDocker Desktopをダウンロード
# macOS: Homebrewを使用するか、docker.comからダウンロード
brew install --cask docker
# または直接ダウンロード:
# https://www.docker.com/products/docker-desktop
```

### インストール後セットアップ

| コマンド | 操作 |
| --- | --- |
| `docker run hello-world` | 非 root ユーザーでの Docker 利用を設定し、インストールを確認します。 |

```bash
# ユーザーをdockerグループに追加 (Linux)
sudo usermod -aG docker $USER
# グループ変更を反映させるためにログアウト/ログイン
# Dockerのインストールを確認
docker --version
docker run hello-world
```

### Docker Compose インストール

| コマンド | 操作 |
| --- | --- |
| `docker compose version` | マルチコンテナアプリケーションのために Docker Compose をインストールします。 |

```bash
# Linux: curl経由でインストール
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# インストールを確認
docker-compose --version
# 注: Docker DesktopにはComposeが含まれています
```

## 基本的な Docker コマンド

### システム情報：`docker version` / `docker system info`

<!-- quick: docker info -->

| コマンド | 操作 |
| --- | --- |
| `docker info` | Docker のインストールと環境の詳細を確認します。 |

```bash
# Dockerのバージョン情報を表示
docker version
# システム全体のDocker情報を表示
information
docker system info
# Dockerコマンドのヘルプを表示
docker help
docker <command> --help
```

### コンテナの実行：`docker run`

| コマンド | 操作 |
| --- | --- |
| `docker run -it ubuntu:latest bash` | コンテナを対話的に実行 |
| `docker run -p 8080:80 nginx` | ポートマッピングを指定して実行 |
| `docker run --rm hello-world` | 終了後に自動的に削除して実行 |

```bash
# コンテナを対話的に実行
docker run -it ubuntu:latest bash
# コンテナをバックグラウンドで実行
(detached)
docker run -d --name my-container
nginx
# ポートマッピングを指定して実行
docker run -p 8080:80 nginx
# 終了後に自動的に削除して実行
docker run --rm hello-world
```

:::quiz docker-run-1
`docker run -d`は何をしますか？

- [ ] コンテナをデバッグモードで実行する
- [ ] 停止したコンテナを削除する
- [x] コンテナをデタッチモード（バックグラウンド）で実行する
- [ ] デフォルト設定でコンテナを実行する

`-d` フラグはコンテナをデタッチモードで実行し、すぐにターミナル制御を返します。これは長時間実行されるサービスに便利です。
:::

### コンテナの一覧表示：`docker ps`

<!-- quick: docker ps -a -->

| コマンド | 操作 |
| --- | --- |
| `docker ps` | 実行中のコンテナを一覧表示 |
| `docker ps -a` | すべてのコンテナ (停止中を含む) を一覧表示 |
| `docker ps -q` | コンテナIDのみを一覧表示 |
| `docker ps -l` | 最後に作成されたコンテナを表示 |

## コンテナ管理

### コンテナのライフサイクル：`start` / `stop` / `restart`

| コマンド | 操作 |
| --- | --- |
| `docker stop container_name` | 実行中のコンテナを停止 |
| `docker start container_name` | 停止中のコンテナを開始 |
| `docker restart container_name` | コンテナを再起動 |

```bash
# 実行中のコンテナを停止
docker stop container_name
# 停止中のコンテナを開始
docker start container_name
# コンテナを再起動
docker restart container_name
# コンテナのプロセスを一時停止/再開
docker pause container_name
docker unpause container_name
```

### コマンドの実行：`docker exec`

<!-- quick: docker exec -it web sh -->

| コマンド | 操作 |
| --- | --- |
| `docker exec -it container_name bash` | 対話的なbashシェルを実行 |
| `docker exec container_name ls -la` | 単一のコマンドを実行 |
| `docker exec -u root container_name whoami` | 別のユーザーとして実行 |
| `docker exec -w /app container_name pwd` | 特定のディレクトリで実行 |

### コンテナの削除：`docker rm`

| コマンド | 操作 |
| --- | --- |
| `docker rm container_name` | 停止中のコンテナを削除 |
| `docker rm -f container_name` | 実行中のコンテナを強制削除 |
| `docker rm container1 container2` | 複数のコンテナを削除 |
| `docker container prune` | 停止中のすべてのコンテナを削除 |

### コンテナログ：`docker logs`

<!-- quick: docker logs --tail 50 web -->

| コマンド | 操作 |
| --- | --- |
| `docker logs container_name` | コンテナのログを表示 |
| `docker logs -f container_name` | ログをリアルタイムで追跡 |
| `docker logs --tail 50 container_name` | 最近のログのみを表示 |
| `docker logs -t container_name` | タイムスタンプ付きでログを表示 |

## イメージ管理

### イメージのビルド：`docker build`

| コマンド | 操作 |
| --- | --- |
| `docker build .` | カレントディレクトリからイメージをビルド |
| `docker build -t myapp:latest .` | イメージをビルドし、タグ付け |
| `docker build --build-arg VERSION=1.0 -t myapp .` | ビルド引数を使用してビルド |
| `docker build --no-cache -t myapp .` | キャッシュを使用せずにビルド |

:::quiz docker-build-1
`docker build -t myapp:latest .`は何をしますか？

- [x] カレントディレクトリから「myapp:latest」というタグの Docker イメージをビルドする
- [ ] 「myapp」という名前のコンテナを実行する
- [ ] Docker Hub から「myapp:latest」イメージをプルする
- [ ] 「myapp:latest」イメージを削除する

`-t`フラグはイメージに「myapp:latest」というタグを付け、`.` はビルドコンテキスト（カレントディレクトリ）を指定します。このコマンドはカレントディレクトリの Dockerfile から新しいイメージをビルドします。
:::

### イメージの検査：`docker images` / `docker inspect`

<!-- quick: docker image ls -->

| コマンド | 操作 |
| --- | --- |
| `docker images` | すべてのローカルイメージを一覧表示 |
| `docker images nginx` | 特定のフィルタでイメージを一覧表示 |
| `docker inspect image_name` | イメージの詳細を表示 |
| `docker history image_name` | イメージのビルド履歴を表示 |

### レジストリ操作：`docker pull` / `docker push`

| コマンド | 操作 |
| --- | --- |
| `docker pull nginx:latest` | Docker Hubからイメージをプル |
| `docker pull ubuntu:20.04` | 特定のバージョンをプル |
| `docker push myusername/myapp:latest` | イメージをレジストリにプッシュ |
| `docker tag myapp:latest myusername/myapp:v1.0` | プッシュ前にイメージにタグ付け |

### イメージのクリーンアップ：`docker rmi` / `docker image prune`

| コマンド | 操作 |
| --- | --- |
| `docker rmi image_name` | 特定のイメージを削除 |
| `docker image prune` | 未使用のイメージを削除 |
| `docker image prune -a` | すべての未使用イメージを削除 (danglingでないものも含む) |
| `docker rmi -f image_name` | イメージを強制削除 |

## Dockerfile の基本

### 必須の命令

| コマンド | 操作 |
| --- | --- |
| `FROM node:22` | イメージビルドのための主要な Dockerfile コマンド。 |

```dockerfile
# ベースイメージ
FROM ubuntu:20.04
# メンテナー情報を設定
LABEL maintainer="user@example.com"
# パッケージをインストール
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# ホストからコンテナへファイルをコピー
COPY app.py /app/
# 作業ディレクトリを設定
WORKDIR /app
# ポートを公開
EXPOSE 8000
```

:::quiz dockerfile-1
Dockerfile における `FROM` 命令の目的は何ですか？

- [ ] ホストからコンテナへファイルをコピーする
- [x] ビルドの基盤となるベースイメージを指定する
- [ ] 環境変数を設定する
- [ ] コンテナ起動時に実行されるコマンドを定義する

`FROM` 命令は Dockerfile の最初のコメント以外の命令でなければなりません。これは、イメージがビルドされる基盤となるベースイメージを指定し、コンテナの土台を提供します。
:::

### ランタイム設定

| コマンド | 操作 |
| --- | --- |
| `CMD ["node", "server.js"]` | コンテナの実行方法を設定します。 |

```dockerfile
# 環境変数を設定
ENV PYTHON_ENV=production
ENV PORT=8000
# セキュリティのためにユーザーを作成
RUN groupadd -r appuser && useradd -r -g appuser appuser
USER appuser
# 起動コマンドを定義
CMD ["python3", "app.py"]
# または固定コマンドのためにENTRYPOINTを使用
ENTRYPOINT ["python3"]
CMD ["app.py"]
# ヘルスチェックを設定
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### 基本的な Compose コマンド：`docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| コマンド | 操作 |
| --- | --- |
| `docker-compose up` | フォアグラウンドでサービスを起動 |
| `docker-compose up -d` | サービスをバックグラウンドで起動 |
| `docker-compose up --build` | サービスをビルドしてから起動 |
| `docker-compose down` | サービスを停止し、削除 |
| `docker-compose down -v` | ボリューム付きで停止・削除 |

:::quiz docker-compose-1
`docker-compose up -d`は何をしますか？

- [ ] すべての実行中コンテナを停止する
- [ ] コンテナを起動せずにイメージをビルドする
- [ ] すべてのサービスからのログを表示する
- [x] docker-compose.yml で定義されたすべてのサービスをデタッチモード（バックグラウンド）で起動する

`-d` フラグはコンテナをデタッチモード（バックグラウンド）で実行します。`docker-compose up`は docker-compose.yml ファイルを読み取り、定義されたすべてのサービスを起動するため、マルチコンテナアプリケーションの管理が容易になります。
:::

### サービス管理

| コマンド | 操作 |
| --- | --- |
| `docker-compose ps` | 実行中のサービスを一覧表示 |
| `docker-compose logs service_name` | サービスログを表示 |
| `docker-compose logs -f` | すべてのサービスのログを追跡 |
| `docker-compose restart service_name` | 特定のサービスを再起動 |

### サンプルの docker-compose.yml

| コマンド | 操作 |
| --- | --- |
| `docker compose config` | マルチサービスアプリケーションの構成例。 |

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

## ネットワーキングとボリューム

### コンテナネットワーキング

| コマンド | 操作 |
| --- | --- |
| `docker network ls` | ネットワークを一覧表示 |
| `docker network create mynetwork` | カスタムネットワークを作成 |
| `docker run --network mynetwork nginx` | 特定のネットワーク上でコンテナを実行 |
| `docker network connect mynetwork container_name` | 実行中のコンテナをネットワークに接続 |
| `docker network inspect mynetwork` | ネットワークの詳細を検査 |

### ポートマッピング

| コマンド | 操作 |
| --- | --- |
| `docker run -p 8080:80 nginx` | 単一ポートのマッピング |
| `docker run -p 8080:80 -p 8443:443 nginx` | 複数ポートのマッピング |
| `docker run -p 127.0.0.1:8080:80 nginx` | 特定のホストインターフェースへのマッピング |
| `docker run -P nginx` | イメージで定義されたすべてのポートを公開 |

:::quiz docker-port-1
`docker run -p 8080:80 nginx`において、ポート番号は何を意味しますか？

- [x] 8080 はホストポート、80 はコンテナポート
- [ ] 80 はホストポート、8080 はコンテナポート
- [ ] 両方のポートがコンテナポートである
- [ ] 両方のポートがホストポートである

形式は`-p host_port:container_port`です。ホストマシンのポート 8080 がコンテナ内のポート 80 にマッピングされ、コンテナ内で実行されている nginx ウェブサーバーに localhost:8080 経由でアクセスできるようになります。
:::

### データボリューム：`docker volume`

<!-- quick: docker volume ls -->

| コマンド | 操作 |
| --- | --- |
| `docker volume create myvolume` | 名前付きボリュームを作成 |
| `docker volume ls` | すべてのボリュームを一覧表示 |
| `docker volume inspect myvolume` | ボリュームの詳細を検査 |
| `docker volume rm myvolume` | ボリュームを削除 |
| `docker volume prune` | 未使用のボリュームを削除 |

### ボリュームのマウント

| コマンド | 操作 |
| --- | --- |
| `docker run -v myvolume:/data nginx` | 名前付きボリュームをマウント |
| `docker run -v /host/path:/container/path nginx` | ホストディレクトリをマウント (バインドマウント) |
| `docker run -v $(pwd):/app nginx` | カレントディレクトリをマウント |
| `docker run -v /host/path:/container/path:ro nginx` | 読み取り専用マウント |

## コンテナの検査とデバッグ

### コンテナの詳細：`docker inspect`

| コマンド | 操作 |
| --- | --- |
| `docker inspect container_name` | コンテナの設定を検査 |
| `docker inspect --format='{{.Mounts}}' container_name` | マウントされているボリュームを取得 |

```bash
# コンテナの設定を検査
docker inspect container_name
# 形式を使用して特定情報を取得
docker inspect --format='{{.State.Status}}'
container_name
# IPアドレスを取得
docker inspect --format='{{.NetworkSettings.IPAddress}}'
container_name
# マウントされているボリュームを取得
docker inspect --format='{{.Mounts}}' container_name
```

### リソース監視

<!-- quick: docker stats --no-stream -->

| コマンド | 操作 |
| --- | --- |
| `docker top container_name` | コンテナ内の実行中のプロセスを表示 |
| `docker stats` | ライブのリソース使用率統計を表示 |
| `docker stats container_name` | 特定のコンテナの統計情報を表示 |
| `docker events` | リアルタイムでイベントを監視 |

### ファイル操作：`docker cp`

| コマンド | 操作 |
| --- | --- |
| `docker cp container_name:/path/to/file ./` | コンテナからホストへファイルをコピー |
| `docker cp ./file container_name:/path/to/destination` | ホストからコンテナへファイルをコピー |
| `docker cp -a ./directory container_name:/path/` | 権限を保持するためにアーカイブモードでコピー |

```bash
# コンテナからホストへファイルをコピー
docker cp container_name:/path/to/file ./
# ホストからコンテナへファイルをコピー
docker cp ./file container_name:/path/to/destination
# ディレクトリをコピー
docker cp ./directory
container_name:/path/to/destination/
# 権限を保持するためにアーカイブモードでコピー
docker cp -a ./directory container_name:/path/
```

### トラブルシューティング

| コマンド | 操作 |
| --- | --- |
| `docker exec container_name ps aux` | コンテナのプロセスを表示 |
| `docker exec container_name ping google.com` | ネットワーク接続性をテスト |
| `docker exec container_name df -h` | ディスク使用量を確認 |

```bash
# コンテナの終了コードを確認
docker inspect --format='{{.State.ExitCode}}'
container_name
# コンテナのプロセスを表示
docker exec container_name ps aux
# ネットワーク接続性をテスト
docker exec container_name ping google.com
# ディスク使用量を確認
docker exec container_name df -h
```

## レジストリと認証

### Docker Hub 操作：`docker login` / `docker search`

| コマンド | 操作 |
| --- | --- |
| `docker login` | Docker Hubにログイン |
| `docker login registry.example.com` | 特定のレジストリにログイン |
| `docker search nginx` | Docker Hubでイメージを検索 |
| `docker search --filter stars=100 nginx` | フィルタ付きで検索 |

### イメージのタグ付けと公開

| コマンド | 操作 |
| --- | --- |
| `docker push username/myapp:v1.0` | Docker Hubにプッシュ |
| `docker push registry.example.com/myapp:latest` | プライベートレジストリにプッシュ |

```bash
# レジストリ用にイメージにタグ付け
docker tag myapp:latest username/myapp:v1.0
docker tag myapp:latest
registry.example.com/myapp:latest
# Docker Hubにプッシュ
docker push username/myapp:v1.0
# プライベートレジストリにプッシュ
docker push registry.example.com/myapp:latest
```

### プライベートレジストリ

| コマンド | 操作 |
| --- | --- |
| `docker pull registry.company.com/myapp:latest` | プライベートレジストリからプル |
| `docker run -d -p 5000:5000 --name registry registry:2` | ローカルレジストリを起動 |

```bash
# プライベートレジストリからプル
docker pull registry.company.com/myapp:latest
# ローカルレジストリを起動
docker run -d -p 5000:5000 --name registry registry:2
# ローカルレジストリにプッシュ
docker tag myapp localhost:5000/myapp
docker push localhost:5000/myapp
```

### イメージセキュリティ

| コマンド | 操作 |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Docker Content Trustを有効化 |
| `docker push username/myapp:signed` | イメージに署名してプッシュ |
| `docker trust inspect username/myapp:signed` | イメージの署名を確認 |
| `docker scan myapp:latest` | イメージの脆弱性をスキャン |

## システムクリーンアップとメンテナンス

### システムクリーンアップ：`docker system prune`

| コマンド | 操作 |
| --- | --- |
| `docker system prune` | 未使用のコンテナ、ネットワーク、イメージを削除 |
| `docker system prune -a --volumes` | 未使用のボリュームもクリーンアップに含める |
| `docker system prune -a -f` | すべてを削除 (注意して使用) |
| `docker system df` | スペース使用量を表示 |

### ターゲットを絞ったクリーンアップ

| コマンド | 操作 |
| --- | --- |
| `docker container prune` | 停止中のコンテナを削除 |
| `docker image prune -a` | 未使用のイメージを削除 |
| `docker volume prune` | 未使用のボリュームを削除 |
| `docker network prune` | 未使用のネットワークを削除 |

### バルク操作

| コマンド | 操作 |
| --- | --- |
| `docker stop $(docker ps -q)` | 実行中のすべてのコンテナを停止 |
| `docker rm $(docker ps -aq)` | すべてのコンテナを削除 |
| `docker rmi $(docker images -q)` | すべてのイメージを削除 |
| `docker rmi $(docker images -f "dangling=true" -q)` | danglingイメージのみを削除 |

### リソース制限

| コマンド | 操作 |
| --- | --- |
| `docker run --memory=512m nginx` | メモリ使用量を制限 |
| `docker run --cpus="1.5" nginx` | CPU使用量を制限 |
| `docker run --memory=1g --cpus="2.0" nginx` | CPUとメモリの両方を制限 |
| `docker run --restart=always nginx` | 再起動ポリシーを設定 |

## Docker の設定と設定

### デーモン設定

| コマンド | 操作 |
| --- | --- |
| `docker info` | 本番環境向けに Docker デーモンを設定します。 |

```bash
# デーモン設定を編集
sudo nano
/etc/docker/daemon.json
# 設定例:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Dockerサービスを再起動
sudo systemctl restart docker
```

### 環境変数

| コマンド | 操作 |
| --- | --- |
| `printenv DOCKER_HOST` | 環境変数を使用して Docker クライアントの動作を設定します。 |

```bash
# Dockerホストを設定
export
DOCKER_HOST=tcp://remote-docker:2376
# TLS検証を有効化
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/path/to/c
erts
# デフォルトレジストリを設定
export
DOCKER_REGISTRY=registry.co
mpany.com
# デバッグ出力を有効化
export DOCKER_BUILDKIT=1
```

### パフォーマンスチューニング

| コマンド | 操作 |
| --- | --- |
| `docker stats --no-stream` | パフォーマンス向上のために Docker を最適化します。 |

```bash
# 実験的機能を有効化
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# ストレージドライバのオプションを設定
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# ロギングを設定
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## ベストプラクティス

### セキュリティのベストプラクティス

| コマンド | 操作 |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | コンテナを安全に保ち、本番環境に対応させます。 |

```dockerfile
# Dockerfile内で非rootユーザーとして実行
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# 'latest'ではなく、特定のイメージタグを使用する
FROM node:16.20.0-alpine
# 可能な限り読み取り専用ファイルシステムを使用する
docker run --read-only nginx
```

### パフォーマンスの最適化

| コマンド | 操作 |
| --- | --- |
| `docker system df` | コンテナを高速化し、リソース効率を高めます。 |

```dockerfile
# イメージサイズを削減するためにマルチステージビルドを使用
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

## 関連リンク

- [Kubernetes チートシート](./kubernetes.md)
- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [Ansible チートシート](./ansible.md)
- [Git チートシート](./git.md)
- [Red Hat Enterprise Linux チートシート](./rhel.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
