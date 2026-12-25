---
reference: commands
title: 'Kubernetes コマンドチートシート | LabEx'
description: 'kubectl の現在のコンテキストを確認し、全名前空間の Pod、Deployment、Service、イベントを調べます。'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Kubernetes コマンドチートシート

> [ハンズオンラボで Kubernetes コマンドを練習](https://labex.io/ja/learn/kubernetes)
>
> この Kubernetes コマンドチートシートを、kubectl ワークフローのクイックリファレンスとして使用してください。クラスタアクセス、Pod、Deployment、Service、Ingress、Namespace、ConfigMap、Secret、ログ、exec、スケーリング、ロールアウト、リソース確認、トラブルシューティングを扱います。

## インストールとセットアップ

### kubectl のインストール

| コマンド | 操作 |
| --- | --- |
| `brew install kubectl` | macOS (Homebrew使用) |
| `choco install kubernetes-cli` | Windows (Chocolatey使用) |

```bash
# macOS (Homebrew使用)
brew install kubectl
# Linux (公式バイナリ)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows (Chocolatey使用)
choco install kubernetes-cli
```

### インストールの確認

| コマンド | 操作 |
| --- | --- |
| `kubectl version --client` | kubectlのバージョンを確認 |
| `kubectl version` | クライアントとサーバーの両方のバージョンを確認 |
| `kubectl cluster-info` | クラスター情報を取得 |

### kubectl の設定

| コマンド | 操作 |
| --- | --- |
| `kubectl config view` | 現在の設定を表示 |
| `kubectl config get-contexts` | すべてのコンテキストを一覧表示 |
| `kubectl config use-context my-cluster` | コンテキストを切り替え |
| `kubectl config set-context --current --namespace=my-namespace` | デフォルトネームスペースを設定 |

### Minikube のセットアップ

| コマンド | 操作 |
| --- | --- |
| `minikube start` | Minikubeを開始 |
| `minikube status` | ステータスを確認 |
| `minikube dashboard` | ダッシュボードにアクセス |
| `minikube stop` | クラスターを停止 |

## 基本コマンドとクラスター情報

### クラスター情報：`kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| コマンド | 操作 |
| --- | --- |
| `kubectl cluster-info` | クラスター情報を取得 |
| `kubectl config view` | クラスター設定を取得 |
| `kubectl api-resources` | 利用可能なAPIリソースを確認 |
| `kubectl api-versions` | サポートされているAPIバージョンを表示 |

### ノード管理：`kubectl get nodes`

<!-- quick: kubectl get nodes -->

| コマンド | 操作 |
| --- | --- |
| `kubectl get nodes` | すべてのノードを一覧表示 |
| `kubectl get nodes -o wide` | 詳細なノード情報 |
| `kubectl describe node worker-1` | 特定のノードを記述 |
| `kubectl top nodes` | ノードのリソース使用量を取得 |

### ネームスペース操作：`kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| コマンド | 操作 |
| --- | --- |
| `kubectl get namespaces` | すべてのネームスペースを一覧表示 |
| `kubectl create namespace my-namespace` | ネームスペースを作成 |
| `kubectl delete namespace my-namespace` | ネームスペースを削除 |
| `kubectl get all -n my-namespace` | 特定のネームスペースのリソースを取得 |

:::quiz kubernetes-namespace-1
Kubernetes ネームスペースの主な目的は何ですか？

- [ ] クラスターパフォーマンスを向上させるため
- [x] クラスター内のリソースを整理および分離するため
- [ ] クラスター同士を接続するため
- [ ] コンテナイメージを保存するため

ネームスペースは、複数のユーザーまたはチーム間でクラスターリソースを分割する方法を提供します。リソースの整理に役立ち、名前のスコープを提供することで、異なるネームスペースで同じ名前のリソースを持つことができます。
:::

## Pod の管理

### Pod の作成と実行：`kubectl run` / `kubectl create`

| コマンド | 操作 |
| --- | --- |
| `kubectl run nginx --image=nginx` | シンプルなPodを実行 |
| `kubectl create -f pod.yaml` | YAMLファイルからPodを作成 |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | コマンド付きでPodを実行 |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | ジョブを作成 |

### Pod 情報の表示：`kubectl get pods`

<!-- quick: kubectl get pods -A -->

| コマンド | 操作 |
| --- | --- |
| `kubectl get pods` | デフォルトネームスペース内のすべてのPodを一覧表示 |
| `kubectl get pods -o wide` | より詳細なPodを一覧表示 |
| `kubectl get pods --all-namespaces` | すべてのネームスペースのPodを一覧表示 |
| `kubectl get pods --watch` | Podの状態変更を監視 |

:::quiz kubernetes-pods-1
`kubectl get pods --all-namespaces`は何をしますか？

- [ ] 実行中の Pod のみを一覧表示する
- [ ] デフォルトネームスペース内の Pod を一覧表示する
- [x] クラスター内のすべてのネームスペースの Pod を一覧表示する
- [ ] すべての Pod を削除する

`--all-namespaces` フラグ（または `-A`）は、デフォルトネームスペースだけでなく、すべてのネームスペースの Pod を表示します。これはクラスター全体の可視化に役立ちます。
:::

### Pod の詳細：`kubectl describe pod`

| コマンド | 操作 |
| --- | --- |
| `kubectl describe pod web` | 特定のPodを記述 |
| `kubectl describe pod web -n default` | 特定のネームスペースのPodを記述 |

### Pod 操作：`kubectl exec` / `kubectl delete`

| コマンド | 操作 |
| --- | --- |
| `kubectl logs web` | Podのログを取得 |
| `kubectl logs -f web` | リアルタイムでログをフォロー |
| `kubectl exec -it web -- /bin/bash` | Pod内でコマンドを実行 |
| `kubectl exec -it web -c nginx -- sh` | 特定のコンテナ内でコマンドを実行 |
| `kubectl delete pod web` | Podを削除 |
| `kubectl delete pod web --grace-period=0 --force` | Podを強制削除 |

## デプロイメントと ReplicaSet

### デプロイメントの作成：`kubectl create deployment`

| コマンド | 操作 |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | デプロイメントを作成 |
| `kubectl create deployment webapp --image=nginx --replicas=3` | レプリカ数を持つデプロイメントを作成 |
| `kubectl apply -f deployment.yaml` | YAMLファイルから作成 |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | サービスとしてデプロイメントを公開 |

:::quiz kubernetes-deployment-1
Kubernetes デプロイメントの主な目的は何ですか？

- [x] 指定された数の Pod レプリカを管理および維持すること
- [ ] Pod を外部トラフィックに公開すること
- [ ] 設定データを保存すること
- [ ] クラスターノードを管理すること

デプロイメントは ReplicaSet を管理し、指定された数の Pod レプリカが実行されていることを保証します。宣言的な更新、ローリングアップデート、ロールバック機能を提供します。
:::

### デプロイメントの管理：`kubectl get deployments`

<!-- quick: kubectl get deployments -->

| コマンド | 操作 |
| --- | --- |
| `kubectl get deployments` | デプロイメントを一覧表示 |
| `kubectl describe deployment nginx` | デプロイメントを記述 |
| `kubectl edit deployment nginx` | デプロイメントを編集 |
| `kubectl delete deployment nginx` | デプロイメントを削除 |

### スケーリング：`kubectl scale`

| コマンド | 操作 |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | デプロイメントをスケーリング |
| `kubectl scale rs web-rs --replicas=3` | ReplicaSetをスケーリング |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | デプロイメントを自動スケーリング |

:::quiz kubernetes-scale-1
`kubectl scale deployment nginx --replicas=5`は何をしますか？

- [ ] 5 つの新しいデプロイメントを作成する
- [x] nginx デプロイメントを 5 つの Pod レプリカでスケーリングする
- [ ] デプロイメントから 5 つの Pod を削除する
- [ ] デプロイメントイメージを更新する

`scale` コマンドはデプロイメントのレプリカ数を調整します。このコマンドは、nginx デプロイメントが正確に 5 つの Pod レプリカを実行するように保証し、必要に応じて Pod を作成または削除します。
:::

### ローリングアップデート：`kubectl rollout`

| コマンド | 操作 |
| --- | --- |
| `kubectl rollout status deployment/nginx` | デプロイメントのロールアウトステータスを確認 |
| `kubectl rollout history deployment/nginx` | ロールアウト履歴を表示 |
| `kubectl rollout undo deployment/nginx` | 以前のバージョンにロールバック |
| `kubectl rollout undo deployment/nginx --to-revision=2` | 特定のリビジョンにロールバック |

## サービスとネットワーキング

### サービスの公開：`kubectl expose`

| コマンド | 操作 |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | デプロイメントをClusterIPサービスとして公開 |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | NodePortサービスとして公開 |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | LoadBalancerとして公開 |
| `kubectl apply -f service.yaml` | YAMLからサービスを作成 |

:::quiz kubernetes-service-1
`kubectl expose`を使用した場合のデフォルトのサービスタイプは何ですか？

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP がデフォルトのサービスタイプです。これはサービスをクラスター内部 IP で公開し、クラスター内からのみアクセス可能にします。NodePort および LoadBalancer タイプは外部アクセスを提供します。
:::

### サービスディスカバリ：`kubectl get services`

<!-- quick: kubectl get services -->

| コマンド | 操作 |
| --- | --- |
| `kubectl get services` | すべてのサービスを一覧表示 |
| `kubectl get svc -o wide` | より詳細なサービスを一覧表示 |
| `kubectl describe service nginx` | 特定のサービスを記述 |
| `kubectl get endpoints` | サービスのENDPOINTを取得 |

### ポートフォワーディング：`kubectl port-forward`

| コマンド | 操作 |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Podポートをローカルマシンにフォワード |
| `kubectl port-forward svc/web 8080:80` | サービスポートをフォワード |
| `kubectl port-forward deployment/web 8080:80` | デプロイメントポートをフォワード |
| `kubectl port-forward pod/web 8080:80 8443:443` | 複数のポートをフォワード |

### Ingress の管理

| コマンド | 操作 |
| --- | --- |
| `kubectl get ingress` | Ingressリソースを一覧表示 |
| `kubectl describe ingress web` | Ingressを記述 |
| `kubectl apply -f ingress.yaml` | YAMLからIngressを作成 |

## ConfigMap と Secret

### ConfigMap: `kubectl create configmap`

| コマンド | 操作 |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | リテラルからConfigMapを作成 |
| `kubectl create configmap app-config --from-file=app.properties` | ファイルから作成 |
| `kubectl create configmap app-config --from-file=config/` | ディレクトリから作成 |

### ConfigMap の使用

| コマンド | 操作 |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | ConfigMapのYAMLを取得 |
| `kubectl edit configmap app-config` | ConfigMapを編集 |
| `kubectl delete configmap app-config` | ConfigMapを削除 |

```bash
# ConfigMapを表示
kubectl get configmaps
kubectl describe configmap app-config
# ConfigMapのYAMLを取得
kubectl get configmap app-config -o yaml
# ConfigMapを編集
kubectl edit configmap app-config
# ConfigMapを削除
kubectl delete configmap app-config
```

### Secret: `kubectl create secret`

| コマンド | 操作 |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | ジェネリックシークレットを作成 |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | ファイルからシークレットを作成 |

```bash
# ジェネリックシークレットを作成
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# ファイルからシークレットを作成
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Dockerレジストリシークレットを作成
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Secret の管理

| コマンド | 操作 |
| --- | --- |
| `kubectl get secrets` | シークレットを一覧表示 |
| `kubectl describe secret db-secret` | シークレットを記述（値は隠されている） |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | シークレットの値をデコード |
| `kubectl delete secret db-secret` | シークレットを削除 |

## ストレージとボリューム

### Persistent Volume: `kubectl get pv`

| コマンド | 操作 |
| --- | --- |
| `kubectl get pv` | Persistent Volumeを一覧表示 |
| `kubectl describe pv my-pv` | Persistent Volumeを記述 |
| `kubectl apply -f persistent-volume.yaml` | YAMLからPVを作成 |
| `kubectl delete pv my-pv` | Persistent Volumeを削除 |

### Persistent Volume Claim: `kubectl get pvc`

| コマンド | 操作 |
| --- | --- |
| `kubectl get pvc` | PVCを一覧表示 |
| `kubectl describe pvc my-pvc` | PVCを記述 |
| `kubectl apply -f pvc.yaml` | YAMLからPVCを作成 |
| `kubectl delete pvc my-pvc` | PVCを削除 |

### StorageClass: `kubectl get storageclass`

| コマンド | 操作 |
| --- | --- |
| `kubectl get storageclass` | StorageClassを一覧表示 |
| `kubectl describe storageclass standard` | StorageClassを記述 |

```bash
# StorageClassを一覧表示
kubectl get storageclass
# StorageClassを記述
kubectl describe storageclass standard
# デフォルトのStorageClassを設定
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### ボリューム操作

| コマンド | 操作 |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Pod内のボリュームマウントを確認 |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Pod内のボリュームを一覧表示 |

## トラブルシューティングとデバッグ

### ログとイベント：`kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| コマンド | 操作 |
| --- | --- |
| `kubectl logs web` | Podのログを表示 |
| `kubectl logs -f web` | リアルタイムでログをフォロー |
| `kubectl logs web --previous` | 前回のコンテナのログを表示 |
| `kubectl logs web -c nginx` | 特定のコンテナのログを表示 |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | クラスターイベントを表示 |

### リソースの検査：`kubectl describe`

| コマンド | 操作 |
| --- | --- |
| `kubectl describe pod web` | Podを記述 |
| `kubectl describe deployment nginx` | デプロイメントを記述 |
| `kubectl describe service nginx` | サービスを記述 |
| `kubectl describe node worker-1` | ノードを記述 |

### リソース使用率：`kubectl top`

| コマンド | 操作 |
| --- | --- |
| `kubectl top nodes` | ノードのリソース使用量を確認 |
| `kubectl top pods` | Podのリソース使用量を確認 |
| `kubectl top pods -n default` | ネームスペース内のPodのリソース使用量を確認 |
| `kubectl top pods --sort-by=cpu` | CPU使用率でPodをソート |

### 対話型デバッグ：`kubectl exec` / `kubectl debug`

| コマンド | 操作 |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | 対話型シェルを実行 |
| `kubectl debug web -it --image=busybox` | エフェメラルコンテナでデバッグ (K8s 1.23以降) |
| `kubectl cp web:/path/to/file ./local-file` | Podからファイルをコピー |
| `kubectl cp ./local-file web:/path/to/destination` | Podにファイルをコピー |

## リソース管理

### リソースの適用：`kubectl apply`

| コマンド | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yaml` | 単一ファイルを適用 |
| `kubectl apply -f deployment.yaml -f service.yaml` | 複数ファイルを適用 |
| `kubectl apply -f ./k8s-configs/` | ディレクトリ全体を適用 |
| `kubectl apply -f https://example.com/manifest.yaml` | URLから適用 |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 適用内容を表示（ドライラン） |

### リソース操作：`kubectl get` / `kubectl delete`

| コマンド | 操作 |
| --- | --- |
| `kubectl get all` | ネームスペース内のすべてのリソースを取得 |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | カスタム列でリソースを取得 |

```bash
# ネームスペース内のすべてのリソースを取得
kubectl get all
# カスタム列でリソースを取得
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# リソースをJSON/YAMLとして取得
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# リソースを削除
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### リソースの編集：`kubectl edit` / `kubectl patch`

| コマンド | 操作 |
| --- | --- |
| `kubectl edit deployment nginx` | リソースを対話形式で編集 |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | 戦略的マージでリソースをパッチ |
| `kubectl replace -f updated-deployment.yaml` | リソース全体を置き換え |

```bash
# リソースを対話形式で編集
kubectl edit deployment nginx
# 戦略的マージでリソースをパッチ
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# JSONマージでパッチ
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# リソース全体を置き換え
kubectl replace -f updated-deployment.yaml
```

### リソースの検証：`kubectl diff` / `kubectl explain`

| コマンド | 操作 |
| --- | --- |
| `kubectl diff -f deployment.yaml` | 適用前の差分を表示 |
| `kubectl explain pod.spec.containers` | リソース構造を説明 |
| `kubectl explain deployment --recursive` | 例付きで説明 |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | 適用せずにリソースを検証 |

## 高度な操作

### ノード管理：`kubectl cordon` / `kubectl drain`

| コマンド | 操作 |
| --- | --- |
| `kubectl cordon worker-1` | ノードをスケジューリング不可としてマーク |
| `kubectl uncordon worker-1` | ノードをスケジューリング可能としてマーク |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | メンテナンスのためにノードをドレイン |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | ノードにテイントを追加 |
| `kubectl taint nodes worker-1 key:NoSchedule-` | ノードからテイントを削除 |

### ラベル付けとアノテーション：`kubectl label` / `kubectl annotate`

| コマンド | 操作 |
| --- | --- |
| `kubectl label pod web environment=production` | リソースにラベルを追加 |
| `kubectl label pod web environment-` | リソースからラベルを削除 |
| `kubectl annotate pod web description="Frontend web server"` | リソースにアノテーションを追加 |

```bash
# リソースにラベルを追加
kubectl label pod web environment=production
# リソースからラベルを削除
kubectl label pod web environment-
# リソースにアノテーションを追加
kubectl annotate pod web description="Frontend web server"
# ラベルでリソースを選択
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### プロキシと認証：`kubectl proxy` / `kubectl auth`

| コマンド | 操作 |
| --- | --- |
| `kubectl proxy --port=8080` | Kubernetes APIへのプロキシを開始 |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | ユーザーをなりすまし |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | ユーザー認証情報を表示 |

```bash
# Kubernetes APIへのプロキシを開始
kubectl proxy --port=8080
# ユーザーがアクションを実行できるか確認
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# ユーザーをなりすまし
kubectl get pods --as=system:serviceaccount:default:my-sa
# ユーザー認証情報を表示
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### ユーティリティコマンド

| コマンド | 操作 |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | 条件を待機 |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | テスト用に一時的なPodを実行 |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | 作成せずにリソースYAMLを生成 |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | 作成タイムスタンプでリソースをソート |

## パフォーマンスと監視

### リソースメトリック：`kubectl top`

| コマンド | 操作 |
| --- | --- |
| `kubectl top pods --containers=true` | コンテナのリソース使用量 |

```bash
# ノードのリソース使用量
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Podのリソース使用量
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# コンテナのリソース使用量
kubectl top pods --containers=true
```

### ヘルスチェックとステータス

| コマンド | 操作 |
| --- | --- |
| `kubectl rollout status deployment/web` | デプロイメントのロールアウトステータスを確認 |
| `kubectl get pods --field-selector=status.phase=Running` | Podの準備完了状態を確認 |
| `kubectl get componentstatuses` | クラスターコンポーネントのステータスを確認 |

```bash
# デプロイメントのロールアウトステータスを確認
kubectl rollout status deployment/web
# Podの準備完了状態を確認
kubectl get pods --field-selector=status.phase=Running
# リソースクォータを監視
kubectl get resourcequota
kubectl describe resourcequota
# クラスターコンポーネントのステータスを確認
kubectl get componentstatuses
```

### パフォーマンス最適化

| コマンド | 操作 |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | リソースのリクエストと制限を表示 |
| `kubectl get pdb` | Pod Disruption Budgetを確認 |
| `kubectl get hpa` | Horizontal Pod Autoscalerを確認 |
| `kubectl get networkpolicy` | ネットワークポリシーを確認 |

### バックアップとリカバリ

| コマンド | 操作 |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | ネームスペース内のすべてのリソースをバックアップ |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | 特定のリソースをエクスポート |

```bash
# ネームスペース内のすべてのリソースをバックアップ
kubectl get all -o yaml -n default > backup.yaml
# 特定のリソースをエクスポート
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# バックアップ用のすべてのリソース名を一覧表示
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## 設定とコンテキスト管理

### コンテキスト管理

<!-- quick: kubectl config current-context -->

| コマンド | 操作 |
| --- | --- |
| `kubectl config current-context` | 現在のコンテキストを表示 |
| `kubectl config get-contexts` | すべてのコンテキストを一覧表示 |
| `kubectl config use-context my-cluster` | コンテキストを切り替え |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | 新しいコンテキストを作成 |

### Kubeconfig 管理

| コマンド | 操作 |
| --- | --- |
| `kubectl config view` | 複数のクラスターで kubectl が動作するように設定します。 |

```bash
# マージされたkubeconfigを表示
kubectl config view
# クラスター情報を設定
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# ユーザー認証情報を設定
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# kubeconfigファイルをマージ
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### デフォルト設定

| コマンド | 操作 |
| --- | --- |
| `kubectl config current-context` | kubectl 操作のデフォルトのネームスペースと環境設定を行います。 |

```bash
# 現在のコンテキストのデフォルトネームスペースを設定
kubectl config set-context --current --namespace=
# 設定の詳細を表示
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## ベストプラクティスとヒント

### コマンド効率化

| コマンド | 操作 |
| --- | --- |
| `alias k=kubectl` | 日々の操作を高速化するためのショートカットとエイリアス。 |

```bash
# 一般的なkubectlエイリアス
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# リソースの短縮名を使用
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# 変更を監視
kubectl get pods --watch
kubectl get events --watch
```

### リソース選択

| コマンド | 操作 |
| --- | --- |
| `kubectl get pods -l app=web` | リソースを選択しフィルタリングするための効率的な方法。 |

```bash
# ラベルで選択
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# フィールドで選択
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# セレクターの組み合わせ
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### 出力形式

| コマンド | 操作 |
| --- | --- |
| `kubectl get pods -o wide` | 読みやすさや処理のためにコマンド出力をカスタマイズします。 |

```bash
# 異なる出力形式
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# カスタム列
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# JSONPathクエリ
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### 安全性と検証

| コマンド | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 変更をプレビューするためのドライラン |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | 設定の検証 |
| `kubectl diff -f deployment.yaml` | 適用前の差分を表示 |
| `kubectl delete pod web --grace-period=0 --force` | グレース期間を指定して強制削除 |

## 関連リンク

- [Docker チートシート](./docker.md)
- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [Ansible チートシート](./ansible.md)
- [Git チートシート](./git.md)
- [Red Hat Enterprise Linux チートシート](./rhel.md)
- [サイバーセキュリティ チートシート](./cybersecurity.md)
- [jq チートシート](./jq.md)
