---
reference: commands
title: 'Kubernetes 命令速查表 | LabEx'
description: '先确认 kubectl 当前连接的集群，再跨命名空间查找 Pod，查看部署、服务和最近的事件。'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Kubernetes 命令速查表

> [通过动手实验练习 Kubernetes 命令](https://labex.io/zh/learn/kubernetes)
>
> 将此 Kubernetes 命令速查表作为 kubectl 工作流的快速参考：集群访问、Pod、Deployment、Service、Ingress、命名空间、ConfigMap、Secret、日志、exec、扩缩容、发布、资源检查和故障排查。

## 安装与设置

### 安装 kubectl

| 命令 | 操作 |
| --- | --- |
| `brew install kubectl` | 使用 Homebrew (macOS) |
| `choco install kubernetes-cli` | 使用 Chocolatey (Windows) |

```bash
# 使用 Homebrew (macOS)
brew install kubectl
# Linux (官方二进制文件)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# 使用 Chocolatey (Windows)
choco install kubernetes-cli
```

### 验证安装

| 命令 | 操作 |
| --- | --- |
| `kubectl version --client` | 检查 kubectl 版本 |
| `kubectl version` | 检查客户端和服务器版本 |
| `kubectl cluster-info` | 获取集群信息 |

### 配置 kubectl

| 命令 | 操作 |
| --- | --- |
| `kubectl config view` | 查看当前配置 |
| `kubectl config get-contexts` | 列出所有上下文 |
| `kubectl config use-context my-cluster` | 切换到特定上下文 |
| `kubectl config set-context --current --namespace=my-namespace` | 设置默认命名空间 |

### Minikube 设置

| 命令 | 操作 |
| --- | --- |
| `minikube start` | 启动 Minikube |
| `minikube status` | 检查状态 |
| `minikube dashboard` | 访问仪表板 |
| `minikube stop` | 停止集群 |

## 基本命令与集群信息

### 集群信息：`kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| 命令 | 操作 |
| --- | --- |
| `kubectl cluster-info` | 获取集群信息 |
| `kubectl config view` | 查看集群配置 |
| `kubectl api-resources` | 检查可用的 API 资源 |
| `kubectl api-versions` | 显示支持的 API 版本 |

### 节点管理：`kubectl get nodes`

<!-- quick: kubectl get nodes -->

| 命令 | 操作 |
| --- | --- |
| `kubectl get nodes` | 列出所有节点 |
| `kubectl get nodes -o wide` | 详细的节点信息 |
| `kubectl describe node worker-1` | 描述特定节点 |
| `kubectl top nodes` | 获取节点资源使用情况 |

### 命名空间操作：`kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| 命令 | 操作 |
| --- | --- |
| `kubectl get namespaces` | 列出所有命名空间 |
| `kubectl create namespace my-namespace` | 创建一个命名空间 |
| `kubectl delete namespace my-namespace` | 删除一个命名空间 |
| `kubectl get all -n my-namespace` | 获取特定命名空间中的资源 |

:::quiz kubernetes-namespace-1
Kubernetes 命名空间的主要目的是什么？

- [ ] 提高集群性能
- [x] 在集群内组织和隔离资源
- [ ] 将集群连接在一起
- [ ] 存储容器镜像

命名空间提供了一种在多个用户或团队之间划分集群资源的方式。它们有助于组织资源并为名称提供范围，允许您在不同的命名空间中使用相同名称的资源。
:::

## Pod 管理

### 创建与运行 Pod: `kubectl run` / `kubectl create`

| 命令 | 操作 |
| --- | --- |
| `kubectl run nginx --image=nginx` | 运行一个简单的 Pod |
| `kubectl create -f pod.yaml` | 从 YAML 文件创建 Pod |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | 使用命令运行 Pod |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | 创建 Job |

### 查看 Pod 信息：`kubectl get pods`

<!-- quick: kubectl get pods -A -->

| 命令 | 操作 |
| --- | --- |
| `kubectl get pods` | 列出默认命名空间中的所有 Pod |
| `kubectl get pods -o wide` | 使用更多细节列出 Pod |
| `kubectl get pods --all-namespaces` | 列出所有命名空间中的 Pod |
| `kubectl get pods --watch` | 监视 Pod 状态变化 |

:::quiz kubernetes-pods-1
`kubectl get pods --all-namespaces` 的作用是什么？

- [ ] 仅列出正在运行的 Pod
- [ ] 列出默认命名空间中的 Pod
- [x] 列出集群中所有命名空间中的 Pod
- [ ] 删除所有 Pod

`--all-namespaces` 标志 (或 `-A`) 会显示所有命名空间中的 Pod，而不仅仅是默认命名空间。这对于集群范围的可见性非常有用。
:::

### Pod 详情：`kubectl describe pod`

| 命令 | 操作 |
| --- | --- |
| `kubectl describe pod web` | 描述特定 Pod |
| `kubectl describe pod web -n default` | 描述特定命名空间中的 Pod |

### Pod 操作：`kubectl exec` / `kubectl delete`

| 命令 | 操作 |
| --- | --- |
| `kubectl logs web` | 获取 Pod 日志 |
| `kubectl logs -f web` | 实时跟踪日志 |
| `kubectl exec -it web -- /bin/bash` | 在 Pod 中执行命令 |
| `kubectl exec -it web -c nginx -- sh` | 在特定容器中执行命令 |
| `kubectl delete pod web` | 删除一个 Pod |
| `kubectl delete pod web --grace-period=0 --force` | 强制删除一个 Pod |

## Deployment 与 ReplicaSet

### 创建 Deployment: `kubectl create deployment`

| 命令 | 操作 |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | 创建 Deployment |
| `kubectl create deployment webapp --image=nginx --replicas=3` | 创建带有副本数的 Deployment |
| `kubectl apply -f deployment.yaml` | 从 YAML 文件创建 |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | 将 Deployment 暴露为 Service |

:::quiz kubernetes-deployment-1
Kubernetes Deployment 的主要目的是什么？

- [x] 管理和维护所需数量的 Pod 副本
- [ ] 将 Pod 暴露给外部流量
- [ ] 存储配置数据
- [ ] 管理集群节点

Deployment 管理 ReplicaSet，后者确保指定数量的 Pod 副本正在运行。它提供声明式更新、滚动更新和回滚功能。
:::

### 管理 Deployment: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| 命令 | 操作 |
| --- | --- |
| `kubectl get deployments` | 列出 Deployment |
| `kubectl describe deployment nginx` | 描述 Deployment |
| `kubectl edit deployment nginx` | 编辑 Deployment |
| `kubectl delete deployment nginx` | 删除 Deployment |

### 伸缩：`kubectl scale`

| 命令 | 操作 |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | 伸缩 Deployment |
| `kubectl scale rs web-rs --replicas=3` | 伸缩 ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | 自动伸缩 Deployment |

:::quiz kubernetes-scale-1
`kubectl scale deployment nginx --replicas=5` 会执行什么操作？

- [ ] 创建 5 个新的 Deployment
- [x] 将 nginx Deployment 伸缩到运行 5 个 Pod 副本
- [ ] 从 Deployment 中删除 5 个 Pod
- [ ] 更新 Deployment 镜像

`scale` 命令用于调整 Deployment 的副本数量。此命令确保 nginx Deployment 运行正好 5 个 Pod 副本，根据需要创建或删除 Pod。
:::

### 滚动更新：`kubectl rollout`

| 命令 | 操作 |
| --- | --- |
| `kubectl rollout status deployment/nginx` | 检查滚动更新状态 |
| `kubectl rollout history deployment/nginx` | 查看滚动更新历史 |
| `kubectl rollout undo deployment/nginx` | 回滚到上一个版本 |
| `kubectl rollout undo deployment/nginx --to-revision=2` | 回滚到特定修订版本 |

## Service 与网络

### 暴露 Service: `kubectl expose`

| 命令 | 操作 |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | 将 Deployment 暴露为 ClusterIP Service |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | 暴露为 NodePort Service |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | 暴露为 LoadBalancer |
| `kubectl apply -f service.yaml` | 从 YAML 创建 Service |

:::quiz kubernetes-service-1
使用 `kubectl expose` 时的默认 Service 类型是什么？

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP 是默认的 Service 类型。它在集群内部 IP 上暴露 Service，使其只能在集群内部访问。NodePort 和 LoadBalancer 类型提供外部访问。
:::

### 服务发现：`kubectl get services`

<!-- quick: kubectl get services -->

| 命令 | 操作 |
| --- | --- |
| `kubectl get services` | 列出所有 Service |
| `kubectl get svc -o wide` | 使用更多细节列出 Service |
| `kubectl describe service nginx` | 描述特定 Service |
| `kubectl get endpoints` | 获取 Service 端点 |

### 端口转发：`kubectl port-forward`

| 命令 | 操作 |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | 将 Pod 端口转发到本地机器 |
| `kubectl port-forward svc/web 8080:80` | 转发 Service 端口 |
| `kubectl port-forward deployment/web 8080:80` | 转发 Deployment 端口 |
| `kubectl port-forward pod/web 8080:80 8443:443` | 转发多个端口 |

### Ingress 管理

| 命令 | 操作 |
| --- | --- |
| `kubectl get ingress` | 列出 Ingress 资源 |
| `kubectl describe ingress web` | 描述 Ingress |
| `kubectl apply -f ingress.yaml` | 从 YAML 创建 Ingress |

## ConfigMaps 与 Secrets

### ConfigMaps: `kubectl create configmap`

| 命令 | 操作 |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | 从字面量创建 ConfigMap |
| `kubectl create configmap app-config --from-file=app.properties` | 从文件创建 |
| `kubectl create configmap app-config --from-file=config/` | 从目录创建 |

### ConfigMap 用法

| 命令 | 操作 |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | 获取 ConfigMap YAML |
| `kubectl edit configmap app-config` | 编辑 ConfigMap |
| `kubectl delete configmap app-config` | 删除 ConfigMap |

```bash
# 查看 ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# 获取 ConfigMap YAML
kubectl get configmap app-config -o yaml
# 编辑 ConfigMap
kubectl edit configmap app-config
# 删除 ConfigMap
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| 命令 | 操作 |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | 创建通用 Secret |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | 从文件创建 Secret |

```bash
# 创建通用 Secret
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# 从文件创建 Secret
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# 创建 Docker 注册表 Secret
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Secret 管理

| 命令 | 操作 |
| --- | --- |
| `kubectl get secrets` | 列出 Secret |
| `kubectl describe secret db-secret` | 描述 Secret (值被隐藏) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | 解码 Secret 值 |
| `kubectl delete secret db-secret` | 删除 Secret |

## 存储与卷

### Persistent Volumes: `kubectl get pv`

| 命令 | 操作 |
| --- | --- |
| `kubectl get pv` | 列出持久卷 |
| `kubectl describe pv my-pv` | 描述持久卷 |
| `kubectl apply -f persistent-volume.yaml` | 从 YAML 创建 PV |
| `kubectl delete pv my-pv` | 删除持久卷 |

### Persistent Volume Claims: `kubectl get pvc`

| 命令 | 操作 |
| --- | --- |
| `kubectl get pvc` | 列出 PVC |
| `kubectl describe pvc my-pvc` | 描述 PVC |
| `kubectl apply -f pvc.yaml` | 从 YAML 创建 PVC |
| `kubectl delete pvc my-pvc` | 删除 PVC |

### Storage Classes

| 命令 | 操作 |
| --- | --- |
| `kubectl get storageclass` | 列出存储类 |
| `kubectl describe storageclass standard` | 描述存储类 |

```bash
# 列出存储类
kubectl get storageclass
# 描述存储类
kubectl describe storageclass standard
# 设置默认存储类
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### 卷操作

| 命令 | 操作 |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | 检查 Pod 中的卷挂载 |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | 列出 Pod 中的卷 |

## 故障排除与调试

### 日志与事件：`kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| 命令 | 操作 |
| --- | --- |
| `kubectl logs web` | 查看 Pod 日志 |
| `kubectl logs -f web` | 实时跟踪日志 |
| `kubectl logs web --previous` | 查看上一个容器的日志 |
| `kubectl logs web -c nginx` | 查看特定容器的日志 |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | 查看集群事件 |

### 资源检查：`kubectl describe`

| 命令 | 操作 |
| --- | --- |
| `kubectl describe pod web` | 描述 Pod |
| `kubectl describe deployment nginx` | 描述 Deployment |
| `kubectl describe service nginx` | 描述 Service |
| `kubectl describe node worker-1` | 描述节点 |

### 资源使用率：`kubectl top`

| 命令 | 操作 |
| --- | --- |
| `kubectl top nodes` | 查看节点资源使用情况 |
| `kubectl top pods` | 查看 Pod 资源使用情况 |
| `kubectl top pods -n default` | 查看命名空间中的 Pod 资源使用情况 |
| `kubectl top pods --sort-by=cpu` | 按 CPU 使用率排序 Pod |

### 交互式调试：`kubectl exec` / `kubectl debug`

| 命令 | 操作 |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | 执行交互式 shell |
| `kubectl debug web -it --image=busybox` | 使用临时容器进行调试 (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | 从 Pod 复制文件 |
| `kubectl cp ./local-file web:/path/to/destination` | 复制文件到 Pod |

## 资源管理

### 应用资源：`kubectl apply`

| 命令 | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yaml` | 应用单个文件 |
| `kubectl apply -f deployment.yaml -f service.yaml` | 应用多个文件 |
| `kubectl apply -f ./k8s-configs/` | 应用整个目录 |
| `kubectl apply -f https://example.com/manifest.yaml` | 从 URL 应用 |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 显示将要应用的内容 (试运行) |

### 资源操作：`kubectl get` / `kubectl delete`

| 命令 | 操作 |
| --- | --- |
| `kubectl get all` | 获取命名空间中的所有资源 |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName` | 使用自定义列获取资源 |

```bash
# 获取命名空间中的所有资源
kubectl get all
# 使用自定义列获取资源
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# 以 JSON/YAML 格式获取资源
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# 删除资源
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### 资源编辑：`kubectl edit` / `kubectl patch`

| 命令 | 操作 |
| --- | --- |
| `kubectl edit deployment nginx` | 交互式编辑资源 |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | 使用战略合并补丁 |
| `kubectl replace -f updated-deployment.yaml` | 完全替换资源 |

```bash
# 交互式编辑资源
kubectl edit deployment nginx
# 使用战略合并补丁
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# 使用 JSON 合并补丁
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# 完全替换资源
kubectl replace -f updated-deployment.yaml
```

### 资源验证：`kubectl diff` / `kubectl explain`

| 命令 | 操作 |
| --- | --- |
| `kubectl diff -f deployment.yaml` | 在应用前显示差异 |
| `kubectl explain pod.spec.containers` | 解释资源结构 |
| `kubectl explain deployment --recursive` | 递归解释 |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | 验证资源而不应用 |

## 高级操作

### 节点管理：`kubectl cordon` / `kubectl drain`

| 命令 | 操作 |
| --- | --- |
| `kubectl cordon worker-1` | 标记节点为不可调度 |
| `kubectl uncordon worker-1` | 标记节点为可调度 |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | 疏散节点以进行维护 |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | 向节点添加污点 |
| `kubectl taint nodes worker-1 key:NoSchedule-` | 移除节点污点 |

### 标签与注解：`kubectl label` / `kubectl annotate`

| 命令 | 操作 |
| --- | --- |
| `kubectl label pod web environment=production` | 向资源添加标签 |
| `kubectl label pod web environment-` | 从资源移除标签 |
| `kubectl annotate pod web description="Frontend web server"` | 向资源添加注解 |

```bash
# 向资源添加标签
kubectl label pod web environment=production
# 从资源移除标签
kubectl label pod web environment-
# 向资源添加注解
kubectl annotate pod web description="Frontend web server"
# 按标签选择资源
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### 代理与认证：`kubectl proxy` / `kubectl auth`

| 命令 | 操作 |
| --- | --- |
| `kubectl proxy --port=8080` | 启动代理访问 Kubernetes API |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | 模拟用户 |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | 查看用户认证信息 |

```bash
# 启动代理访问 Kubernetes API
kubectl proxy --port=8080
# 检查用户是否可以执行操作
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# 模拟用户
kubectl get pods --as=system:serviceaccount:default:my-sa
# 查看用户认证信息
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### 实用命令

| 命令 | 操作 |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | 等待条件满足 |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | 运行临时 Pod 进行测试 |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | 在不创建的情况下生成资源 YAML |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | 按创建时间排序资源 |

## 性能与监控

### 资源指标：`kubectl top`

| 命令 | 操作 |
| --- | --- |
| `kubectl top pods --containers=true` | 容器资源使用情况 |

```bash
# 节点资源使用情况
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Pod 资源使用情况
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# 容器资源使用情况
kubectl top pods --containers=true
```

### 健康检查与状态

| 命令 | 操作 |
| --- | --- |
| `kubectl rollout status deployment/web` | 检查 Deployment 滚动更新状态 |
| `kubectl get pods --field-selector=status.phase=Running` | 检查 Pod 就绪状态 |
| `kubectl get componentstatuses` | 检查集群组件状态 |

```bash
# 检查 Deployment 滚动更新状态
kubectl rollout status deployment/web
# 检查 Pod 就绪状态
kubectl get pods --field-selector=status.phase=Running
# 监控资源配额
kubectl get resourcequota
kubectl describe resourcequota
# 检查集群组件状态
kubectl get componentstatuses
```

### 性能优化

| 命令 | 操作 |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | 查看资源请求和限制 |
| `kubectl get pdb` | 检查 Pod 中断预算 |
| `kubectl get hpa` | 查看水平 Pod 自动伸缩器 |
| `kubectl get networkpolicy` | 检查网络策略 |

### 备份与恢复

| 命令 | 操作 |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | 备份命名空间中的所有资源 |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | 导出特定资源 |

```bash
# 备份命名空间中的所有资源
kubectl get all -o yaml -n default > backup.yaml
# 导出特定资源
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# 列出所有资源以供备份
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## 配置与上下文管理

### 上下文管理

<!-- quick: kubectl config current-context -->

| 命令 | 操作 |
| --- | --- |
| `kubectl config current-context` | 查看当前上下文 |
| `kubectl config get-contexts` | 列出所有上下文 |
| `kubectl config use-context my-cluster` | 切换上下文 |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | 创建新上下文 |

### Kubeconfig 管理

| 命令 | 操作 |
| --- | --- |
| `kubectl config view` | 配置 kubectl 以便与多个集群协同工作。 |

```bash
# 查看合并后的 kubeconfig
kubectl config view
# 设置集群信息
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# 设置用户凭证
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# 合并 kubeconfig 文件
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### 默认设置

| 命令 | 操作 |
| --- | --- |
| `kubectl config current-context` | 为 kubectl 操作设置默认命名空间和首选项。 |

```bash
# 为当前上下文设置默认命名空间
kubectl config set-context --current --namespace=
# 查看配置详情
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## 最佳实践与技巧

### 命令效率

| 命令 | 操作 |
| --- | --- |
| `alias k=kubectl` | 用于加快日常操作的快捷方式和别名。 |

```bash
# 常见的 kubectl 别名
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# 使用资源的短名称
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# 监视资源变化
kubectl get pods --watch
kubectl get events --watch
```

### 资源选择

| 命令 | 操作 |
| --- | --- |
| `kubectl get pods -l app=web` | 高效选择和过滤资源的方法。 |

```bash
# 按标签选择
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# 按字段选择
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# 组合选择器
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### 输出格式化

| 命令 | 操作 |
| --- | --- |
| `kubectl get pods -o wide` | 自定义命令输出以提高可读性和处理性。 |

```bash
# 不同输出格式
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# 自定义列
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# JSONPath 查询
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### 安全与验证

| 命令 | 操作 |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 试运行以预览更改 |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | 验证配置 |
| `kubectl diff -f deployment.yaml` | 在应用前显示差异 |
| `kubectl delete pod web --grace-period=0 --force` | 强制删除，设置宽限期 |

## 相关链接

- [Docker 速查表](./docker.md)
- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [DevOps 速查表](./devops.md)
- [Ansible 速查表](./ansible.md)
- [Git 速查表](./git.md)
- [Red Hat Enterprise Linux 速查表](./rhel.md)
- [网络安全速查表](./cybersecurity.md)
- [jq 速查表](./jq.md)
