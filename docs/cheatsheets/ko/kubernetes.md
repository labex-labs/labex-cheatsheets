---
reference: commands
title: 'Kubernetes 명령어 치트 시트 | LabEx'
description: 'kubectl의 현재 컨텍스트를 확인하고 모든 네임스페이스의 Pod, 배포, 서비스와 최근 이벤트를 살펴보세요.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Kubernetes 명령어 치트 시트

> [실습으로 Kubernetes 명령어 연습하기](https://labex.io/ko/learn/kubernetes)
>
> 이 Kubernetes 명령어 치트 시트를 kubectl 워크플로우의 빠른 참고 자료로 활용하세요. 클러스터 접근, Pod, Deployment, Service, Ingress, 네임스페이스, ConfigMap, Secret, 로그, exec, 스케일링, 롤아웃, 리소스 검사 및 문제 해결을 다룹니다.

## 설치 및 설정 (Installation & Setup)

### kubectl 설치

| 명령어 | 작업 |
| --- | --- |
| `brew install kubectl` | macOS with Homebrew |
| `choco install kubernetes-cli` | Windows with Chocolatey |

```bash
# macOS with Homebrew
brew install kubectl
# Linux (공식 바이너리)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows with Chocolatey
choco install kubernetes-cli
```

### 설치 확인

| 명령어 | 작업 |
| --- | --- |
| `kubectl version --client` | kubectl 버전 확인 |
| `kubectl version` | 클라이언트 및 서버 버전 모두 확인 |
| `kubectl cluster-info` | 클러스터 정보 가져오기 |

### kubectl 구성

| 명령어 | 작업 |
| --- | --- |
| `kubectl config view` | 현재 구성 보기 |
| `kubectl config get-contexts` | 모든 컨텍스트 나열 |
| `kubectl config use-context my-cluster` | 컨텍스트 전환 |
| `kubectl config set-context --current --namespace=my-namespace` | 기본 네임스페이스 설정 |

### Minikube 설정

| 명령어 | 작업 |
| --- | --- |
| `minikube start` | Minikube 시작 |
| `minikube status` | 상태 확인 |
| `minikube dashboard` | 대시보드 액세스 |
| `minikube stop` | 클러스터 중지 |

## 기본 명령어 및 클러스터 정보 (Basic Commands & Cluster Info)

### 클러스터 정보: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl cluster-info` | 클러스터 정보 가져오기 |
| `kubectl config view` | 클러스터 구성 보기 |
| `kubectl api-resources` | 사용 가능한 API 리소스 확인 |
| `kubectl api-versions` | 지원되는 API 버전 표시 |

### 노드 관리: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl get nodes` | 모든 노드 나열 |
| `kubectl get nodes -o wide` | 상세 노드 정보 |
| `kubectl describe node worker-1` | 특정 노드 설명 |
| `kubectl top nodes` | 노드 리소스 사용량 가져오기 |

### 네임스페이스 작업: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl get namespaces` | 모든 네임스페이스 나열 |
| `kubectl create namespace my-namespace` | 네임스페이스 생성 |
| `kubectl delete namespace my-namespace` | 네임스페이스 삭제 |
| `kubectl get all -n my-namespace` | 특정 네임스페이스의 리소스 가져오기 |

:::quiz kubernetes-namespace-1
Kubernetes 네임스페이스의 주요 목적은 무엇입니까?

- [ ] 클러스터 성능 향상
- [x] 클러스터 내 리소스 구성 및 격리
- [ ] 클러스터 연결
- [ ] 컨테이너 이미지 저장

네임스페이스는 여러 사용자 또는 팀 간에 클러스터 리소스를 분할하는 방법을 제공합니다. 리소스를 구성하고 이름에 대한 범위를 제공하여 서로 다른 네임스페이스에서 동일한 이름을 가진 리소스를 가질 수 있도록 돕습니다.
:::

## 파드 관리 (Pod Management)

### 파드 생성 및 실행: `kubectl run` / `kubectl create`

| 명령어 | 작업 |
| --- | --- |
| `kubectl run nginx --image=nginx` | 간단한 파드 실행 |
| `kubectl create -f pod.yaml` | YAML 파일에서 파드 생성 |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | 명령어를 사용하여 파드 실행 |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | 작업 생성 |

### 파드 정보 보기: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl get pods` | 기본 네임스페이스의 모든 파드 나열 |
| `kubectl get pods -o wide` | 더 자세한 정보로 파드 나열 |
| `kubectl get pods --all-namespaces` | 모든 네임스페이스의 파드 나열 |
| `kubectl get pods --watch` | 파드 상태 변경 감시 |

:::quiz kubernetes-pods-1
`kubectl get pods --all-namespaces`는 무엇을 합니까?

- [ ] 실행 중인 파드만 나열
- [ ] 기본 네임스페이스의 파드 나열
- [x] 클러스터의 모든 네임스페이스에 걸쳐 파드 나열
- [ ] 모든 파드 삭제

`--all-namespaces` 플래그 (또는 `-A`) 는 기본 네임스페이스뿐만 아니라 모든 네임스페이스의 파드를 표시합니다. 이는 클러스터 전체 가시성에 유용합니다.
:::

### 파드 세부 정보: `kubectl describe pod`

| 명령어 | 작업 |
| --- | --- |
| `kubectl describe pod web` | 특정 파드 설명 |
| `kubectl describe pod web -n default` | 특정 네임스페이스의 파드 설명 |

### 파드 작업: `kubectl exec` / `kubectl delete`

| 명령어 | 작업 |
| --- | --- |
| `kubectl logs web` | 파드 로그 가져오기 |
| `kubectl logs -f web` | 실시간으로 로그 추적 |
| `kubectl exec -it web -- /bin/bash` | 파드 내에서 명령 실행 |
| `kubectl exec -it web -c nginx -- sh` | 특정 컨테이너에서 명령 실행 |
| `kubectl delete pod web` | 파드 삭제 |
| `kubectl delete pod web --grace-period=0 --force` | 파드 강제 삭제 |

## 배포 및 레플리카셋 (Deployments & ReplicaSets)

### 배포 생성: `kubectl create deployment`

| 명령어 | 작업 |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | 배포 생성 |
| `kubectl create deployment webapp --image=nginx --replicas=3` | 복제본 수로 배포 생성 |
| `kubectl apply -f deployment.yaml` | YAML 파일에서 생성 |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | 서비스를 통해 배포 노출 |

:::quiz kubernetes-deployment-1
Kubernetes 배포 (Deployment) 의 주요 목적은 무엇입니까?

- [x] 원하는 수의 파드 복제본을 관리 및 유지
- [ ] 파드를 외부 트래픽에 노출
- [ ] 구성 데이터 저장
- [ ] 클러스터 노드 관리

배포는 지정된 수의 파드 복제본이 실행되도록 보장하는 ReplicaSet 을 관리합니다. 선언적 업데이트, 롤링 업데이트 및 롤백 기능을 제공합니다.
:::

### 배포 관리: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl get deployments` | 배포 나열 |
| `kubectl describe deployment nginx` | 배포 설명 |
| `kubectl edit deployment nginx` | 배포 편집 |
| `kubectl delete deployment nginx` | 배포 삭제 |

### 스케일링: `kubectl scale`

| 명령어 | 작업 |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | 배포 스케일 조정 |
| `kubectl scale rs web-rs --replicas=3` | 레플리카셋 스케일 조정 |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | 배포 자동 스케일 조정 |

:::quiz kubernetes-scale-1
`kubectl scale deployment nginx --replicas=5`는 무엇을 합니까?

- [ ] 새 배포 5 개 생성
- [x] nginx 배포를 5 개의 파드 복제본으로 스케일 조정
- [ ] 배포에서 파드 5 개 삭제
- [ ] 배포 이미지 업데이트

`scale` 명령어는 배포의 복제본 수를 조정합니다. 이 명령어는 필요에 따라 파드를 생성하거나 삭제하여 nginx 배포가 정확히 5 개의 파드 복제본을 실행하도록 보장합니다.
:::

### 롤링 업데이트: `kubectl rollout`

| 명령어 | 작업 |
| --- | --- |
| `kubectl rollout status deployment/nginx` | 배포 롤아웃 상태 확인 |
| `kubectl rollout history deployment/nginx` | 롤아웃 기록 보기 |
| `kubectl rollout undo deployment/nginx` | 이전 버전으로 롤백 |
| `kubectl rollout undo deployment/nginx --to-revision=2` | 특정 리비전으로 롤백 |

## 서비스 및 네트워킹 (Services & Networking)

### 서비스 노출: `kubectl expose`

| 명령어 | 작업 |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | 배포를 ClusterIP 서비스로 노출 |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | NodePort 서비스로 노출 |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | LoadBalancer로 노출 |
| `kubectl apply -f service.yaml` | YAML에서 서비스 생성 |

:::quiz kubernetes-service-1
`kubectl expose`를 사용할 때 기본 서비스 유형은 무엇입니까?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP 가 기본 서비스 유형입니다. 이는 클러스터 내부 IP 에서 서비스를 노출하여 클러스터 내에서만 액세스할 수 있도록 합니다. NodePort 및 LoadBalancer 유형은 외부 액세스를 제공합니다.
:::

### 서비스 검색: `kubectl get services`

<!-- quick: kubectl get services -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl get services` | 모든 서비스 나열 |
| `kubectl get svc -o wide` | 더 자세한 정보로 서비스 나열 |
| `kubectl describe service nginx` | 특정 서비스 설명 |
| `kubectl get endpoints` | 서비스 엔드포인트 가져오기 |

### 포트 포워딩: `kubectl port-forward`

| 명령어 | 작업 |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | 파드 포트를 로컬 머신으로 포워딩 |
| `kubectl port-forward svc/web 8080:80` | 서비스 포트 포워딩 |
| `kubectl port-forward deployment/web 8080:80` | 배포 포트 포워딩 |
| `kubectl port-forward pod/web 8080:80 8443:443` | 여러 포트 포워딩 |

### Ingress 관리

| 명령어 | 작업 |
| --- | --- |
| `kubectl get ingress` | ingress 리소스 나열 |
| `kubectl describe ingress web` | ingress 설명 |
| `kubectl apply -f ingress.yaml` | YAML에서 ingress 생성 |

## ConfigMaps 및 Secrets

### ConfigMaps: `kubectl create configmap`

| 명령어 | 작업 |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | 리터럴에서 ConfigMap 생성 |
| `kubectl create configmap app-config --from-file=app.properties` | 파일에서 생성 |
| `kubectl create configmap app-config --from-file=config/` | 디렉토리에서 생성 |

### ConfigMap 사용

| 명령어 | 작업 |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | ConfigMap YAML 가져오기 |
| `kubectl edit configmap app-config` | ConfigMap 편집 |
| `kubectl delete configmap app-config` | ConfigMap 삭제 |

```bash
# ConfigMap 보기
kubectl get configmaps
kubectl describe configmap app-config
# ConfigMap YAML 가져오기
kubectl get configmap app-config -o yaml
# ConfigMap 편집
kubectl edit configmap app-config
# ConfigMap 삭제
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| 명령어 | 작업 |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | 일반 비밀 생성 |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | 파일에서 비밀 생성 |

```bash
# 일반 비밀 생성
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# 파일에서 비밀 생성
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# 도커 레지스트리 비밀 생성
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Secret 관리

| 명령어 | 작업 |
| --- | --- |
| `kubectl get secrets` | 비밀 나열 |
| `kubectl describe secret db-secret` | 비밀 설명 (값은 숨겨짐) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | 비밀 값 디코딩 |
| `kubectl delete secret db-secret` | 비밀 삭제 |

## 스토리지 및 볼륨 (Storage & Volumes)

### 영구 볼륨: `kubectl get pv`

| 명령어 | 작업 |
| --- | --- |
| `kubectl get pv` | 영구 볼륨 나열 |
| `kubectl describe pv my-pv` | 영구 볼륨 설명 |
| `kubectl apply -f persistent-volume.yaml` | YAML에서 PV 생성 |
| `kubectl delete pv my-pv` | 영구 볼륨 삭제 |

### 영구 볼륨 클레임: `kubectl get pvc`

| 명령어 | 작업 |
| --- | --- |
| `kubectl get pvc` | PVC 나열 |
| `kubectl describe pvc my-pvc` | PVC 설명 |
| `kubectl apply -f pvc.yaml` | YAML에서 PVC 생성 |
| `kubectl delete pvc my-pvc` | PVC 삭제 |

### 스토리지 클래스: `kubectl get storageclass`

| 명령어 | 작업 |
| --- | --- |
| `kubectl get storageclass` | 스토리지 클래스 나열 |
| `kubectl describe storageclass standard` | 스토리지 클래스 설명 |

```bash
# 스토리지 클래스 나열
kubectl get storageclass
# 스토리지 클래스 설명
kubectl describe storageclass standard
# 기본 스토리지 클래스 설정
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### 볼륨 작업

| 명령어 | 작업 |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | 파드에서 볼륨 마운트 확인 |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | 파드의 볼륨 나열 |

## 문제 해결 및 디버깅 (Troubleshooting & Debugging)

### 로그 및 이벤트: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl logs web` | 파드 로그 보기 |
| `kubectl logs -f web` | 실시간으로 로그 추적 |
| `kubectl logs web --previous` | 이전 컨테이너 로그 보기 |
| `kubectl logs web -c nginx` | 특정 컨테이너 로그 보기 |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | 클러스터 이벤트 보기 |

### 리소스 검사: `kubectl describe`

| 명령어 | 작업 |
| --- | --- |
| `kubectl describe pod web` | 파드 설명 |
| `kubectl describe deployment nginx` | 배포 설명 |
| `kubectl describe service nginx` | 서비스 설명 |
| `kubectl describe node worker-1` | 노드 설명 |

### 리소스 사용량: `kubectl top`

| 명령어 | 작업 |
| --- | --- |
| `kubectl top nodes` | 노드 리소스 사용량 보기 |
| `kubectl top pods` | 파드 리소스 사용량 보기 |
| `kubectl top pods -n default` | 네임스페이스의 파드 리소스 사용량 보기 |
| `kubectl top pods --sort-by=cpu` | CPU 사용량별 파드 정렬 |

### 대화형 디버깅: `kubectl exec` / `kubectl debug`

| 명령어 | 작업 |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | 대화형 셸 액세스 |
| `kubectl debug web -it --image=busybox` | 임시 컨테이너로 디버깅 (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | 파드에서 파일 복사 |
| `kubectl cp ./local-file web:/path/to/destination` | 파드로 파일 복사 |

## 리소스 관리 (Resource Management)

### 리소스 적용: `kubectl apply`

| 명령어 | 작업 |
| --- | --- |
| `kubectl apply -f deployment.yaml` | 단일 파일 적용 |
| `kubectl apply -f deployment.yaml -f service.yaml` | 여러 파일 적용 |
| `kubectl apply -f ./k8s-configs/` | 전체 디렉토리 적용 |
| `kubectl apply -f https://example.com/manifest.yaml` | URL에서 적용 |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 적용될 내용 표시 (드라이 런) |

### 리소스 작업: `kubectl get` / `kubectl delete`

| 명령어 | 작업 |
| --- | --- |
| `kubectl get all` | 네임스페이스의 모든 리소스 가져오기 |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | 사용자 지정 열로 리소스 가져오기 |

```bash
# 네임스페이스의 모든 리소스 가져오기
kubectl get all
# 사용자 지정 열로 리소스 가져오기
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# JSON/YAML로 리소스 가져오기
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# 리소스 삭제
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### 리소스 편집: `kubectl edit` / `kubectl patch`

| 명령어 | 작업 |
| --- | --- |
| `kubectl edit deployment nginx` | 리소스 대화형 편집 |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | 전략적 병합으로 리소스 패치 |
| `kubectl replace -f updated-deployment.yaml` | 리소스를 완전히 교체 |

```bash
# 리소스 대화형 편집
kubectl edit deployment nginx
# 전략적 병합으로 리소스 패치
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# JSON 병합으로 패치
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# 리소스를 완전히 교체
kubectl replace -f updated-deployment.yaml
```

### 리소스 유효성 검사: `kubectl diff` / `kubectl explain`

| 명령어 | 작업 |
| --- | --- |
| `kubectl diff -f deployment.yaml` | 적용 전 차이점 표시 |
| `kubectl explain pod.spec.containers` | 리소스 구조 설명 |
| `kubectl explain deployment --recursive` | 예시와 함께 설명 |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | 적용 없이 리소스 유효성 검사 |

## 고급 작업 (Advanced Operations)

### 노드 관리: `kubectl cordon` / `kubectl drain`

| 명령어 | 작업 |
| --- | --- |
| `kubectl cordon worker-1` | 노드를 스케줄링 불가로 표시 |
| `kubectl uncordon worker-1` | 노드를 스케줄링 가능으로 표시 |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | 유지 관리를 위해 노드 비우기 |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | 노드에 톨(taint) 추가 |
| `kubectl taint nodes worker-1 key:NoSchedule-` | 노드에서 톨 제거 |

### 레이블 지정 및 주석: `kubectl label` / `kubectl annotate`

| 명령어 | 작업 |
| --- | --- |
| `kubectl label pod web environment=production` | 리소스에 레이블 추가 |
| `kubectl label pod web environment-` | 리소스에서 레이블 제거 |
| `kubectl annotate pod web description="Frontend web server"` | 리소스에 주석 추가 |

```bash
# 리소스에 레이블 추가
kubectl label pod web environment=production
# 리소스에서 레이블 제거
kubectl label pod web environment-
# 리소스에 주석 추가
kubectl annotate pod web description="Frontend web server"
# 레이블로 리소스 선택
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### 프록시 및 인증: `kubectl proxy` / `kubectl auth`

| 명령어 | 작업 |
| --- | --- |
| `kubectl proxy --port=8080` | Kubernetes API 프록시 시작 |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | 사용자 가장 |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | 사용자 인증 정보 보기 |

```bash
# Kubernetes API 프록시 시작
kubectl proxy --port=8080
# 사용자가 작업을 수행할 수 있는지 확인
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# 사용자 가장
kubectl get pods --as=system:serviceaccount:default:my-sa
# 사용자 인증 정보 보기
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### 유틸리티 명령어

| 명령어 | 작업 |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | 조건 대기 |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | 테스트를 위해 임시 파드 실행 |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | 생성 없이 리소스 YAML 생성 |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | 생성 타임스탬프별로 리소스 정렬 |

## 성능 및 모니터링 (Performance & Monitoring)

### 리소스 메트릭: `kubectl top`

| 명령어 | 작업 |
| --- | --- |
| `kubectl top pods --containers=true` | 컨테이너 리소스 사용량 |

```bash
# 노드 리소스 사용량
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# 파드 리소스 사용량
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# 컨테이너 리소스 사용량
kubectl top pods --containers=true
```

### 상태 확인 및 모니터링

| 명령어 | 작업 |
| --- | --- |
| `kubectl rollout status deployment/web` | 배포 롤아웃 상태 확인 |
| `kubectl get pods --field-selector=status.phase=Running` | 파드 준비 상태 확인 |
| `kubectl get componentstatuses` | 클러스터 구성 요소 상태 확인 |

```bash
# 배포 롤아웃 상태 확인
kubectl rollout status deployment/web
# 파드 준비 상태 확인
kubectl get pods --field-selector=status.phase=Running
# 리소스 쿼터 모니터링
kubectl get resourcequota
kubectl describe resourcequota
# 클러스터 구성 요소 상태 확인
kubectl get componentstatuses
```

### 성능 최적화

| 명령어 | 작업 |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | 리소스 요청 및 제한 보기 |
| `kubectl get pdb` | 파드 중단 예산 확인 |
| `kubectl get hpa` | 수평 파드 자동 스케일러 보기 |
| `kubectl get networkpolicy` | 네트워크 정책 확인 |

### 백업 및 복구

| 명령어 | 작업 |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | 네임스페이스의 모든 리소스 백업 |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | 특정 리소스 내보내기 |

```bash
# 네임스페이스의 모든 리소스 백업
kubectl get all -o yaml -n default > backup.yaml
# 특정 리소스 내보내기
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# 백업을 위한 모든 리소스 나열
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## 구성 및 컨텍스트 관리 (Configuration & Context Management)

### 컨텍스트 관리

<!-- quick: kubectl config current-context -->

| 명령어 | 작업 |
| --- | --- |
| `kubectl config current-context` | 현재 컨텍스트 보기 |
| `kubectl config get-contexts` | 모든 컨텍스트 나열 |
| `kubectl config use-context my-cluster` | 컨텍스트 전환 |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | 새 컨텍스트 생성 |

### Kubeconfig 관리

| 명령어 | 작업 |
| --- | --- |
| `kubectl config view` | 여러 클러스터에서 kubectl 이 작동하도록 구성합니다. |

```bash
# 병합된 kubeconfig 보기
kubectl config view
# 클러스터 정보 설정
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# 사용자 자격 증명 설정
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# kubeconfig 파일 병합
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### 기본 설정

| 명령어 | 작업 |
| --- | --- |
| `kubectl config current-context` | kubectl 작업에 대한 기본 네임스페이스 및 환경 설정을 설정합니다. |

```bash
# 현재 컨텍스트에 대한 기본 네임스페이스 설정
kubectl config set-context --current --namespace=
# 구성 세부 정보 보기
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## 모범 사례 및 팁 (Best Practices & Tips)

### 명령어 효율성

| 명령어 | 작업 |
| --- | --- |
| `alias k=kubectl` | 일일 작업을 가속화하기 위한 단축키 및 별칭. |

```bash
# 일반적인 kubectl 별칭
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# 리소스에 대한 짧은 이름 사용
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# 변경 사항 감시
kubectl get pods --watch
kubectl get events --watch
```

### 리소스 선택

| 명령어 | 작업 |
| --- | --- |
| `kubectl get pods -l app=web` | 리소스 선택 및 필터링을 위한 효율적인 방법. |

```bash
# 레이블로 선택
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# 필드로 선택
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# 선택기 결합
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### 출력 형식 지정

| 명령어 | 작업 |
| --- | --- |
| `kubectl get pods -o wide` | 가독성 및 처리를 위해 명령 출력 사용자 지정. |

```bash
# 다른 출력 형식
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# 사용자 지정 열
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# JSONPath 쿼리
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### 안전 및 유효성 검사

| 명령어 | 작업 |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | 변경 사항 미리 보기 (드라이 런) |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | 구성 유효성 검사 |
| `kubectl diff -f deployment.yaml` | 적용 전 차이점 표시 |
| `kubectl delete pod web --grace-period=0 --force` | 유예 기간을 두고 강제 삭제 |

## 관련 링크 (Relevant Links)

- [Docker 치트 시트](./docker.md)
- [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
- [Shell 치트 시트](./shell.md)
- [DevOps 치트 시트](./devops.md)
- [Ansible 치트 시트](./ansible.md)
- [Git 치트 시트](./git.md)
- [Red Hat Enterprise Linux 치트 시트](./rhel.md)
- [사이버 보안 치트 시트](./cybersecurity.md)
- [jq 치트 시트](./jq.md)
