---
reference: commands
title: 'Шпаргалка по командам Kubernetes | LabEx'
description: 'Проверьте контекст kubectl, найдите поды во всех пространствах имён и просмотрите развёртывания, сервисы и последние события.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Шпаргалка по командам Kubernetes

> [Практикуйте команды Kubernetes в лабораториях](https://labex.io/ru/learn/kubernetes)
>
> Используйте эту шпаргалку по командам Kubernetes как быстрый справочник по kubectl workflow: доступ к кластеру, pods, deployments, services, ingress, namespaces, config maps, secrets, logs, exec, scaling, rollouts, просмотр ресурсов и troubleshooting.

## Установка и Настройка

### Установка kubectl

| Команда | Действие |
| --- | --- |
| `brew install kubectl` | macOS с Homebrew |
| `choco install kubernetes-cli` | Windows с Chocolatey |

```bash
# macOS с Homebrew
brew install kubectl
# Linux (официальный бинарный файл)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows с Chocolatey
choco install kubernetes-cli
```

### Проверка Установки

| Команда | Действие |
| --- | --- |
| `kubectl version --client` | Проверить версию kubectl |
| `kubectl version` | Проверить версии клиента и сервера |
| `kubectl cluster-info` | Получить информацию о кластере |

### Настройка kubectl

| Команда | Действие |
| --- | --- |
| `kubectl config view` | Просмотр текущей конфигурации |
| `kubectl config get-contexts` | Список всех контекстов |
| `kubectl config use-context my-cluster` | Переключение на контекст |
| `kubectl config set-context --current --namespace=my-namespace` | Установка пространства имен по умолчанию |

### Настройка Minikube

| Команда | Действие |
| --- | --- |
| `minikube start` | Запуск Minikube |
| `minikube status` | Проверка статуса |
| `minikube dashboard` | Доступ к панели управления |
| `minikube stop` | Остановка кластера |

## Основные Команды и Информация о Кластере

### Информация о Кластере: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Команда | Действие |
| --- | --- |
| `kubectl cluster-info` | Получить информацию о кластере |
| `kubectl config view` | Получить конфигурацию кластера |
| `kubectl api-resources` | Проверить доступные ресурсы API |
| `kubectl api-versions` | Отобразить поддерживаемые версии API |

### Управление Узлами: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Команда | Действие |
| --- | --- |
| `kubectl get nodes` | Список всех узлов |
| `kubectl get nodes -o wide` | Подробная информация об узлах |
| `kubectl describe node worker-1` | Описать конкретный узел |
| `kubectl top nodes` | Получить использование ресурсов узла |

### Операции с Пространствами Имен: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Команда | Действие |
| --- | --- |
| `kubectl get namespaces` | Список всех пространств имен |
| `kubectl create namespace my-namespace` | Создать пространство имен |
| `kubectl delete namespace my-namespace` | Удалить пространство имен |
| `kubectl get all -n my-namespace` | Получить ресурсы в конкретном пространстве имен |

:::quiz kubernetes-namespace-1
Какова основная цель пространств имен Kubernetes?

- [ ] Для повышения производительности кластера
- [x] Для организации и изоляции ресурсов внутри кластера
- [ ] Для соединения кластеров вместе
- [ ] Для хранения образов контейнеров

Пространства имен предоставляют способ разделения ресурсов кластера между несколькими пользователями или командами. Они помогают организовать ресурсы и обеспечивают область видимости для имен, позволяя иметь ресурсы с одинаковыми именами в разных пространствах имен.
:::

## Управление Подами (Pod Management)

### Создание и Запуск Подов: `kubectl run` / `kubectl create`

| Команда | Действие |
| --- | --- |
| `kubectl run nginx --image=nginx` | Запустить простой под |
| `kubectl create -f pod.yaml` | Создать под из YAML-файла |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Запустить под с командой |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Создать задание (job) |

### Просмотр Информации о Подах: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Команда | Действие |
| --- | --- |
| `kubectl get pods` | Список всех подов в пространстве имен по умолчанию |
| `kubectl get pods -o wide` | Список подов с дополнительными деталями |
| `kubectl get pods --all-namespaces` | Список подов во всех пространствах имен |
| `kubectl get pods --watch` | Наблюдение за изменениями статуса пода |

:::quiz kubernetes-pods-1
Что делает команда `kubectl get pods --all-namespaces`?

- [ ] Выводит только запущенные поды
- [ ] Выводит поды в пространстве имен по умолчанию
- [x] Выводит поды во всех пространствах имен кластера
- [ ] Удаляет все поды

Флаг `--all-namespaces` (или `-A`) показывает поды из всех пространств имен, а не только из пространства по умолчанию. Это полезно для обзора всего кластера.
:::

### Детали Пода: `kubectl describe pod`

| Команда | Действие |
| --- | --- |
| `kubectl describe pod web` | Описать конкретный под |
| `kubectl describe pod web -n default` | Описать под в конкретном пространстве имен |

### Операции с Подами: `kubectl exec` / `kubectl delete`

| Команда | Действие |
| --- | --- |
| `kubectl logs web` | Получить логи пода |
| `kubectl logs -f web` | Следить за логами в реальном времени |
| `kubectl exec -it web -- /bin/bash` | Выполнить команду в поде |
| `kubectl exec -it web -c nginx -- sh` | Выполнить команду в конкретном контейнере |
| `kubectl delete pod web` | Удалить под |
| `kubectl delete pod web --grace-period=0 --force` | Принудительное удаление пода |

## Развертывания (Deployments) и ReplicaSets

### Создание Развертываний: `kubectl create deployment`

| Команда | Действие |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Создать развертывание |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Создать развертывание с репликами |
| `kubectl apply -f deployment.yaml` | Создать из YAML-файла |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Открыть развертывание как службу |

:::quiz kubernetes-deployment-1
Каково основное назначение развертывания Kubernetes (Deployment)?

- [x] Управление и поддержание желаемого количества реплик пода
- [ ] Открытие подов для внешнего трафика
- [ ] Хранение данных конфигурации
- [ ] Управление узлами кластера

Deployment управляет ReplicaSet, который обеспечивает запуск указанного числа реплик пода. Он предоставляет декларативные обновления, поэтапные обновления (rolling updates) и возможности отката.
:::

### Управление Развертываниями: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Команда | Действие |
| --- | --- |
| `kubectl get deployments` | Список развертываний |
| `kubectl describe deployment nginx` | Описать развертывание |
| `kubectl edit deployment nginx` | Редактировать развертывание |
| `kubectl delete deployment nginx` | Удалить развертывание |

### Масштабирование: `kubectl scale`

| Команда | Действие |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Масштабировать развертывание |
| `kubectl scale rs web-rs --replicas=3` | Масштабировать ReplicaSet |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Автомасштабирование развертывания |

:::quiz kubernetes-scale-1
Что делает команда `kubectl scale deployment nginx --replicas=5`?

- [ ] Создает 5 новых развертываний
- [x] Масштабирует развертывание nginx до 5 реплик пода
- [ ] Удаляет 5 подов из развертывания
- [ ] Обновляет образ развертывания

Команда `scale` изменяет количество реплик для развертывания. Эта команда гарантирует, что развертывание nginx будет запускать ровно 5 реплик пода, создавая или удаляя поды по мере необходимости.
:::

### Поэтапные Обновления: `kubectl rollout`

| Команда | Действие |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Проверить статус развертывания |
| `kubectl rollout history deployment/nginx` | Просмотр истории развертывания |
| `kubectl rollout undo deployment/nginx` | Откат к предыдущей версии |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Откат к определенной ревизии |

## Службы (Services) и Сетевое Взаимодействие

### Открытие Служб: `kubectl expose`

| Команда | Действие |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Открыть развертывание как службу ClusterIP |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Открыть как службу NodePort |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Открыть как LoadBalancer |
| `kubectl apply -f service.yaml` | Создать службу из YAML |

:::quiz kubernetes-service-1
Какой тип службы по умолчанию используется при вызове `kubectl expose`?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP является типом службы по умолчанию. Он открывает службу на внутреннем IP-адресе кластера, делая ее доступной только внутри кластера. Типы NodePort и LoadBalancer предоставляют внешний доступ.
:::

### Обнаружение Служб: `kubectl get services`

<!-- quick: kubectl get services -->

| Команда | Действие |
| --- | --- |
| `kubectl get services` | Список всех служб |
| `kubectl get svc -o wide` | Список служб с дополнительными деталями |
| `kubectl describe service nginx` | Описать конкретную службу |
| `kubectl get endpoints` | Получить конечные точки службы |

### Перенаправление Портов: `kubectl port-forward`

| Команда | Действие |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Перенаправить порт пода на локальную машину |
| `kubectl port-forward svc/web 8080:80` | Перенаправить порт службы |
| `kubectl port-forward deployment/web 8080:80` | Перенаправить порт развертывания |
| `kubectl port-forward pod/web 8080:80 8443:443` | Перенаправить несколько портов |

### Управление Ingress

| Команда | Действие |
| --- | --- |
| `kubectl get ingress` | Список ресурсов Ingress |
| `kubectl describe ingress web` | Описать Ingress |
| `kubectl apply -f ingress.yaml` | Создать Ingress из YAML |

## ConfigMaps и Секреты (Secrets)

### ConfigMaps: `kubectl create configmap`

| Команда | Действие |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | Создать ConfigMap из литералов |
| `kubectl create configmap app-config --from-file=app.properties` | Создать из файла |
| `kubectl create configmap app-config --from-file=config/` | Создать из каталога |

### Использование ConfigMap

| Команда | Действие |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | Получить YAML ConfigMap |
| `kubectl edit configmap app-config` | Редактировать ConfigMap |
| `kubectl delete configmap app-config` | Удалить ConfigMap |

```bash
# Просмотр ConfigMap
kubectl get configmaps
kubectl describe configmap app-config
# Получить YAML ConfigMap
kubectl get configmap app-config -o yaml
# Редактировать ConfigMap
kubectl edit configmap app-config
# Удалить ConfigMap
kubectl delete configmap app-config
```

### Секреты (Secrets): `kubectl create secret`

| Команда | Действие |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Создать общий секрет |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Создать секрет из файла |

```bash
# Создать общий секрет
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Создать секрет из файла
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Создать секрет реестра docker
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Управление Секретами

| Команда | Действие |
| --- | --- |
| `kubectl get secrets` | Список секретов |
| `kubectl describe secret db-secret` | Описать секрет (значения скрыты) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Декодировать значения секрета |
| `kubectl delete secret db-secret` | Удалить секрет |

## Хранилище и Тома (Storage & Volumes)

### Постоянные Тома (Persistent Volumes): `kubectl get pv`

| Команда | Действие |
| --- | --- |
| `kubectl get pv` | Список постоянных томов |
| `kubectl describe pv my-pv` | Описать постоянный том |
| `kubectl apply -f persistent-volume.yaml` | Создать PV из YAML |
| `kubectl delete pv my-pv` | Удалить постоянный том |

### Запросы на Постоянный Том (Persistent Volume Claims): `kubectl get pvc`

| Команда | Действие |
| --- | --- |
| `kubectl get pvc` | Список PVC |
| `kubectl describe pvc my-pvc` | Описать PVC |
| `kubectl apply -f pvc.yaml` | Создать PVC из YAML |
| `kubectl delete pvc my-pvc` | Удалить PVC |

### Классы Хранения (Storage Classes): `kubectl get storageclass`

| Команда | Действие |
| --- | --- |
| `kubectl get storageclass` | Список классов хранения |
| `kubectl describe storageclass standard` | Описать класс хранения |

```bash
# Список классов хранения
kubectl get storageclass
# Описать класс хранения
kubectl describe storageclass standard
# Установить класс хранения по умолчанию
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Операции с Томами

| Команда | Действие |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Проверить монтирование томов в поде |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Список томов в поде |

## Устранение Неполадок и Отладка (Troubleshooting & Debugging)

### Логи и События: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Команда | Действие |
| --- | --- |
| `kubectl logs web` | Просмотр логов пода |
| `kubectl logs -f web` | Следить за логами в реальном времени |
| `kubectl logs web --previous` | Просмотр логов предыдущего контейнера |
| `kubectl logs web -c nginx` | Просмотр логов конкретного контейнера |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | Просмотр событий кластера |

### Инспекция Ресурсов: `kubectl describe`

| Команда | Действие |
| --- | --- |
| `kubectl describe pod web` | Описать под |
| `kubectl describe deployment nginx` | Описать развертывание |
| `kubectl describe service nginx` | Описать службу |
| `kubectl describe node worker-1` | Описать узел |

### Использование Ресурсов: `kubectl top`

| Команда | Действие |
| --- | --- |
| `kubectl top nodes` | Использование ресурсов узлами |
| `kubectl top pods` | Использование ресурсов подами |
| `kubectl top pods -n default` | Использование ресурсов в пространстве имен |
| `kubectl top pods --sort-by=cpu` | Сортировка подов по использованию CPU |

### Интерактивная Отладка: `kubectl exec` / `kubectl debug`

| Команда | Действие |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Выполнить интерактивную оболочку |
| `kubectl debug web -it --image=busybox` | Отладка с помощью эфемерного контейнера (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Скопировать файлы из пода |
| `kubectl cp ./local-file web:/path/to/destination` | Скопировать файлы в под |

## Управление Ресурсами

### Применение Ресурсов: `kubectl apply`

| Команда | Действие |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Применить один файл |
| `kubectl apply -f deployment.yaml -f service.yaml` | Применить несколько файлов |
| `kubectl apply -f ./k8s-configs/` | Применить весь каталог |
| `kubectl apply -f https://example.com/manifest.yaml` | Применить из URL |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Показать, что будет применено (сухой запуск) |

### Операции с Ресурсами: `kubectl get` / `kubectl delete`

| Команда | Действие |
| --- | --- |
| `kubectl get all` | Получить все ресурсы в пространстве имен |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | Получить ресурсы с пользовательскими столбцами |

```bash
# Получить все ресурсы в пространстве имен
kubectl get all
# Получить ресурсы с пользовательскими столбцами
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# Получить ресурсы в формате JSON/YAML
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Удалить ресурсы
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Редактирование Ресурсов: `kubectl edit` / `kubectl patch`

| Команда | Действие |
| --- | --- |
| `kubectl edit deployment nginx` | Редактировать ресурс интерактивно |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Патч ресурса с помощью стратегического слияния |
| `kubectl replace -f updated-deployment.yaml` | Полностью заменить ресурс |

```bash
# Редактировать ресурс интерактивно
kubectl edit deployment nginx
# Патч ресурса с помощью стратегического слияния
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Патч с помощью слияния JSON
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Полностью заменить ресурс
kubectl replace -f updated-deployment.yaml
```

### Валидация Ресурсов: `kubectl diff` / `kubectl explain`

| Команда | Действие |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Показать различия перед применением |
| `kubectl explain pod.spec.containers` | Объяснить структуру ресурса |
| `kubectl explain deployment --recursive` | Объяснить с примерами |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Проверить ресурс без применения |

## Расширенные Операции

### Управление Узлами: `kubectl cordon` / `kubectl drain`

| Команда | Действие |
| --- | --- |
| `kubectl cordon worker-1` | Отметить узел как недоступный для планирования |
| `kubectl uncordon worker-1` | Отметить узел как доступный для планирования |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Осушить узел для обслуживания |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Добавить "taint" к узлу |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Удалить "taint" с узла |

### Метки и Аннотации: `kubectl label` / `kubectl annotate`

| Команда | Действие |
| --- | --- |
| `kubectl label pod web environment=production` | Добавить метку к ресурсу |
| `kubectl label pod web environment-` | Удалить метку с ресурса |
| `kubectl annotate pod web description="Frontend web server"` | Добавить аннотацию к ресурсу |

```bash
# Добавить метку к ресурсу
kubectl label pod web environment=production
# Удалить метку с ресурса
kubectl label pod web environment-
# Добавить аннотацию к ресурсу
kubectl annotate pod web description="Frontend web server"
# Выбрать ресурсы по метке
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Прокси и Аутентификация: `kubectl proxy` / `kubectl auth`

| Команда | Действие |
| --- | --- |
| `kubectl proxy --port=8080` | Запустить прокси для API Kubernetes |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Выполнить действие от имени пользователя |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | Просмотр информации об аутентификации пользователя |

```bash
# Запустить прокси для API Kubernetes
kubectl proxy --port=8080
# Проверить, может ли пользователь выполнить действие
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Выполнить действие от имени пользователя
kubectl get pods --as=system:serviceaccount:default:my-sa
# Просмотр информации об аутентификации пользователя
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Вспомогательные Команды

| Команда | Действие |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Ожидание условия |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Запуск временного пода для тестирования |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | Генерация YAML ресурса без создания |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Сортировка ресурсов по времени создания |

## Производительность и Мониторинг

### Метрики Ресурсов: `kubectl top`

| Команда | Действие |
| --- | --- |
| `kubectl top pods --containers=true` | Использование ресурсов контейнерами |

```bash
# Использование ресурсов узлами
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Использование ресурсов подами
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Использование ресурсов контейнерами
kubectl top pods --containers=true
```

### Проверки Состояния и Статус

| Команда | Действие |
| --- | --- |
| `kubectl rollout status deployment/web` | Проверить статус развертывания |
| `kubectl get pods --field-selector=status.phase=Running` | Проверить готовность пода |
| `kubectl get componentstatuses` | Проверить состояние компонентов кластера |

```bash
# Проверить статус развертывания
kubectl rollout status deployment/web
# Проверить готовность пода
kubectl get pods --field-selector=status.phase=Running
# Мониторинг квот ресурсов
kubectl get resourcequota
kubectl describe resourcequota
# Проверить состояние компонентов кластера
kubectl get componentstatuses
```

### Оптимизация Производительности

| Команда | Действие |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | Просмотр запросов и лимитов ресурсов |
| `kubectl get pdb` | Проверить бюджеты прерывания пода |
| `kubectl get hpa` | Просмотр горизонтальных автомасштабировщиков подов |
| `kubectl get networkpolicy` | Проверить сетевые политики |

### Резервное Копирование и Восстановление

| Команда | Действие |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Резервное копирование всех ресурсов в пространстве имен |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Экспорт конкретного ресурса |

```bash
# Резервное копирование всех ресурсов в пространстве имен
kubectl get all -o yaml -n default > backup.yaml
# Экспорт конкретного ресурса
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# Список всех ресурсов для резервного копирования
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Управление Конфигурацией и Контекстом

### Управление Контекстом

<!-- quick: kubectl config current-context -->

| Команда | Действие |
| --- | --- |
| `kubectl config current-context` | Просмотр текущего контекста |
| `kubectl config get-contexts` | Список всех контекстов |
| `kubectl config use-context my-cluster` | Переключение контекста |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Создание нового контекста |

### Управление Kubeconfig

| Команда | Действие |
| --- | --- |
| `kubectl config view` | Настройка kubectl для работы с несколькими кластерами. |

```bash
# Просмотр объединенного kubeconfig
kubectl config view
# Установка информации о кластере
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Установка учетных данных пользователя
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Слияние файлов kubeconfig
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Настройки по Умолчанию

| Команда | Действие |
| --- | --- |
| `kubectl config current-context` | Установка пространств имен по умолчанию и предпочтений для операций kubectl. |

```bash
# Установить пространство имен по умолчанию для
текущего контекста
kubectl config set-context --current --namespace=
# Просмотр деталей конфигурации
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Лучшие Практики и Советы

### Эффективность Команд

| Команда | Действие |
| --- | --- |
| `alias k=kubectl` | Сокращения и псевдонимы для ускорения ежедневных операций. |

```bash
# Общие псевдонимы kubectl
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Использование коротких имен для ресурсов
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Наблюдение за ресурсами на предмет изменений
kubectl get pods --watch
kubectl get events --watch
```

### Выбор Ресурсов

| Команда | Действие |
| --- | --- |
| `kubectl get pods -l app=web` | Эффективные способы выбора и фильтрации ресурсов. |

```bash
# Выбор по меткам
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Выбор по полю
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Комбинирование селекторов
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Форматирование Вывода

| Команда | Действие |
| --- | --- |
| `kubectl get pods -o wide` | Настройка вывода команд для лучшей читаемости и обработки. |

```bash
# Различные форматы вывода
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Пользовательские столбцы
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# Запросы JSONPath
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Безопасность и Валидация

| Команда | Действие |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Сухой запуск для предварительного просмотра изменений |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Валидация конфигурации |
| `kubectl diff -f deployment.yaml` | Показать различия перед применением |
| `kubectl delete pod web --grace-period=0 --force` | Принудительное удаление с периодом ожидания |

## Соответствующие Ссылки

- [Справочник по Docker](./docker.md)
- [Шпаргалка по командам Linux](https://linux-commands.labex.io/ru)
- [Справочник по Shell](./shell.md)
- [Справочник по DevOps](./devops.md)
- [Справочник по Ansible](./ansible.md)
- [Справочник по Git](./git.md)
- [Справочник по Red Hat Enterprise Linux](./rhel.md)
- [Справочник по Кибербезопасности](./cybersecurity.md)
- [Шпаргалка по jq](./jq.md)
