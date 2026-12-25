---
reference: commands
title: 'Kubernetes Befehle Spickzettel | LabEx'
description: 'Prüfe den aktuellen kubectl-Kontext, finde Pods in allen Namespaces und untersuche Deployments, Services und aktuelle Ereignisse.'
pdfUrl: '/cheatsheets/pdf/kubernetes-cheatsheet.pdf'
---

# Kubernetes Befehle Spickzettel

> [Kubernetes-Befehle mit praktischen Labs üben](https://labex.io/de/learn/kubernetes)
>
> Nutzen Sie diesen Kubernetes Befehle Spickzettel als schnelle Referenz für kubectl-Workflows: Clusterzugriff, Pods, Deployments, Services, Ingress, Namespaces, Config Maps, Secrets, Logs, exec, Skalierung, Rollouts, Ressourcenprüfung und Troubleshooting.

## Installation & Einrichtung

### kubectl installieren

| Befehl | Aufgabe |
| --- | --- |
| `brew install kubectl` | macOS mit Homebrew |
| `choco install kubernetes-cli` | Windows mit Chocolatey |

```bash
# macOS mit Homebrew
brew install kubectl
# Linux (offizielle Binärdatei)
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/
# Windows mit Chocolatey
choco install kubernetes-cli
```

### Installation überprüfen

| Befehl | Aufgabe |
| --- | --- |
| `kubectl version --client` | kubectl-Version prüfen |
| `kubectl version` | Sowohl Client- als auch Serverversion prüfen |
| `kubectl cluster-info` | Cluster-Informationen abrufen |

### kubectl konfigurieren

| Befehl | Aufgabe |
| --- | --- |
| `kubectl config view` | Aktuelle Konfiguration anzeigen |
| `kubectl config get-contexts` | Alle Kontexte auflisten |
| `kubectl config use-context my-cluster` | Zu einem Kontext wechseln |
| `kubectl config set-context --current --namespace=my-namespace` | Standard-Namespace festlegen |

### Minikube-Einrichtung

| Befehl | Aufgabe |
| --- | --- |
| `minikube start` | Minikube starten |
| `minikube status` | Status prüfen |
| `minikube dashboard` | Auf Dashboard zugreifen |
| `minikube stop` | Cluster stoppen |

## Grundlegende Befehle & Cluster-Infos

### Cluster-Informationen: `kubectl cluster-info`

<!-- quick: kubectl cluster-info -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl cluster-info` | Cluster-Informationen abrufen |
| `kubectl config view` | Cluster-Konfiguration anzeigen |
| `kubectl api-resources` | Verfügbare API-Ressourcen prüfen |
| `kubectl api-versions` | Unterstützte API-Versionen anzeigen |

### Knotenverwaltung: `kubectl get nodes`

<!-- quick: kubectl get nodes -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get nodes` | Alle Knoten auflisten |
| `kubectl get nodes -o wide` | Detaillierte Knoteninformationen |
| `kubectl describe node worker-1` | Bestimmten Knoten beschreiben |
| `kubectl top nodes` | Knotenauslastung abrufen |

### Namespace-Operationen: `kubectl get namespaces`

<!-- quick: kubectl get namespaces -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get namespaces` | Alle Namespaces auflisten |
| `kubectl create namespace my-namespace` | Einen Namespace erstellen |
| `kubectl delete namespace my-namespace` | Einen Namespace löschen |
| `kubectl get all -n my-namespace` | Ressourcen in einem bestimmten Namespace abrufen |

:::quiz kubernetes-namespace-1
Was ist der Hauptzweck von Kubernetes Namespaces?

- [ ] Zur Verbesserung der Cluster-Leistung
- [x] Zur Organisation und Isolierung von Ressourcen innerhalb eines Clusters
- [ ] Zur Verbindung von Clustern miteinander
- [ ] Zum Speichern von Container-Images

Namespaces bieten eine Möglichkeit, Cluster-Ressourcen zwischen mehreren Benutzern oder Teams aufzuteilen. Sie helfen bei der Organisation von Ressourcen und bieten einen Namensbereich, sodass Sie Ressourcen mit demselben Namen in verschiedenen Namespaces haben können.
:::

## Pod-Verwaltung

### Pods erstellen & ausführen: `kubectl run` / `kubectl create`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl run nginx --image=nginx` | Einfachen Pod ausführen |
| `kubectl create -f pod.yaml` | Pod aus YAML-Datei erstellen |
| `kubectl run busybox --image=busybox -- echo "Hello World"` | Pod mit Befehl ausführen |
| `kubectl create job hello --image=busybox:1.28 -- echo "Hello World"` | Job erstellen |

### Pod-Informationen anzeigen: `kubectl get pods`

<!-- quick: kubectl get pods -A -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get pods` | Alle Pods im Standard-Namespace auflisten |
| `kubectl get pods -o wide` | Pods mit mehr Details auflisten |
| `kubectl get pods --all-namespaces` | Pods in allen Namespaces auflisten |
| `kubectl get pods --watch` | Pod-Statusänderungen beobachten |

:::quiz kubernetes-pods-1
Was bewirkt `kubectl get pods --all-namespaces`?

- [ ] Listet nur laufende Pods auf
- [ ] Listet Pods im Standard-Namespace auf
- [x] Listet Pods in allen Namespaces des Clusters auf
- [ ] Löscht alle Pods

Das Flag `--all-namespaces` (oder `-A`) zeigt Pods aus allen Namespaces an, nicht nur aus dem Standard-Namespace. Dies ist nützlich für die clusterweite Sichtbarkeit.
:::

### Pod-Details: `kubectl describe pod`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl describe pod web` | Bestimmten Pod beschreiben |
| `kubectl describe pod web -n default` | Pod in spezifischem Namespace beschreiben |

### Pod-Operationen: `kubectl exec` / `kubectl delete`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl logs web` | Pod-Logs abrufen |
| `kubectl logs -f web` | Logs in Echtzeit verfolgen |
| `kubectl exec -it web -- /bin/bash` | Befehl im Pod ausführen |
| `kubectl exec -it web -c nginx -- sh` | Befehl in spezifischem Container ausführen |
| `kubectl delete pod web` | Einen Pod löschen |
| `kubectl delete pod web --grace-period=0 --force` | Pod erzwingend löschen |

## Deployments & ReplicaSets

### Deployments erstellen: `kubectl create deployment`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl create deployment nginx --image=nginx` | Deployment erstellen |
| `kubectl create deployment webapp --image=nginx --replicas=3` | Deployment mit Replikaten erstellen |
| `kubectl apply -f deployment.yaml` | Erstellung aus YAML-Datei |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Deployment als Service verfügbar machen |

:::quiz kubernetes-deployment-1
Was ist der Hauptzweck eines Kubernetes Deployments?

- [x] Zur Verwaltung und Aufrechterhaltung einer gewünschten Anzahl von Pod-Replikaten
- [ ] Zur Exposition von Pods gegenüber externem Traffic
- [ ] Zur Speicherung von Konfigurationsdaten
- [ ] Zur Verwaltung von Cluster-Knoten

Ein Deployment verwaltet ein ReplicaSet, das sicherstellt, dass eine bestimmte Anzahl von Pod-Replikaten läuft. Es bietet deklarative Updates, Rolling Updates und Rollback-Funktionen.
:::

### Deployments verwalten: `kubectl get deployments`

<!-- quick: kubectl get deployments -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get deployments` | Deployments auflisten |
| `kubectl describe deployment nginx` | Deployment beschreiben |
| `kubectl edit deployment nginx` | Deployment bearbeiten |
| `kubectl delete deployment nginx` | Deployment löschen |

### Skalierung: `kubectl scale`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl scale deployment nginx --replicas=5` | Deployment skalieren |
| `kubectl scale rs web-rs --replicas=3` | ReplicaSet skalieren |
| `kubectl autoscale deployment nginx --min=2 --max=10 --cpu-percent=80` | Deployment automatisch skalieren |

:::quiz kubernetes-scale-1
Was bewirkt `kubectl scale deployment nginx --replicas=5`?

- [ ] Erstellt 5 neue Deployments
- [x] Skaliert das nginx Deployment auf 5 Pod-Replikate
- [ ] Löscht 5 Pods aus dem Deployment
- [ ] Aktualisiert das Deployment-Image

Der Befehl `scale` passt die Anzahl der Replikate für ein Deployment an. Dieser Befehl stellt sicher, dass das nginx Deployment genau 5 Pod-Replikate ausführt, indem bei Bedarf Pods erstellt oder gelöscht werden.
:::

### Rolling Updates: `kubectl rollout`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl rollout status deployment/nginx` | Rollout-Status prüfen |
| `kubectl rollout history deployment/nginx` | Rollout-Verlauf anzeigen |
| `kubectl rollout undo deployment/nginx` | Zurückrollen auf vorherige Version |
| `kubectl rollout undo deployment/nginx --to-revision=2` | Zurückrollen auf spezifische Revision |

## Services & Networking

### Services verfügbar machen: `kubectl expose`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl expose deployment nginx --port=80` | Deployment als ClusterIP Service verfügbar machen |
| `kubectl expose deployment nginx --port=80 --type=NodePort` | Als NodePort Service verfügbar machen |
| `kubectl expose deployment nginx --port=80 --type=LoadBalancer` | Als LoadBalancer verfügbar machen |
| `kubectl apply -f service.yaml` | Service aus YAML erstellen |

:::quiz kubernetes-service-1
Welcher Servicetyp ist standardmäßig bei Verwendung von `kubectl expose`?

- [x] ClusterIP
- [ ] NodePort
- [ ] LoadBalancer
- [ ] ExternalName

ClusterIP ist der Standard-Servicetyp. Er macht den Service über eine interne IP des Clusters verfügbar, sodass er nur innerhalb des Clusters zugänglich ist. NodePort- und LoadBalancer-Typen bieten externen Zugriff.
:::

### Service Discovery: `kubectl get services`

<!-- quick: kubectl get services -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get services` | Alle Services auflisten |
| `kubectl get svc -o wide` | Services mit mehr Details auflisten |
| `kubectl describe service nginx` | Spezifischen Service beschreiben |
| `kubectl get endpoints` | Endpunkte des Services abrufen |

### Port-Weiterleitung: `kubectl port-forward`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl port-forward pod/web 8080:80` | Pod-Port auf lokale Maschine weiterleiten |
| `kubectl port-forward svc/web 8080:80` | Service-Port weiterleiten |
| `kubectl port-forward deployment/web 8080:80` | Deployment-Port weiterleiten |
| `kubectl port-forward pod/web 8080:80 8443:443` | Mehrere Ports weiterleiten |

### Ingress-Verwaltung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get ingress` | Ingress-Ressourcen auflisten |
| `kubectl describe ingress web` | Ingress beschreiben |
| `kubectl apply -f ingress.yaml` | Ingress aus YAML erstellen |

## ConfigMaps & Secrets

### ConfigMaps: `kubectl create configmap`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl create configmap app-config --from-literal=database_url=localhost --from-literal=debug=true` | ConfigMap aus Literalen erstellen |
| `kubectl create configmap app-config --from-file=app.properties` | Aus Datei erstellen |
| `kubectl create configmap app-config --from-file=config/` | Aus Verzeichnis erstellen |

### ConfigMap-Nutzung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get configmap app-config -o yaml` | ConfigMap YAML abrufen |
| `kubectl edit configmap app-config` | ConfigMap bearbeiten |
| `kubectl delete configmap app-config` | ConfigMap löschen |

```bash
# ConfigMap anzeigen
kubectl get configmaps
kubectl describe configmap app-config
# ConfigMap YAML abrufen
kubectl get configmap app-config -o yaml
# ConfigMap bearbeiten
kubectl edit configmap app-config
# ConfigMap löschen
kubectl delete configmap app-config
```

### Secrets: `kubectl create secret`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123` | Generisches Secret erstellen |
| `kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key` | Secret aus Datei erstellen |

```bash
# Generisches Secret erstellen
kubectl create secret generic db-secret --from-literal=username=admin --from-literal=password=secret123
# Secret aus Datei erstellen
kubectl create secret generic ssl-certs --from-file=tls.crt --from-file=tls.key
# Docker Registry Secret erstellen
kubectl create secret docker-registry my-registry --docker-server=myregistry.com --docker-username=user --docker-password=pass
```

### Secret-Verwaltung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get secrets` | Secrets auflisten |
| `kubectl describe secret db-secret` | Secret beschreiben (Werte sind verborgen) |
| `kubectl get secret db-secret -o jsonpath='{.data.password}' \| base64 -d` | Secret-Werte dekodieren |
| `kubectl delete secret db-secret` | Secret löschen |

## Speicher & Volumes

### Persistent Volumes: `kubectl get pv`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get pv` | Persistent Volumes auflisten |
| `kubectl describe pv my-pv` | Persistent Volume beschreiben |
| `kubectl apply -f persistent-volume.yaml` | PV aus YAML erstellen |
| `kubectl delete pv my-pv` | Persistent Volume löschen |

### Persistent Volume Claims: `kubectl get pvc`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get pvc` | PVCs auflisten |
| `kubectl describe pvc my-pvc` | PVC beschreiben |
| `kubectl apply -f pvc.yaml` | PVC aus YAML erstellen |
| `kubectl delete pvc my-pvc` | PVC löschen |

### Storage Classes: `kubectl get storageclass`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get storageclass` | Storage Classes auflisten |
| `kubectl describe storageclass standard` | Storage Class beschreiben |

```bash
# Storage Classes auflisten
kubectl get storageclass
# Storage Class beschreiben
kubectl describe storageclass standard
# Standard-Storage-Klasse festlegen
kubectl patch storageclass standard -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

### Volume-Operationen

| Befehl | Aufgabe |
| --- | --- |
| `kubectl describe pod web \| grep -A5 "Mounts:"` | Volume-Mounts im Pod prüfen |
| `kubectl get pod web -o yaml \| grep -A10 "volumes:"` | Volumes im Pod auflisten |

## Fehlerbehebung & Debugging

### Logs & Events: `kubectl logs` / `kubectl get events`

<!-- quick: kubectl get events -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl logs web` | Pod-Logs anzeigen |
| `kubectl logs -f web` | Logs in Echtzeit verfolgen |
| `kubectl logs web --previous` | Logs des vorherigen Containers anzeigen |
| `kubectl logs web -c nginx` | Logs aus spezifischem Container anzeigen |
| `kubectl get events --sort-by=.metadata.creationTimestamp` | Cluster-Ereignisse anzeigen |

### Ressourceninspektion: `kubectl describe`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl describe pod web` | Pod beschreiben |
| `kubectl describe deployment nginx` | Deployment beschreiben |
| `kubectl describe service nginx` | Service beschreiben |
| `kubectl describe node worker-1` | Knoten beschreiben |

### Ressourcennutzung: `kubectl top`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl top nodes` | Knotenauslastung anzeigen |
| `kubectl top pods` | Pod-Auslastung anzeigen |
| `kubectl top pods -n default` | Pod-Auslastung im Namespace anzeigen |
| `kubectl top pods --sort-by=cpu` | Pods nach CPU-Auslastung sortieren |

### Interaktives Debugging: `kubectl exec` / `kubectl debug`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl exec -it web -- /bin/bash` | Interaktive Shell ausführen |
| `kubectl debug web -it --image=busybox` | Debuggen mit ephemerem Container (K8s 1.23+) |
| `kubectl cp web:/path/to/file ./local-file` | Dateien aus Pod kopieren |
| `kubectl cp ./local-file web:/path/to/destination` | Dateien in Pod kopieren |

## Ressourcenverwaltung

### Ressourcen anwenden: `kubectl apply`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl apply -f deployment.yaml` | Einzelne Datei anwenden |
| `kubectl apply -f deployment.yaml -f service.yaml` | Mehrere Dateien anwenden |
| `kubectl apply -f ./k8s-configs/` | Gesamtes Verzeichnis anwenden |
| `kubectl apply -f https://example.com/manifest.yaml` | Von URL anwenden |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Zeigen, was angewendet würde (Trockenlauf) |

### Ressourcenoperationen: `kubectl get` / `kubectl delete`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get all` | Alle Ressourcen im Namespace abrufen |
| `kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase` | Ressourcen mit benutzerdefinierten Spalten abrufen |

```bash
# Alle Ressourcen im Namespace abrufen
kubectl get all
# Ressourcen mit benutzerdefinierten Spalten abrufen
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase
# Ressourcen als JSON/YAML abrufen
kubectl get deployment nginx -o yaml
kubectl get pod web -o json
# Ressourcen löschen
kubectl delete -f deployment.yaml
kubectl delete pod,service -l app=nginx
```

### Ressourcen bearbeiten: `kubectl edit` / `kubectl patch`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl edit deployment nginx` | Ressource interaktiv bearbeiten |
| `kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'` | Ressource mit strategischer Zusammenführung patchen |
| `kubectl replace -f updated-deployment.yaml` | Ressource vollständig ersetzen |

```bash
# Ressource interaktiv bearbeiten
kubectl edit deployment nginx
# Ressource mit strategischer Zusammenführung patchen
kubectl patch deployment nginx -p '{"spec": {"replicas":3}}'
# Ressource mit JSON-Merge patchen
kubectl patch pod web --type='json' -p='[{"op": "replace", "path": "/metadata/labels/env", "value": "prod"}]'
# Ressource vollständig ersetzen
kubectl replace -f updated-deployment.yaml
```

### Ressourcenvalidierung: `kubectl diff` / `kubectl explain`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl diff -f deployment.yaml` | Unterschiede vor dem Anwenden anzeigen |
| `kubectl explain pod.spec.containers` | Ressourcenstruktur erklären |
| `kubectl explain deployment --recursive` | Mit Beispielen erklären |
| `kubectl apply -f deployment.yaml --dry-run=client --validate=true` | Ressource validieren ohne Anwenden |

## Erweiterte Operationen

### Knotenverwaltung: `kubectl cordon` / `kubectl drain`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl cordon worker-1` | Knoten als nicht planbar markieren |
| `kubectl uncordon worker-1` | Knoten als planbar markieren |
| `kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data` | Knoten für Wartung ablassen |
| `kubectl taint nodes worker-1 key=value:NoSchedule` | Taint zu Knoten hinzufügen |
| `kubectl taint nodes worker-1 key:NoSchedule-` | Taint vom Knoten entfernen |

### Labeling & Annotationen: `kubectl label` / `kubectl annotate`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl label pod web environment=production` | Label zu Ressource hinzufügen |
| `kubectl label pod web environment-` | Label von Ressource entfernen |
| `kubectl annotate pod web description="Frontend web server"` | Annotation zu Ressource hinzufügen |

```bash
# Label zu Ressource hinzufügen
kubectl label pod web environment=production
# Label von Ressource entfernen
kubectl label pod web environment-
# Annotation zu Ressource hinzufügen
kubectl annotate pod web description="Frontend web server"
# Ressourcen nach Label auswählen
kubectl get pods -l environment=production
kubectl get pods -l 'environment in (production,staging)'
```

### Proxy & Authentifizierung: `kubectl proxy` / `kubectl auth`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl proxy --port=8080` | Proxy zum Kubernetes API starten |
| `kubectl get pods --as=system:serviceaccount:default:my-sa` | Benutzer vortäuschen |
| `kubectl config view --raw -o jsonpath='{.users[*].name}'` | Benutzer-Authentifizierungsinformationen anzeigen |

```bash
# Proxy zum Kubernetes API starten
kubectl proxy --port=8080
# Prüfen, ob Benutzer Aktion ausführen kann
kubectl auth can-i create pods
kubectl auth can-i '*' '*' --as=system:serviceaccount:default:my-sa
# Benutzer vortäuschen
kubectl get pods --as=system:serviceaccount:default:my-sa
# Benutzer-Authentifizierungsinformationen anzeigen
kubectl config view --raw -o jsonpath='{.users[*].name}'
```

### Hilfsprogramme

| Befehl | Aufgabe |
| --- | --- |
| `kubectl wait --for=condition=Ready pod/web --timeout=300s` | Auf Bedingung warten |
| `kubectl run tmp-pod --rm -i --tty --image=busybox -- /bin/sh` | Temporären Pod für Tests ausführen |
| `kubectl create deployment nginx --image=nginx --dry-run=client -o yaml` | YAML für Ressource generieren, ohne sie zu erstellen |
| `kubectl get pods --sort-by=.metadata.creationTimestamp` | Ressourcen nach Erstellungszeit sortieren |

## Leistung & Überwachung

### Ressourcenmetriken: `kubectl top`

| Befehl | Aufgabe |
| --- | --- |
| `kubectl top pods --containers=true` | Container-Auslastung |

```bash
# Knotenauslastung
kubectl top nodes --sort-by=cpu
kubectl top nodes --sort-by=memory
# Pod-Auslastung
kubectl top pods --sort-by=cpu
kubectl top pods --sort-by=memory -A
# Container-Auslastung
kubectl top pods --containers=true
```

### Gesundheitsprüfungen & Status

| Befehl | Aufgabe |
| --- | --- |
| `kubectl rollout status deployment/web` | Rollout-Status des Deployments prüfen |
| `kubectl get pods --field-selector=status.phase=Running` | Pod-Bereitschaft prüfen |
| `kubectl get componentstatuses` | Status der Cluster-Komponenten prüfen |

```bash
# Rollout-Status des Deployments prüfen
kubectl rollout status deployment/web
# Pod-Bereitschaft prüfen
kubectl get pods --field-selector=status.phase=Running
# Ressourcenkontingente überwachen
kubectl get resourcequota
kubectl describe resourcequota
# Status der Cluster-Komponenten prüfen
kubectl get componentstatuses
```

### Leistungsoptimierung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl describe node worker-1 \| grep -A5 "Allocated resources:"` | Ressourcenanforderungen und Limits anzeigen |
| `kubectl get pdb` | Pod Disruption Budgets prüfen |
| `kubectl get hpa` | Horizontal Pod Autoscaler anzeigen |
| `kubectl get networkpolicy` | Netzwerkrichtlinien prüfen |

### Backup & Wiederherstellung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get all -o yaml -n default > backup.yaml` | Alle Ressourcen im Namespace sichern |
| `kubectl get deployment nginx -o yaml > deployment-backup.yaml` | Spezifische Ressource exportieren |

```bash
# Alle Ressourcen im Namespace sichern
kubectl get all -o yaml -n default > backup.yaml
# Spezifische Ressource exportieren
kubectl get deployment nginx -o yaml > deployment-backup.yaml
# Alle Ressourcen für das Backup auflisten
kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n default
```

## Konfiguration & Kontextverwaltung

### Kontextverwaltung

<!-- quick: kubectl config current-context -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl config current-context` | Aktuellen Kontext anzeigen |
| `kubectl config get-contexts` | Alle Kontexte auflisten |
| `kubectl config use-context my-cluster` | Kontext wechseln |
| `kubectl config set-context dev-context --cluster=dev-cluster --user=dev-user --namespace=development` | Neuen Kontext erstellen |

### Kubeconfig-Verwaltung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl config view` | Konfigurieren von kubectl für die Arbeit mit mehreren Clustern. |

```bash
# Zusammengeführte kubeconfig anzeigen
kubectl config view
# Cluster-Informationen festlegen
kubectl config set-cluster dev-cluster --server=https://cluster-api-url --certificate-authority=/path/to/ca.crt
# Benutzeranmeldeinformationen festlegen
kubectl config set-credentials dev-user --client-certificate=/path/to/client.crt --client-key=/path/to/client.key
# Kubeconfig-Dateien zusammenführen
KUBECONFIG=~/.kube/config:~/.
kube/config2 kubectl config
view --merge --flatten >
~/.kube/merged-config
```

### Standardeinstellungen

| Befehl | Aufgabe |
| --- | --- |
| `kubectl config current-context` | Standard-Namespaces und Präferenzen für kubectl-Operationen festlegen. |

```bash
# Standard-Namespace für
aktuellen Kontext festlegen
kubectl config set-context --current --namespace=
# Anderes Ausgabeformat als
Standard festlegen
kubectl config set-context --current --output=yaml
# Konfigurationsdetails anzeigen
kubectl config view -o jsonpath='{.users[*].name}'
kubectl config view --raw
```

## Best Practices & Tipps

### Befehlseffizienz

| Befehl | Aufgabe |
| --- | --- |
| `alias k=kubectl` | Abkürzungen und Aliase zur Beschleunigung täglicher Operationen. |

```bash
# Häufige kubectl-Aliase
alias k=kubectl
alias kgp='kubectl get pods'
alias kgs='kubectl get services'
alias kgd='kubectl get deployments'
# Kurze Namen für Ressourcen verwenden
kubectl get po        # pods
kubectl get svc       # services
kubectl get deploy    # deployments
kubectl get ns        # namespaces
kubectl get no        # nodes
# Ressourcen auf Änderungen beobachten
kubectl get pods --watch
kubectl get events --watch
```

### Ressourcenauswahl

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get pods -l app=web` | Effiziente Wege zur Auswahl und Filterung von Ressourcen. |

```bash
# Nach Labels auswählen
kubectl get pods -l app=nginx
kubectl get pods -l 'environment in (prod,staging)'
kubectl get pods -l app=nginx,version!=v1.0
# Nach Feld auswählen
kubectl get pods --field-selector=status.phase=Running
kubectl get pods --field-selector=spec.nodeName=worker-node-1
# Selektoren kombinieren
kubectl get pods -l app=nginx --field-selector=status.phase=Running
```

### Ausgabeformatierung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl get pods -o wide` | Anpassen der Befehlsausgabe für bessere Lesbarkeit und Verarbeitung. |

```bash
# Verschiedene Ausgabeformate
kubectl get pods -o wide
kubectl get pods -o yaml
kubectl get pods -o json
kubectl get pods -o name
# Benutzerdefinierte Spalten
kubectl get pods -o custom-columns=NAME:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName
# JSONPath-Abfragen
kubectl get pods -o jsonpath='{.items[*].metadata.name}'
kubectl get pods -o jsonpath='{.items[*].spec.containers[*].image}'
```

### Sicherheit & Validierung

| Befehl | Aufgabe |
| --- | --- |
| `kubectl apply -f deployment.yaml --dry-run=client -o yaml` | Trockenlauf zur Vorschau von Änderungen |
| `kubectl apply -f deployment.yaml --validate=true --dry-run=client` | Konfiguration validieren |
| `kubectl diff -f deployment.yaml` | Unterschiede vor dem Anwenden anzeigen |
| `kubectl delete pod web --grace-period=0 --force` | Erzwingendes Löschen mit Grace Period |

## Relevante Links

- [Docker Spickzettel](./docker.md)
- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [DevOps Spickzettel](./devops.md)
- [Ansible Spickzettel](./ansible.md)
- [Git Spickzettel](./git.md)
- [Red Hat Enterprise Linux Spickzettel](./rhel.md)
- [Cybersecurity Spickzettel](./cybersecurity.md)
- [jq Spickzettel](./jq.md)
