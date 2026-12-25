---
reference: commands
title: 'Docker 명령어 치트 시트 | LabEx'
description: '컨테이너 목록을 확인하고 셸을 열거나 마지막 로그 50줄을 읽어 보세요. 예시의 web을 컨테이너 이름이나 ID로 바꿔 사용하세요.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Docker 명령어 치트 시트

> [실습으로 Docker 명령어 연습하기](https://labex.io/ko/learn/docker)
>
> 이 Docker 명령어 치트 시트를 Docker 설치, 컨테이너 실행, 이미지 관리, 로그 확인, 명령 실행, Dockerfile 작성, 볼륨과 네트워크 설정, Docker Compose 사용 및 로컬 리소스 정리를 위한 빠른 참고 자료로 활용하세요.

## 설치 및 설정

### Linux 설치

| 명령어 | 작업 |
| --- | --- |
| `sudo apt update` | 패키지 관리자 업데이트 |
| `sudo apt update && sudo apt install docker-ce` | Docker 설치 |

```bash
# 패키지 관리자 업데이트
sudo apt update
# 필수 패키지 설치
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Docker 공식 GPG 키 추가
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Docker 리포지토리 추가
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Docker 설치
sudo apt update && sudo apt install docker-ce
# Docker 서비스 시작
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows 및 macOS

| 명령어 | 작업 |
| --- | --- |
| `brew install --cask docker` | GUI 기반 관리를 위해 Docker Desktop 을 설치합니다. |

```bash
# Windows: docker.com에서 Docker Desktop 다운로드
# macOS: Homebrew 사용 또는 docker.com에서 다운로드
brew install --cask docker
# 또는 다음에서 직접 다운로드:
# https://www.docker.com/products/docker-desktop
```

### 설치 후 설정

| 명령어 | 작업 |
| --- | --- |
| `docker run hello-world` | 비-root 사용을 위한 Docker 구성 및 설치 확인. |

```bash
# Docker 그룹에 사용자 추가 (Linux)
sudo usermod -aG docker $USER
# 그룹 변경 사항 적용을 위해 로그아웃 후 다시 로그인
# Docker 설치 확인
docker --version
docker run hello-world
```

### Docker Compose 설치

| 명령어 | 작업 |
| --- | --- |
| `docker compose version` | 다중 컨테이너 애플리케이션을 위해 Docker Compose 를 설치합니다. |

```bash
# Linux: curl을 통해 설치
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# 설치 확인
docker-compose --version
# 참고: Docker Desktop에는 Compose가 포함되어 있습니다
```

## 기본 Docker 명령어

### 시스템 정보: `docker version` / `docker system info`

<!-- quick: docker info -->

| 명령어 | 작업 |
| --- | --- |
| `docker version` | Docker 버전 정보 표시 |
| `docker system info` | 시스템 전체 Docker 정보 표시 |

```bash
# Docker 버전 정보 표시
docker version
# 시스템 전체 Docker 정보 표시
docker system info
# Docker 명령어 도움말 표시
docker help
docker <command> --help
```

### 컨테이너 실행: `docker run`

| 명령어 | 작업 |
| --- | --- |
| `docker run -it ubuntu:latest bash` | 대화형으로 컨테이너 실행 |
| `docker run -p 8080:80 nginx` | 포트 매핑을 사용하여 실행 |
| `docker run --rm hello-world` | 종료 후 자동 제거하며 실행 |

```bash
# 대화형으로 컨테이너 실행
docker run -it ubuntu:latest bash
# 컨테이너를 백그라운드에서 실행 (분리 모드)
docker run -d --name my-container
nginx
# 포트 매핑을 사용하여 실행
docker run -p 8080:80 nginx
# 종료 후 자동 제거하며 실행
docker run --rm hello-world
```

:::quiz docker-run-1
`docker run -d`는 무엇을 수행합니까?

- [ ] 컨테이너를 디버그 모드로 실행합니다
- [ ] 컨테이너가 중지되면 삭제합니다
- [x] 컨테이너를 분리 모드 (백그라운드) 로 실행합니다
- [ ] 기본 설정으로 컨테이너를 실행합니다

`-d` 플래그는 컨테이너를 분리 모드로 실행하여 백그라운드에서 실행하고 즉시 터미널 제어권을 반환합니다. 이는 장기 실행 서비스에 유용합니다.
:::

### 컨테이너 목록: `docker ps`

<!-- quick: docker ps -a -->

| 명령어 | 작업 |
| --- | --- |
| `docker ps` | 실행 중인 컨테이너 목록 |
| `docker ps -a` | 모든 컨테이너 목록 (중지된 컨테이너 포함) |
| `docker ps -q` | 컨테이너 ID만 목록화 |
| `docker ps -l` | 가장 최근에 생성된 컨테이너 표시 |

## 컨테이너 관리

### 컨테이너 수명 주기: `start` / `stop` / `restart`

| 명령어 | 작업 |
| --- | --- |
| `docker stop container_name` | 실행 중인 컨테이너 중지 |
| `docker start container_name` | 중지된 컨테이너 시작 |
| `docker restart container_name` | 컨테이너 재시작 |

```bash
# 실행 중인 컨테이너 중지
docker stop container_name
# 중지된 컨테이너 시작
docker start container_name
# 컨테이너 재시작
docker restart container_name
# 컨테이너 프로세스 일시 중지/재개
docker pause container_name
docker unpause container_name
```

### 명령어 실행: `docker exec`

<!-- quick: docker exec -it web sh -->

| 명령어 | 작업 |
| --- | --- |
| `docker exec -it container_name bash` | 대화형 bash 셸 실행 |
| `docker exec container_name ls -la` | 단일 명령어 실행 |
| `docker exec -u root container_name whoami` | 다른 사용자로 실행 |
| `docker exec -w /app container_name pwd` | 특정 디렉토리에서 실행 |

### 컨테이너 제거: `docker rm`

| 명령어 | 작업 |
| --- | --- |
| `docker rm container_name` | 중지된 컨테이너 제거 |
| `docker rm -f container_name` | 실행 중인 컨테이너 강제 제거 |
| `docker rm container1 container2` | 여러 컨테이너 제거 |
| `docker container prune` | 중지된 모든 컨테이너 제거 |

### 컨테이너 로그: `docker logs`

<!-- quick: docker logs --tail 50 web -->

| 명령어 | 작업 |
| --- | --- |
| `docker logs container_name` | 컨테이너 로그 보기 |
| `docker logs -f container_name` | 실시간으로 로그 추적 |
| `docker logs --tail 50 container_name` | 최근 로그만 표시 |
| `docker logs -t container_name` | 타임스탬프와 함께 로그 보기 |

## 이미지 관리

### 이미지 빌드: `docker build`

| 명령어 | 작업 |
| --- | --- |
| `docker build .` | 현재 디렉토리에서 이미지 빌드 |
| `docker build -t myapp:latest .` | 이미지 빌드 및 태그 지정 |
| `docker build --build-arg VERSION=1.0 -t myapp .` | 빌드 인수를 사용하여 빌드 |
| `docker build --no-cache -t myapp .` | 캐시를 사용하지 않고 빌드 |

:::quiz docker-build-1
`docker build -t myapp:latest .`는 무엇을 수행합니까?

- [x] 현재 디렉토리에서 "myapp:latest" 태그로 Docker 이미지를 빌드합니다
- [ ] "myapp"이라는 컨테이너를 실행합니다
- [ ] Docker Hub 에서 "myapp:latest" 이미지를 가져옵니다
- [ ] "myapp:latest" 이미지를 삭제합니다

`-t` 플래그는 이미지를 "myapp:latest"로 태그 지정하며, `.` 은 빌드 컨텍스트 (현재 디렉토리) 를 지정합니다. 이 명령어는 현재 디렉토리의 Dockerfile 로부터 새 이미지를 빌드합니다.
:::

### 이미지 검사: `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| 명령어 | 작업 |
| --- | --- |
| `docker images` | 모든 로컬 이미지 목록 |
| `docker images nginx` | 특정 필터로 이미지 목록화 |
| `docker inspect image_name` | 이미지 세부 정보 표시 |
| `docker history image_name` | 이미지 빌드 기록 보기 |

### 레지스트리 작업: `docker pull` / `docker push`

| 명령어 | 작업 |
| --- | --- |
| `docker pull nginx:latest` | Docker Hub에서 이미지 가져오기 |
| `docker pull ubuntu:20.04` | 특정 버전 가져오기 |
| `docker push myusername/myapp:latest` | 레지스트리로 이미지 푸시 |
| `docker tag myapp:latest myusername/myapp:v1.0` | 푸시 전 이미지 태그 지정 |

### 이미지 정리: `docker rmi` / `docker image prune`

| 명령어 | 작업 |
| --- | --- |
| `docker rmi image_name` | 특정 이미지 제거 |
| `docker image prune` | 사용하지 않는 이미지 제거 |
| `docker image prune -a` | 모든 사용하지 않는 이미지 제거 (댕글링 이미지뿐만 아니라) |
| `docker rmi -f image_name` | 이미지 강제 제거 |

## Dockerfile 기본 사항

### 필수 명령어

| 명령어 | 작업 |
| --- | --- |
| `FROM node:22` | 이미지 빌드를 위한 핵심 Dockerfile 명령어. |

```dockerfile
# 베이스 이미지
FROM ubuntu:20.04
# 유지 관리자 정보 설정
LABEL maintainer="user@example.com"
# 패키지 설치
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# 호스트에서 컨테이너로 파일 복사
COPY app.py /app/
# 작업 디렉토리 설정
WORKDIR /app
# 포트 노출
EXPOSE 8000
```

:::quiz dockerfile-1
Dockerfile 에서 `FROM` 명령어의 목적은 무엇입니까?

- [ ] 호스트에서 컨테이너로 파일을 복사합니다
- [x] 기반이 될 베이스 이미지를 지정합니다
- [ ] 환경 변수를 설정합니다
- [ ] 컨테이너 시작 시 실행될 명령어를 정의합니다

`FROM` 명령어는 Dockerfile 의 첫 번째 주석이 아닌 명령어여야 합니다. 이는 이미지 빌드의 기반이 될 베이스 이미지를 지정하여 컨테이너의 토대를 제공합니다.
:::

### 런타임 구성

| 명령어 | 작업 |
| --- | --- |
| `CMD ["node", "server.js"]` | 컨테이너 실행 방식을 구성합니다. |

```dockerfile
# 환경 변수 설정
ENV PYTHON_ENV=production
ENV PORT=8000
# 보안을 위해 사용자 생성
RUN useradd -m appuser
USER appuser
# 시작 명령어 정의
CMD ["python3", "app.py"]
# 고정된 명령어를 위해 ENTRYPOINT 사용
ENTRYPOINT ["python3"]
CMD ["app.py"]
# 헬스 체크 설정
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### 기본 Compose 명령어: `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| 명령어 | 작업 |
| --- | --- |
| `docker-compose up` | 포그라운드에서 서비스 시작 |
| `docker-compose up -d` | 백그라운드에서 서비스 시작 |
| `docker-compose up --build` | 서비스 빌드 및 시작 |
| `docker-compose down` | 서비스 중지 및 제거 |
| `docker-compose down -v` | 볼륨과 함께 중지 및 제거 |

:::quiz docker-compose-1
`docker-compose up -d`는 무엇을 수행합니까?

- [ ] 실행 중인 모든 컨테이너를 중지합니다
- [ ] 컨테이너를 시작하지 않고 이미지를 빌드합니다
- [ ] 모든 서비스의 로그를 표시합니다
- [x] docker-compose.yml 에 정의된 모든 서비스를 분리 모드 (detached mode) 로 시작합니다

`-d` 플래그는 컨테이너를 분리 모드 (백그라운드) 로 실행합니다. `docker-compose up`은 docker-compose.yml 파일을 읽고 정의된 모든 서비스를 시작하여 다중 컨테이너 애플리케이션 관리를 용이하게 합니다.
:::

### 서비스 관리

| 명령어 | 작업 |
| --- | --- |
| `docker-compose ps` | 실행 중인 서비스 목록 |
| `docker-compose logs service_name` | 서비스 로그 보기 |
| `docker-compose logs -f` | 모든 서비스 로그 추적 |
| `docker-compose restart service_name` | 특정 서비스 재시작 |

### 샘플 docker-compose.yml

| 명령어 | 작업 |
| --- | --- |
| `docker compose config` | 다중 서비스 애플리케이션 구성 예시. |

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

## 네트워킹 및 볼륨

### 컨테이너 네트워킹

| 명령어 | 작업 |
| --- | --- |
| `docker network ls` | 네트워크 목록 |
| `docker network create mynetwork` | 사용자 정의 네트워크 생성 |
| `docker run --network mynetwork nginx` | 특정 네트워크에서 컨테이너 실행 |
| `docker network connect mynetwork container_name` | 실행 중인 컨테이너를 네트워크에 연결 |
| `docker network inspect mynetwork` | 네트워크 세부 정보 검사 |

### 포트 매핑

| 명령어 | 작업 |
| --- | --- |
| `docker run -p 8080:80 nginx` | 단일 포트 매핑 |
| `docker run -p 8080:80 -p 8443:443 nginx` | 여러 포트 매핑 |
| `docker run -p 127.0.0.1:8080:80 nginx` | 특정 호스트 인터페이스에 매핑 |
| `docker run -P nginx` | 이미지에 정의된 모든 포트 노출 |

:::quiz docker-port-1
`docker run -p 8080:80 nginx`에서 포트 번호는 무엇을 의미합니까?

- [x] 8080 은 호스트 포트, 80 은 컨테이너 포트입니다
- [ ] 80 은 호스트 포트, 8080 은 컨테이너 포트입니다
- [ ] 두 포트 모두 컨테이너 포트입니다
- [ ] 두 포트 모두 호스트 포트입니다

형식은 `-p host_port:container_port`입니다. 호스트 머신의 8080 포트가 컨테이너 내부의 80 포트에 매핑되어, localhost:8080 을 통해 컨테이너에서 실행 중인 nginx 웹 서버에 액세스할 수 있습니다.
:::

### 데이터 볼륨: `docker volume`

<!-- quick: docker volume ls -->

| 명령어 | 작업 |
| --- | --- |
| `docker volume create myvolume` | 이름 있는 볼륨 생성 |
| `docker volume ls` | 모든 볼륨 목록 |
| `docker volume inspect myvolume` | 볼륨 세부 정보 검사 |
| `docker volume rm myvolume` | 볼륨 제거 |
| `docker volume prune` | 사용하지 않는 볼륨 제거 |

### 볼륨 마운트

| 명령어 | 작업 |
| --- | --- |
| `docker run -v myvolume:/data nginx` | 이름 있는 볼륨 마운트 |
| `docker run -v /host/path:/container/path nginx` | 호스트 디렉토리 마운트 (바인드 마운트) |
| `docker run -v $(pwd):/app nginx` | 현재 디렉토리 마운트 |
| `docker run -v /host/path:/container/path:ro nginx` | 읽기 전용 마운트 |

## 컨테이너 검사 및 디버깅

### 컨테이너 세부 정보: `docker inspect`

| 명령어 | 작업 |
| --- | --- |
| `docker inspect container_name` | 컨테이너 구성 검사 |
| `docker inspect --format='{{.Mounts}}' container_name` | 마운트된 볼륨 가져오기 |

```bash
# 컨테이너 구성 검사
docker inspect container_name
# 포맷을 사용하여 특정 정보 가져오기
docker inspect --format='{{.State.Status}}'
container_name
# IP 주소 가져오기
docker inspect --format='{{.NetworkSettings.IPAddress}}'
container_name
# 마운트된 볼륨 가져오기
docker inspect --format='{{.Mounts}}' container_name
```

### 리소스 모니터링

<!-- quick: docker stats --no-stream -->

| 명령어 | 작업 |
| --- | --- |
| `docker top container_name` | 컨테이너 내 실행 중인 프로세스 표시 |
| `docker stats` | 실시간 리소스 사용량 통계 표시 |
| `docker stats container_name` | 특정 컨테이너 통계 표시 |
| `docker events` | 실시간으로 이벤트 모니터링 |

### 파일 작업: `docker cp`

| 명령어 | 작업 |
| --- | --- |
| `docker cp container_name:/path/to/file ./` | 컨테이너에서 호스트로 파일 복사 |
| `docker cp ./file container_name:/path/to/destination` | 호스트에서 컨테이너로 파일 복사 |
| `docker cp -a ./directory container_name:/path/` | 권한 유지를 위해 아카이브 모드로 복사 |

```bash
# 컨테이너에서 호스트로 파일 복사
docker cp container_name:/path/to/file ./
# 호스트에서 컨테이너로 파일 복사
docker cp ./file container_name:/path/to/destination
# 디렉토리 복사
docker cp ./directory
container_name:/path/to/destination/
# 권한 유지를 위해 아카이브 모드로 복사
docker cp -a ./directory container_name:/path/
```

### 문제 해결

| 명령어 | 작업 |
| --- | --- |
| `docker exec container_name ps aux` | 컨테이너 프로세스 보기 |
| `docker exec container_name ping google.com` | 네트워크 연결 테스트 |
| `docker exec container_name df -h` | 디스크 사용량 확인 |

```bash
# 컨테이너 종료 코드 확인
docker inspect --format='{{.State.ExitCode}}'
container_name
# 컨테이너 프로세스 보기
docker exec container_name ps aux
# 네트워크 연결 테스트
docker exec container_name ping google.com
# 디스크 사용량 확인
docker exec container_name df -h
```

## 레지스트리 및 인증

### Docker Hub 작업: `docker login` / `docker search`

| 명령어 | 작업 |
| --- | --- |
| `docker login` | Docker Hub 로그인 |
| `docker login registry.example.com` | 특정 레지스트리에 로그인 |
| `docker search nginx` | Docker Hub에서 이미지 검색 |
| `docker search --filter stars=100 nginx` | 필터를 사용하여 검색 |

### 이미지 태그 지정 및 게시

| 명령어 | 작업 |
| --- | --- |
| `docker push username/myapp:v1.0` | Docker Hub로 푸시 |
| `docker push registry.example.com/myapp:latest` | 비공개 레지스트리로 푸시 |

```bash
# 레지스트리를 위한 이미지 태그 지정
docker tag myapp:latest username/myapp:v1.0
docker tag myapp:latest
registry.example.com/myapp:latest
# Docker Hub로 푸시
docker push username/myapp:v1.0
# 비공개 레지스트리로 푸시
docker push registry.example.com/myapp:latest
```

### 비공개 레지스트리

| 명령어 | 작업 |
| --- | --- |
| `docker pull registry.company.com/myapp:latest` | 비공개 레지스트리에서 가져오기 |
| `docker run -d -p 5000:5000 --name registry registry:2` | 로컬 레지스트리 실행 |

```bash
# 비공개 레지스트리에서 가져오기
docker pull registry.company.com/myapp:latest
# 로컬 레지스트리 실행
docker run -d -p 5000:5000 --name registry registry:2
# 로컬 레지스트리로 태그 지정
docker tag myapp localhost:5000/myapp
docker push localhost:5000/myapp
```

### 이미지 보안

| 명령어 | 작업 |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Docker Content Trust 활성화 |
| `docker push username/myapp:signed` | 이미지 서명 및 푸시 |
| `docker trust inspect username/myapp:signed` | 이미지 서명 검증 |
| `docker scan myapp:latest` | 취약점에 대해 이미지 스캔 |

## 시스템 정리 및 유지 관리

### 시스템 정리: `docker system prune`

| 명령어 | 작업 |
| --- | --- |
| `docker system prune` | 사용하지 않는 컨테이너, 네트워크, 이미지 제거 |
| `docker system prune -a --volumes` | 정리 시 사용하지 않는 볼륨 포함 |
| `docker system prune -a -f` | 모든 것 제거 (주의하여 사용) |
| `docker system df` | 공간 사용량 표시 |

### 대상 정리

| 명령어 | 작업 |
| --- | --- |
| `docker container prune` | 중지된 컨테이너 제거 |
| `docker image prune -a` | 사용하지 않는 이미지 제거 |
| `docker volume prune` | 사용하지 않는 볼륨 제거 |
| `docker network prune` | 사용하지 않는 네트워크 제거 |

### 일괄 작업

| 명령어 | 작업 |
| --- | --- |
| `docker stop $(docker ps -q)` | 실행 중인 모든 컨테이너 중지 |
| `docker rm $(docker ps -aq)` | 모든 컨테이너 제거 |
| `docker rmi $(docker images -q)` | 모든 이미지 제거 |
| `docker rmi $(docker images -f "dangling=true" -q)` | 댕글링 이미지(dangling images)만 제거 |

### 리소스 제한

| 명령어 | 작업 |
| --- | --- |
| `docker run --memory=512m nginx` | 메모리 사용량 제한 |
| `docker run --cpus="1.5" nginx` | CPU 사용량 제한 |
| `docker run --memory=1g --cpus="2.0" nginx` | CPU 및 메모리 모두 제한 |
| `docker run --restart=always nginx` | 재시작 정책 설정 |

## Docker 구성 및 설정

### 데몬 구성

| 명령어 | 작업 |
| --- | --- |
| `docker info` | 프로덕션 사용을 위해 Docker 데몬 구성. |

```bash
# 데몬 구성 편집
sudo nano
/etc/docker/daemon.json
# 예시 구성:
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Docker 서비스 재시작
sudo systemctl restart docker
```

### 환경 변수

| 명령어 | 작업 |
| --- | --- |
| `printenv DOCKER_HOST` | 환경 변수를 사용하여 Docker 클라이언트 동작 구성. |

```bash
# Docker 호스트 설정
export
DOCKER_HOST=tcp://remote-docker:2376
# TLS 인증 활성화
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/path/to/c
erts
# 기본 레지스트리 설정
export
DOCKER_REGISTRY=registry.co
mpany.com
# 디버그 출력
export DOCKER_BUILDKIT=1
```

### 성능 튜닝

| 명령어 | 작업 |
| --- | --- |
| `docker stats --no-stream` | 더 나은 성능을 위해 Docker 최적화. |

```bash
# 실험적 기능 활성화
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# 스토리지 드라이버 옵션 구성
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# 로깅 구성
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## 모범 사례

### 보안 모범 사례

| 명령어 | 작업 |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | 컨테이너를 안전하게 유지하고 프로덕션 준비 상태로 유지. |

```dockerfile
# Dockerfile에서 비-root 사용자로 실행
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# 'latest' 대신 특정 이미지 태그 사용
FROM node:16.20.0-alpine
# 가능한 경우 읽기 전용 파일 시스템 사용
docker run --read-only nginx
```

### 성능 최적화

| 명령어 | 작업 |
| --- | --- |
| `docker system df` | 속도와 리소스 효율성을 위해 컨테이너 최적화. |

```dockerfile
# 이미지 크기를 줄이기 위해 다단계 빌드 사용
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

## 관련 링크

- [Kubernetes 치트 시트](./kubernetes.md)
- [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
- [Shell 치트 시트](./shell.md)
- [DevOps 치트 시트](./devops.md)
- [Ansible 치트 시트](./ansible.md)
- [Git 치트 시트](./git.md)
- [Red Hat Enterprise Linux 치트 시트](./rhel.md)
- [Python 치트 시트](https://labex.io/pythoncheatsheet/ko)
