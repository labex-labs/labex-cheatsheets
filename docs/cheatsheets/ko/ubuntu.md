---
reference: commands
title: "Ubuntu 명령어 치트 시트 | LabEx"
description: "Ubuntu 버전 확인, APT 업그레이드 미리 보기, Snap 패키지 관리부터 systemd, Netplan, SSH, UFW 문제 해결까지 터미널에서 바로 확인하세요."
pdfUrl: '/cheatsheets/pdf/ko/ubuntu-cheatsheet.pdf'
---

# Ubuntu 명령어 치트 시트

> [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
>
> Ubuntu 버전 확인, APT 업그레이드 미리 보기, Snap 패키지 관리부터 systemd, Netplan, SSH, UFW 문제 해결까지 터미널에서 바로 확인하세요.

## Ubuntu 버전 및 업그레이드

<!-- anchors: 시스템-정보-및-상태 시스템-설치-및-설정 ubuntu-centos-debian -->

### 배포판 및 커널

<!-- quick[Ubuntu 버전]: cat /etc/os-release -->

<!-- anchors: uname lscpu-lsblk uptime date-timedatectl -->

| 명령어 | 용도 |
| --- | --- |
| `cat /etc/os-release` | 버전 및 코드명 |
| `uname -a` | 실행 중인 커널과 아키텍처 |
| `dpkg --print-architecture` | 기본 패키지 아키텍처 |
| `uptime -s` | 마지막 부팅 시각 |

### 배포판 업그레이드 전 확인

<!-- anchors: 시스템-업데이트:-보안-패치 -->

| 명령어 | 용도 |
| --- | --- |
| `sudo apt update` | 패키지 목록 갱신 |
| `apt list --upgradable` | 업데이트 가능한 패키지 |
| `sudo apt -s full-upgrade` | 삭제 항목까지 미리 보기 |
| `sudo apt full-upgrade` | 확인 전에 삭제 목록 검토 |
| `sudo do-release-upgrade -c` | 새 Ubuntu 버전 확인 |
| `sudo do-release-upgrade` | 업데이트와 백업 후 시작 |

:::quiz ubuntu-release-1
업그레이드를 시작하지 않고 새 Ubuntu 버전을 확인하는 명령은?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

-c는 새 버전만 확인합니다. APT는 현재 버전의 패키지 업데이트를 확인합니다.
:::

## 패키지와 저장소

<!-- anchors: 패키지-관리 yumdnf-rhelfedora-yum-dnf -->

### APT 버전과 출처

<!-- quick[APT 후보 버전]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| 명령어 | 용도 |
| --- | --- |
| `apt-cache policy curl` | 설치 버전과 후보 버전 |
| `apt show curl` | 의존성과 설명 |
| `sudo apt install curl` | curl 설치 또는 업데이트 |
| `apt-mark showhold` | 버전 고정 패키지 목록 |
| `ls /etc/apt/sources.list.d/` | .sources와 .list 파일 확인 |

### dpkg로 설치 파일 추적

| 명령어 | 용도 |
| --- | --- |
| `dpkg -S /usr/bin/apt` | 경로를 제공하는 패키지 |
| `dpkg -L coreutils` | coreutils 설치 파일 목록 |
| `dpkg -s openssh-server` | 로컬 설치 상태 확인 |

### Snap 패키지

<!-- quick[Snap 업데이트 목록]: snap refresh --list -->

<!-- anchors: snap-snap flatpak-flatpak -->

| 명령어 | 용도 |
| --- | --- |
| `snap list` | 설치된 Snap과 채널 |
| `snap refresh --list` | Snap 업데이트 미리 보기 |
| `sudo snap refresh firefox` | Firefox Snap 업데이트 |
| `snap changes` | 최근 작업 내역 |

:::quiz ubuntu-dpkg-1
파일을 제공하는 설치된 패키지를 찾는 명령은?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

-S는 경로로 검색하고 -L은 패키지의 파일을 나열합니다.
:::

## 사용자, sudo, SSH

<!-- anchors: 사용자-및-권한-관리 -->

### 계정과 권한

<!-- anchors: who-w useradd-usermod-userdel groupadd-groups su-sudo passwd-chage -->

| 명령어 | 용도 |
| --- | --- |
| `id` | 현재 UID와 그룹 |
| `getent group sudo` | sudo 그룹 항목 조회 |
| `sudo -l` | 허용된 명령어 조회 |
| `sudo adduser devuser` | devuser 계정 생성 |

### SSH 키와 파일 권한

<!-- anchors: 파일-및-디렉토리-작업 ls cd-pwd mkdir-rmdir-rm cat-less-head-tail cp-mv find-locate chmod-chown scp-rsync 셸-및-스크립팅 history alias 입출력-리디렉션 bashrc-profile env -->

| 명령어 | 용도 |
| --- | --- |
| `pwd` | 작업 디렉터리 확인 |
| `ls -ld ~/.ssh` | 소유자와 권한 확인 |
| `chmod 700 ~/.ssh` | 소유자만 디렉터리 접근 |
| `chmod 600 ~/.ssh/authorized_keys` | 소유자만 읽기와 쓰기 허용 |

:::quiz linux-cd-pwd-1
현재 작업 디렉토리를 보여주는 명령어는 무엇입니까?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` 명령어 (print working directory) 는 현재 위치한 디렉토리의 전체 경로를 표시합니다.
:::

:::quiz linux-chmod-1
`chmod 755 filename`은 권한을 어떻게 설정합니까?

- [ ] 소유자에게 읽기, 쓰기, 실행; 그룹 및 다른 사용자에게 읽기
- [ ] 소유자에게 읽기, 쓰기; 그룹 및 다른 사용자에게 읽기, 실행
- [x] 소유자에게 읽기, 쓰기, 실행; 그룹 및 다른 사용자에게 읽기, 실행
- [ ] 소유자에게 읽기, 쓰기; 그룹 및 다른 사용자에게 읽기

`chmod 755`는 다음과 같이 설정합니다: 소유자 = 7 (rwx), 그룹 = 5 (r-x), 다른 사용자 = 5 (r-x). 이는 실행 가능한 파일 및 디렉토리에 대한 일반적인 권한 설정입니다.
:::

### 다시 읽기 전 OpenSSH 검증

| 명령어 | 용도 |
| --- | --- |
| `sudo sshd -t` | 구문 및 호스트 키 확인 |
| `sudo sshd -T` | 적용할 서버 설정 보기 |
| `sudo sshd -t && sudo systemctl reload ssh` | 현재 연결을 유지하고 새 로그인 확인 |

## 서비스와 프로세스

<!-- anchors: 프로세스-관리 htop-systemctl systemctl -->

### systemd 실패 유닛

<!-- quick[실패한 유닛]: systemctl --failed -->

| 명령어 | 용도 |
| --- | --- |
| `systemctl --failed` | 실패한 유닛 목록 |
| `systemctl status cron` | 상태 및 최근 메시지 |
| `systemctl is-enabled cron` | 자동 시작 여부 |
| `systemctl cat cron` | 유닛과 추가 설정 확인 |

### 서비스 변경 적용

| 명령어 | 용도 |
| --- | --- |
| `sudo systemctl daemon-reload` | 수정한 유닛 파일 다시 읽기 |
| `sudo systemctl restart cron` | cron 즉시 재시작 |
| `sudo systemctl enable --now cron` | 지금 시작하고 자동 시작 설정 |
| `systemctl list-timers --all` | APT 등 예약 작업 확인 |

### 프로세스 확인

<!-- anchors: ps kill-killall jobs-bg-fg top-htop -->

| 명령어 | 용도 |
| --- | --- |
| `pgrep -a -x cron` | cron 이름으로 정확히 검색 |
| `ps -C cron -o pid,user,etime,cmd` | 소유자와 실행 시간 확인 |
| `kill -l 9` | 보내지 않고 신호 9 확인 |

:::quiz linux-kill-1
`kill -9`는 프로세스에 어떤 시그널을 보냅니까?

- [ ] SIGTERM (정상 종료)
- [ ] SIGHUP (연결 끊기)
- [ ] SIGINT (인터럽트)
- [x] SIGKILL (강제 종료, 무시 불가)

`kill -9`는 SIGKILL 을 보내 프로세스를 즉시 강제 종료합니다. 이 시그널은 프로세스에 의해 캡처되거나 무시될 수 없으므로 응답하지 않는 프로세스를 종료하는 데 유용합니다.
:::

## Netplan, IP 및 DNS

<!-- anchors: 네트워크-작업 -->

### Netplan 설정

<!-- anchors: ip-ifconfig -->

| 명령어 | 용도 |
| --- | --- |
| `ls /etc/netplan/` | 로컬 YAML 파일 확인 |
| `sudo netplan get ethernets` | 병합된 이더넷 설정 조회 |
| `sudo netplan generate` | 적용 없이 설정 파일 생성 |
| `sudo netplan try --timeout 120` | 콘솔에서 연결 확인 후 120초 안에 승인 |

### 경로 및 DNS 확인

<!-- quick[IP 주소]: ip -br addr -->

<!-- anchors: ping-traceroute -->

| 명령어 | 용도 |
| --- | --- |
| `ip -br addr` | 인터페이스별 주소 |
| `ip route show default` | 기본 IPv4 경로 |
| `resolvectl status` | 인터페이스별 DNS 서버 |
| `resolvectl query ubuntu.com` | 이름 확인 테스트 |
| `ping -c 4 127.0.0.1` | 로컬 루프백만 확인 |

:::quiz linux-ping-1
`ping -c 4` 명령어는 무엇을 합니까?

- [ ] 4 초 타임아웃으로 핑
- [x] 4 개의 핑 패킷을 보내고 중지
- [ ] 4 개의 다른 호스트에 핑
- [ ] 핑 사이에 4 초 대기

`-c` 옵션은 보낼 패킷 수를 지정합니다. `ping -c 4`는 정확히 4 개의 ICMP 에코 요청 패킷을 보내고 결과를 표시한 후 중지합니다.
:::

## UFW 방화벽

<!-- anchors: 보안-및-모범-사례 ufw-iptables -->

### 포트 및 규칙 확인

<!-- quick[UFW 상태]: sudo ufw status verbose -->

<!-- anchors: netstat-ss -->

| 명령어 | 용도 |
| --- | --- |
| `sudo ss -lntp` | TCP 수신 소켓과 프로세스 |
| `sudo ufw status verbose` | 상태 및 활성 시 기본 정책 |
| `sudo ufw status numbered` | 활성 규칙 번호 확인 |

### SSH 허용 전 미리 보기

| 명령어 | 용도 |
| --- | --- |
| `sudo ufw app info OpenSSH` | 설치된 프로필의 포트 확인 |
| `sudo ufw --dry-run allow OpenSSH` | 미리 보기만 수행. 실제 포트와 비교 |
| `sudo ufw show added` | 비활성 상태에서도 등록 규칙 확인 |

:::quiz ubuntu-ufw-1
UFW 변경 사항을 적용하지 않고 미리 보는 옵션은?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

변경 내용을 출력하고 방화벽 설정은 그대로 둡니다.
:::

## 로그 및 복구

<!-- anchors: 텍스트-처리-및-검색 journalctl-dmesg 로그-모니터링:-보안-이벤트 -->

### 부팅 및 SSH 로그

<!-- quick[부팅 후 오류]: sudo journalctl -b -p err -->

<!-- anchors: usb grub -->

| 명령어 | 용도 |
| --- | --- |
| `sudo journalctl -b -p err` | 부팅 후 오류 이상 로그 |
| `sudo journalctl --list-boots` | 기록된 부팅 목록 |
| `sudo journalctl -b -1 -e` | 이전 부팅 로그 끝부분 확인 |
| `sudo journalctl -u ssh -n 50 --no-pager` | SSH 서비스 최근 로그 50개 |

### APT 기록과 복구

<!-- anchors: grep sed-awk sort-uniq-wc cut-paste -->

| 명령어 | 용도 |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | 현재 로그에서 업그레이드 검색 |
| `sudo dpkg --audit` | 미완료 설치 확인 |
| `sudo dpkg --configure -a` | APT 작업 종료 후 설정 재개 |
| `sudo apt-get -s --fix-broken install` | 의존성 복구 시뮬레이션 |

:::quiz linux-grep-1
대소문자를 구분하지 않는 검색을 수행하는 `grep` 옵션은 무엇입니까?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` 옵션은 grep 을 대소문자 구분 없이 만들어 "Error", "ERROR", "error" 모두 일치시킵니다.
:::

## 저장 공간과 메모리

<!-- anchors: 시스템-모니터링-및-성능 문제-해결-및-복구 성능-문제:-리소스-분석 -->

### 디스크 및 메모리 부족 확인

<!-- quick[디스크 여유 공간]: df -h / /boot -->

<!-- anchors: du free-vmstat io-iostat-iotop fsck -->

| 명령어 | 용도 |
| --- | --- |
| `df -h / /boot` | 커널 업데이트 전 여유 공간 |
| `df -i /` | inode 고갈 여부 확인 |
| `sudo du -xhd1 /var` | 같은 파일 시스템의 하위 폴더 비교 |
| `sudo journalctl --disk-usage` | 저널 디스크 사용량 |
| `free -h` | 가용 메모리와 스왑 확인 |

### APT 설정 백업

<!-- anchors: 아카이브-및-압축 tar gzip-zip tar-1 checksums -->

| 명령어 | 용도 |
| --- | --- |
| `umask 077` | 현재 셸의 새 파일을 소유자로 제한 |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | 새 이름으로 비공개 저장 |
| `tar -tzf apt.tgz` | 풀지 않고 내용 확인 |

## 관련 링크

- [셸 치트 시트](./shell.md)
- [tmux 치트시트](./tmux.md)
- [Docker 치트 시트](./docker.md)
- [Ansible 치트 시트](./ansible.md)
- [DevOps 치트 시트](./devops.md)
