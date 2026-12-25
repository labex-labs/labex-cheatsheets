---
reference: commands
title: 'Red Hat Enterprise Linux 치트 시트 | LabEx'
description: '포괄적인 치트 시트로 Red Hat Enterprise Linux(RHEL) 관리를 학습하세요. RHEL 명령어, 시스템 관리, SELinux, 패키지 관리 및 엔터프라이즈 Linux 관리를 위한 빠른 참조 자료입니다.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Red Hat Enterprise Linux 치트 시트

> [실습 랩을 통해 Red Hat Enterprise Linux 배우기](https://labex.io/ko/learn/rhel)
>
> 실습 랩과 실제 시나리오를 통해 Red Hat Enterprise Linux 를 학습하세요. LabEx 는 필수 시스템 관리, 패키지 관리, 서비스 관리, 네트워크 구성, 스토리지 관리 및 보안을 다루는 포괄적인 RHEL 과정을 제공합니다. 엔터프라이즈 Linux 운영 및 시스템 관리 기술을 마스터하세요.

## 시스템 정보 및 모니터링

### 시스템 버전: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| 명령어 | 작업 |
| --- | --- |
| `cat /etc/redhat-release` | RHEL 버전 표시 |
| `cat /etc/os-release` | 대체 방법 |
| `uname -r` | 커널 버전 표시 |
| `uname -m` | 시스템 아키텍처 표시 |

### 시스템 성능: `top` / `htop`

| 명령어 | 작업 |
| --- | --- |
| `top` | 실시간 프로세스 모니터 |
| `htop` | 향상된 프로세스 뷰어 (설치된 경우) |
| `pstree` | 프로세스 트리 표시 |
| `ps aux` | 모든 프로세스 표시 |

### 메모리 정보: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| 명령어 | 작업 |
| --- | --- |
| `free -h` | 사람이 읽기 쉬운 형식으로 메모리 사용량 표시 |
| `cat /proc/meminfo` | 상세 메모리 정보 표시 |
| `swapon --show` | 스왑 사용량 표시 |

### 디스크 사용량: `df` / `du`

<!-- quick: df -h -->

| 명령어 | 작업 |
| --- | --- |
| `df -h` | 파일 시스템 사용량 표시 |
| `du -sh /var/log/*` | 디렉터리 크기 표시 |
| `du -h --max-depth=1 / \| sort -hr` | 가장 큰 디렉터리 표시 |

### 시스템 가동 시간: `uptime` / `who`

| 명령어 | 작업 |
| --- | --- |
| `uptime` | 시스템 가동 시간 및 로드 표시 |
| `who` | 로그인한 사용자 표시 |
| `whoami` | 현재 사용자 표시 |
| `last` | 마지막 로그인 기록 표시 |

### 하드웨어 정보: `lscpu` / `lsblk`

| 명령어 | 작업 |
| --- | --- |
| `lscpu` | CPU 정보 표시 |
| `lsblk` | 블록 장치 표시 |
| `lspci` | PCI 장치 표시 |
| `lsusb` | USB 장치 표시 |

## 패키지 관리

### 패키지 설치: `dnf install` / `yum install`

| 명령어 | 작업 |
| --- | --- |
| `sudo dnf install package-name` | 패키지 설치 (RHEL 8 이상) |
| `sudo yum install package-name` | 패키지 설치 (RHEL 7) |
| `sudo rpm -i package.rpm` | 로컬 RPM 파일 설치 |

```bash
# 패키지 설치 (RHEL 8 이상)
sudo dnf install package-name
# 패키지 설치 (RHEL 7)
sudo yum install package-name
# 로컬 RPM 파일 설치
sudo rpm -i package.rpm
# 특정 저장소에서 설치
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
RHEL 에서 `dnf` 와 `yum` 의 차이점은 무엇입니까?

- [x] dnf 는 RHEL 8 이상을 위한 최신 패키지 관리자이며, yum 은 RHEL 7 에서 사용됩니다
- [ ] dnf 는 개발 패키지용이고, yum 은 프로덕션용입니다
- [ ] 차이점이 없으며, 둘은 동일합니다
- [ ] dnf 는 더 이상 사용되지 않으며, 항상 yum 을 사용해야 합니다

DNF (Dandified YUM) 는 YUM 의 차세대 버전이며 RHEL 8 이상에서 기본 패키지 관리자입니다. YUM 은 여전히 RHEL 7 에서 사용됩니다. DNF 는 더 나은 성능과 종속성 해결 기능을 제공합니다.
:::

### 패키지 업데이트: `dnf update` / `yum update`

| 명령어 | 작업 |
| --- | --- |
| `sudo dnf update` | 모든 패키지 업데이트 |
| `sudo dnf update package-name` | 특정 패키지 업데이트 |
| `dnf check-update` | 사용 가능한 업데이트 확인 |
| `sudo dnf update --security` | 보안 패치만 업데이트 |

### 패키지 정보: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| 명령어 | 작업 |
| --- | --- |
| `dnf info package-name` | 패키지 정보 표시 |
| `rpm -qa` | 설치된 패키지 목록 표시 |
| `dnf search keyword` | 패키지 검색 |
| `dnf deplist package-name` | 패키지 종속성 표시 |

## 파일 및 디렉터리 작업

### 탐색: `cd` / `pwd` / `ls`

| 명령어 | 작업 |
| --- | --- |
| `cd /path/to/directory` | 디렉터리 변경 |
| `pwd` | 현재 디렉터리 표시 |
| `ls -la` | 파일 및 디렉터리 나열 |
| `ls -lh` | 파일 크기와 함께 나열 |
| `ls -a` | 숨김 파일 표시 |

### 파일 작업: `cp` / `mv` / `rm`

| 명령어 | 작업 |
| --- | --- |
| `cp source.txt destination.txt` | 파일 복사 |
| `cp -r /source/dir/ /dest/dir/` | 디렉터리 재귀적으로 복사 |
| `mv oldname.txt newname.txt` | 파일 이동/이름 변경 |
| `rm filename.txt` | 파일 제거 |
| `rm -rf directory/` | 디렉터리 재귀적으로 제거 |

:::quiz rhel-file-ops-1
`cp -r`는 무엇을 합니까?

- [ ] 파일만 복사합니다
- [x] 모든 하위 디렉터리와 파일을 포함하여 디렉터리를 재귀적으로 복사합니다
- [ ] 파일을 제거합니다
- [ ] 파일 이름을 변경합니다

`-r` 플래그 (재귀) 는 `cp` 가 디렉터리와 그 내용을, 포함된 모든 하위 디렉터리와 파일을 복사할 수 있도록 허용합니다. `-r` 이 없으면 `cp` 는 디렉터리를 복사할 수 없습니다.
:::

### 파일 내용: `cat` / `less` / `head` / `tail`

| 명령어 | 작업 |
| --- | --- |
| `cat filename.txt` | 파일 내용 표시 |
| `less filename.txt` | 페이지별로 파일 보기 |
| `head filename.txt` | 처음 10줄 표시 |
| `tail filename.txt` | 마지막 10줄 표시 |
| `tail -f /var/log/messages` | 로그 파일을 실시간으로 추적 |

:::quiz rhel-tail-1
`tail -f /var/log/messages`는 무엇을 합니까?

- [ ] 처음 10 줄만 표시합니다
- [ ] 로그 파일을 삭제합니다
- [x] 마지막 10 줄을 표시하고 새 항목을 실시간으로 추적합니다
- [ ] 로그 파일을 보관합니다

`-f` 플래그는 `tail` 이 파일을 추적하여 새 로그 항목이 기록될 때 실시간으로 표시하도록 합니다. 이는 실시간 로그 모니터링 및 문제 해결에 필수적입니다.
:::

### 파일 권한: `chmod` / `chown` / `chgrp`

| 명령어 | 작업 |
| --- | --- |
| `chmod 755 script.sh` | 파일 권한 변경 |
| `sudo chown user:group filename.txt` | 파일 소유권 변경 |
| `sudo chgrp newgroup filename.txt` | 그룹 소유권 변경 |
| `sudo chmod -R 644 /path/to/directory/` | 재귀적 권한 변경 |

### 파일 검색: `find` / `locate` / `grep`

| 명령어 | 작업 |
| --- | --- |
| `find /path -name "*.txt"` | 이름으로 파일 찾기 |
| `find /path -size +100M` | 크기로 파일 찾기 |
| `grep "pattern" filename.txt` | 파일 내 텍스트 검색 |
| `grep -r "pattern" /path/to/directory/` | 디렉터리 내 재귀적 텍스트 검색 |

### 아카이브 및 압축: `tar` / `gzip`

| 명령어 | 작업 |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | tar 아카이브 생성 |
| `tar -xzf archive.tar.gz` | tar 아카이브 추출 |
| `zip -r archive.zip /path/to/directory/` | zip 아카이브 생성 |
| `unzip archive.zip` | zip 아카이브 추출 |

## 서비스 관리

### 서비스 제어: `systemctl`

| 명령어 | 작업 |
| --- | --- |
| `sudo systemctl start service-name` | 서비스 시작 |
| `sudo systemctl stop service-name` | 서비스 중지 |
| `sudo systemctl restart service-name` | 서비스 재시작 |
| `systemctl status service-name` | 서비스 상태 확인 |
| `sudo systemctl enable service-name` | 부팅 시 서비스 활성화 |
| `sudo systemctl disable service-name` | 부팅 시 서비스 비활성화 |

### 서비스 정보: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| 명령어 | 작업 |
| --- | --- |
| `systemctl list-units --type=service` | 활성 서비스 모두 나열 |
| `systemctl list-unit-files --type=service --state=enabled` | 활성화된 모든 서비스 나열 |
| `systemctl list-dependencies service-name` | 서비스 종속성 표시 |

### 시스템 로그: `journalctl`

<!-- quick: journalctl -b -p err -->

| 명령어 | 작업 |
| --- | --- |
| `journalctl` | 모든 로그 보기 |
| `journalctl -u service-name` | 특정 서비스 로그 보기 |
| `journalctl -f` | 실시간으로 로그 추적 |
| `journalctl -b` | 마지막 부팅 이후 로그 보기 |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | 시간 범위별 로그 보기 |

### 프로세스 관리: `ps` / `kill` / `killall`

| 명령어 | 작업 |
| --- | --- |
| `ps aux` | 실행 중인 프로세스 표시 |
| `kill 1234` | PID로 프로세스 종료 |
| `killall process-name` | 이름으로 프로세스 종료 |
| `kill -9 1234` | 프로세스 강제 종료 |
| `pstree` | 프로세스 계층 구조 표시 |

## 사용자 및 그룹 관리

### 사용자 관리: `useradd` / `usermod` / `userdel`

| 명령어 | 작업 |
| --- | --- |
| `sudo useradd -m username` | 새 사용자 추가 |
| `sudo passwd username` | 사용자 암호 설정 |
| `sudo userdel -r username` | 사용자 계정 삭제 |
| `sudo usermod -L username` | 사용자 계정 잠금 |

```bash
# 새 사용자 추가
sudo useradd -m username
# 사용자 암호 설정
sudo passwd username
# 사용자 계정 수정
sudo usermod -aG groupname
username
# 사용자 계정 삭제
sudo userdel -r username
# 사용자 계정 잠금
sudo usermod -L username
```

### 그룹 관리: `groupadd` / `groupmod` / `groupdel`

| 명령어 | 작업 |
| --- | --- |
| `sudo groupadd groupname` | 새 그룹 추가 |
| `sudo groupdel groupname` | 그룹 삭제 |
| `groups username` | 사용자 그룹 목록 표시 |

```bash
# 새 그룹 추가
sudo groupadd groupname
# 사용자를 그룹에 추가
sudo usermod -aG groupname
username
# 사용자를 그룹에서 제거
sudo gpasswd -d username
groupname
# 그룹 삭제
sudo groupdel groupname
# 사용자 그룹 목록 표시
groups username
```

### 액세스 제어: `su` / `sudo`

| 명령어 | 작업 |
| --- | --- |
| `su -` | root 사용자로 전환 |
| `su - username` | 특정 사용자로 전환 |
| `sudo command` | root 권한으로 명령 실행 |
| `sudo visudo` | sudoers 파일 편집 |
| `sudo -l` | sudo 권한 확인 |

## 네트워크 구성

### 네트워크 정보: `ip` / `nmcli`

| 명령어 | 작업 |
| --- | --- |
| `ip addr show` | 네트워크 인터페이스 표시 |
| `ip route show` | 라우팅 테이블 표시 |
| `nmcli connection show` | 네트워크 관리자 연결 표시 |
| `nmcli device status` | 인터페이스 상태 표시 |

### 네트워크 구성: `nmtui` / `nmcli`

| 명령어 | 작업 |
| --- | --- |
| `sudo nmtui` | 텍스트 기반 네트워크 구성 |
| `sudo nmcli connection up "eth0"` | 연결 활성화 |

```bash
# 텍스트 기반 네트워크 구성
sudo nmtui
# 새 연결 추가
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# 연결 수정
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# 연결 활성화
sudo nmcli connection up "eth0"
```

### 네트워크 테스트: `ping` / `curl` / `wget`

| 명령어 | 작업 |
| --- | --- |
| `ping google.com` | 연결 테스트 |
| `telnet hostname 80` | 특정 포트 테스트 |
| `wget http://example.com/file.txt` | 파일 다운로드 |
| `curl -I http://example.com` | HTTP 요청 테스트 |

### 방화벽 관리: `firewall-cmd`

| 명령어 | 작업 |
| --- | --- |
| `sudo firewall-cmd --state` | 방화벽 상태 표시 |
| `sudo firewall-cmd --get-active-zones` | 활성 영역 나열 |
| `sudo firewall-cmd --permanent --add-service=http` | 방화벽에 서비스 추가 |
| `sudo firewall-cmd --reload` | 방화벽 규칙 다시 로드 |

## 스토리지 관리

### 디스크 관리: `fdisk` / `parted`

| 명령어 | 작업 |
| --- | --- |
| `sudo fdisk -l` | 디스크 파티션 나열 |
| `sudo fdisk /dev/sda` | 대화형 파티션 편집기 |
| `sudo parted /dev/sda mklabel gpt` | 파티션 테이블 생성 |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | 새 파티션 생성 |

### 파일 시스템 관리: `mkfs` / `mount`

| 명령어 | 작업 |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | ext4 파일 시스템 생성 |
| `sudo mount /dev/sda1 /mnt/data` | 파일 시스템 마운트 |
| `sudo umount /mnt/data` | 파일 시스템 마운트 해제 |
| `sudo fsck /dev/sda1` | 파일 시스템 검사 |

### LVM 관리: `pvcreate` / `vgcreate` / `lvcreate`

| 명령어 | 작업 |
| --- | --- |
| `sudo pvcreate /dev/sdb` | 물리적 볼륨 생성 |
| `sudo vgcreate vg_data /dev/sdb` | 볼륨 그룹 생성 |
| `sudo lvcreate -L 10G -n lv_data vg_data` | 논리 볼륨 생성 |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | 논리 볼륨 확장 |

### 마운트 구성: `/etc/fstab`

| 명령어 | 작업 |
| --- | --- |
| `sudo vi /etc/fstab` | fstab 파일 편집 |
| `sudo mount -a` | fstab 항목 테스트 |
| `mount \| column -t` | 마운트된 파일 시스템 표시 |

## 보안 및 SELinux

### SELinux 관리: `getenforce` / `setenforce`

| 명령어 | 작업 |
| --- | --- |
| `getenforce` | SELinux 상태 확인 |
| `sudo setenforce 0` | SELinux를 허용 모드로 설정 |
| `sudo setenforce 1` | SELinux를 적용 모드로 설정 |
| `ls -Z filename` | SELinux 컨텍스트 확인 |
| `sudo chcon -t httpd_exec_t /path/to/file` | SELinux 컨텍스트 변경 |

### SELinux 도구: `sealert` / `ausearch`

| 명령어 | 작업 |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | SELinux 경고 확인 |
| `sudo ausearch -m avc -ts recent` | 감사 로그 검색 |

```bash
# SELinux 경고 확인
sudo sealert -a /var/log/audit/audit.log
# 감사 로그 검색
sudo ausearch -m avc -ts recent
# SELinux 정책 생성
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### SSH 구성: `/etc/ssh/sshd_config`

| 명령어 | 작업 |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | SSH 구성 편집 |
| `sudo systemctl restart sshd` | SSH 서비스 재시작 |
| `ssh user@hostname` | SSH 연결 테스트 |
| `ssh-copy-id user@hostname` | SSH 키 복사 |

### 시스템 업데이트: `dnf update`

| 명령어 | 작업 |
| --- | --- |
| `sudo dnf update` | 모든 패키지 업데이트 |
| `sudo dnf update --security` | 보안 패치만 업데이트 |
| `dnf check-update --security` | 사용 가능한 업데이트 확인 |
| `sudo systemctl enable dnf-automatic.timer` | 자동 업데이트 활성화 |

## 성능 모니터링

### 시스템 모니터링: `iostat` / `vmstat`

| 명령어 | 작업 |
| --- | --- |
| `iostat -x 1` | I/O 통계 표시 |
| `vmstat 1` | 가상 메모리 통계 표시 |
| `ss -tuln` | 네트워크 통계 표시 |
| `iotop` | 디스크 I/O 표시 |

### 리소스 사용량: `sar` / `top`

| 명령어 | 작업 |
| --- | --- |
| `sar -u 1 3` | 시스템 활동 보고서 |
| `sar -r` | 메모리 사용량 보고서 |
| `sar -n DEV` | 네트워크 활동 보고서 |
| `uptime` | 로드 평균 모니터링 |

### 프로세스 분석: `strace` / `lsof`

| 명령어 | 작업 |
| --- | --- |
| `strace -p 1234` | 시스템 호출 추적 |
| `lsof` | 열린 파일 목록 |
| `lsof -p 1234` | 프로세스별 열린 파일 표시 |
| `lsof -i` | 네트워크 연결 표시 |

### 성능 튜닝: `tuned`

| 명령어 | 작업 |
| --- | --- |
| `tuned-adm list` | 사용 가능한 프로필 나열 |
| `tuned-adm active` | 활성 프로필 표시 |
| `sudo tuned-adm profile throughput-performance` | 성능 프로필 설정 |
| `sudo tuned-adm profile_mode` | 사용자 지정 프로필 생성 |

## RHEL 설치 및 설정

### 시스템 등록: `subscription-manager`

| 명령어 | 작업 |
| --- | --- |
| `subscription-manager status` | 시스템을 Red Hat Customer Portal 에 등록합니다. |

```bash
# 시스템 등록
sudo subscription-manager
register --username
your_username
# 구독 자동 연결
sudo subscription-manager
attach --auto
# 사용 가능한 구독 나열
subscription-manager list --
available
# 시스템 상태 표시
subscription-manager status
```

### 저장소 관리: `dnf config-manager`

| 명령어 | 작업 |
| --- | --- |
| `dnf repolist` | 소프트웨어 저장소를 관리합니다. |

```bash
# 활성화된 저장소 나열
dnf repolist
# 저장소 활성화
sudo dnf config-manager --
enable repository-name
# 저장소 비활성화
sudo dnf config-manager --
disable repository-name
# 새 저장소 추가
sudo dnf config-manager --add-
repo https://example.com/repo
```

### 시스템 구성: `hostnamectl` / `timedatectl`

| 명령어 | 작업 |
| --- | --- |
| `hostnamectl` | 시스템 정보 표시 |
| `timedatectl` | 시간 설정 표시 |

```bash
# 호스트 이름 설정
sudo hostnamectl set-hostname
new-hostname
# 시스템 정보 표시
hostnamectl
# 시간대 설정
sudo timedatectl set-timezone
America/New_York
# 시간 설정 표시
timedatectl
```

## 문제 해결 및 진단

### 시스템 로그: `/var/log/`

| 명령어 | 작업 |
| --- | --- |
| `sudo tail -f /var/log/messages` | 시스템 메시지 보기 |
| `sudo tail -f /var/log/secure` | 인증 로그 보기 |
| `sudo journalctl -b` | 부팅 로그 보기 |
| `dmesg \| tail` | 커널 메시지 보기 |

### 하드웨어 진단: `dmidecode` / `lshw`

| 명령어 | 작업 |
| --- | --- |
| `sudo dmidecode -t system` | 하드웨어 정보 표시 |
| `sudo lshw -short` | 하드웨어 구성 요소 나열 |
| `sudo dmidecode -t memory` | 메모리 정보 확인 |
| `lscpu` | CPU 정보 표시 |

### 네트워크 문제 해결: `netstat` / `ss`

| 명령어 | 작업 |
| --- | --- |
| `ss -tuln` | 네트워크 연결 표시 |
| `ip route show` | 라우팅 테이블 표시 |
| `nslookup google.com` | DNS 확인 테스트 |
| `traceroute google.com` | 네트워크 경로 추적 |

### 복구 및 구조: `systemctl rescue`

| 명령어 | 작업 |
| --- | --- |
| `sudo systemctl rescue` | 구조 모드 진입 |
| `sudo systemctl emergency` | 비상 모드 진입 |
| `sudo systemctl reset-failed` | 실패한 서비스 재설정 |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | 부트 로더 재구성 |

## 자동화 및 스크립팅

### Cron 작업: `crontab`

| 명령어 | 작업 |
| --- | --- |
| `crontab -e` | 사용자 crontab 편집 |
| `crontab -l` | 사용자 crontab 나열 |
| `crontab -r` | 사용자 crontab 제거 |
| `0 2 * * * /path/to/script.sh` | 예: 매일 오전 2시에 스크립트 실행 |

### 셸 스크립팅: `bash`

| 명령어 | 작업 |
| --- | --- |
| `bash -n script.sh` | 자동화를 위한 셸 스크립트를 생성하고 실행합니다. |

```bash
#!/bin/bash
# 간단한 백업 스크립트
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "백업 완료: backup_$DATE.tar.gz"
```

### 환경 변수: `export` / `env`

| 명령어 | 작업 |
| --- | --- |
| `export MY_VAR="value"` | 환경 변수 설정 |
| `env` | 모든 환경 변수 표시 |
| `echo $PATH` | 특정 변수 표시 |
| `export PATH=$PATH:/new/directory` | PATH에 추가 |

### 시스템 자동화: `systemd timers`

| 명령어 | 작업 |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | 타이머 유닛 파일 생성 |
| `systemctl list-timers` | 활성 타이머 나열 |

```bash
# 타이머 유닛 파일 생성
sudo vi /etc/systemd/system/backup.timer
# 타이머 활성화 및 시작
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# 활성 타이머 나열
systemctl list-timers
```

## 관련 링크

- [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
- [Shell 치트 시트](./shell.md)
- [Git 치트 시트](./git.md)
- [Docker 치트 시트](./docker.md)
- [Kubernetes 치트 시트](./kubernetes.md)
- [Ansible 치트 시트](./ansible.md)
- [DevOps 치트 시트](./devops.md)
- [사이버 보안 치트 시트](./cybersecurity.md)
