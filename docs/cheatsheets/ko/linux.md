---
reference: commands
title: 'Ubuntu 명령어 치트 시트 | LabEx'
description: 'Ubuntu에서 파일을 찾고 디스크와 메모리 사용량, 실행 중인 프로세스, 최근 시스템 로그를 확인하세요.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Ubuntu 명령어 치트 시트

> [더 많은 Ubuntu 및 Linux 명령어 살펴보기](https://linux-commands.labex.io/)
>
> 이 Ubuntu 명령어 치트 시트를 실용적인 Linux 관리 참고 자료로 활용하세요. 시스템 정보, 파일, 권한, 사용자, apt 패키지, systemd 서비스, 프로세스, 네트워크, 스토리지, 로그, 방화벽 기본 사항 및 Ubuntu와 호환 Linux 환경의 보안 업데이트를 다룹니다.

## 시스템 정보 및 상태

### 시스템 정보: `uname`

<!-- quick: uname -a -->

| 명령어 | 작업 |
| --- | --- |
| `uname` | 커널 이름 표시 |
| `uname -a` | 모든 시스템 정보 표시 |
| `uname -r` | 커널 버전 표시 |
| `uname -m` | 아키텍처 표시 |
| `uname -o` | 운영 체제 표시 |

### 하드웨어 정보: `lscpu`, `lsblk`

| 명령어 | 작업 |
| --- | --- |
| `lscpu` | CPU 정보 |
| `lsblk` | 블록 장치 (디스크, 파티션) |
| `free -h` | 메모리 정보 |
| `df -h` | 파일 시스템별 디스크 사용량 |

### 시스템 가동 시간: `uptime`

<!-- quick: uptime -->

| 명령어 | 작업 |
| --- | --- |
| `uptime` | 시스템 가동 시간 및 로드 |
| `uptime -p` | 보다 상세한 가동 시간 정보 |
| `uptime -s` | 특정 날짜 이후의 가동 시간 표시 |

### 현재 사용자: `who`, `w`

| 명령어 | 작업 |
| --- | --- |
| `who` | 로그인된 사용자 표시 |
| `w` | 활동을 포함한 상세 사용자 정보 |
| `whoami` | 현재 사용자 이름 표시 |
| `last` | 로그인 기록 표시 |

### 환경 변수: `env`

| 명령어 | 작업 |
| --- | --- |
| `env` | 모든 환경 변수 표시 |
| `echo $HOME` | 특정 변수 표시 |
| `export PATH=$PATH:/new/path` | 환경 변수 설정 |
| `echo $PATH` | PATH 변수 표시 |

### 날짜 및 시간: `date`, `timedatectl`

| 명령어 | 작업 |
| --- | --- |
| `date` | 현재 날짜와 시간 |
| `date MMddhhmmyyyy` | 시스템 시간 설정 (root 권한 필요) |
| `timedatectl` | 시간대 정보 |
| `timedatectl set-timezone America/New_York` | 시간대 설정 |

## 파일 및 디렉토리 작업

### 파일 목록: `ls`

<!-- quick: ls -lah -->

| 명령어 | 작업 |
| --- | --- |
| `ls` | 현재 디렉토리의 파일 목록 |
| `ls -l` | 권한을 포함한 상세 목록 |
| `ls -la` | 숨겨진 파일 표시 |
| `ls -lh` | 사람이 읽기 쉬운 파일 크기 |
| `ls -lt` | 수정 시간순으로 정렬 |

### 디렉토리 탐색: `cd`, `pwd`

| 명령어 | 작업 |
| --- | --- |
| `cd` | 홈 디렉토리로 이동 |
| `cd /path/to/directory` | 특정 디렉토리로 이동 |
| `cd ..` | 한 단계 위로 이동 |
| `pwd` | 현재 디렉토리 표시 |
| `cd -` | 이전 디렉토리로 이동 |

:::quiz linux-cd-pwd-1
현재 작업 디렉토리를 보여주는 명령어는 무엇입니까?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` 명령어 (print working directory) 는 현재 위치한 디렉토리의 전체 경로를 표시합니다.
:::

### 생성 및 제거: `mkdir`, `rmdir`, `rm`

| 명령어 | 작업 |
| --- | --- |
| `mkdir newdir` | 디렉토리 생성 |
| `mkdir -p path/to/nested/dir` | 중첩된 디렉토리 생성 |
| `rmdir dirname` | 빈 디렉토리 제거 |
| `rm filename` | 파일 제거 |
| `rm -rf dirname` | 디렉토리 재귀적으로 제거 |

### 파일 내용 보기: `cat`, `less`, `head`, `tail`

| 명령어 | 작업 |
| --- | --- |
| `cat filename` | 파일 전체 표시 |
| `less filename` | 페이지 매김으로 파일 보기 |
| `head filename` | 처음 10줄 표시 |
| `tail filename` | 마지막 10줄 표시 |
| `tail -f logfile` | 실시간으로 파일 변경 사항 추적 |

### 복사 및 이동: `cp`, `mv`

| 명령어 | 작업 |
| --- | --- |
| `cp source.txt destination.txt` | 파일 복사 |
| `cp -r sourcedir/ destdir/` | 디렉토리 재귀적으로 복사 |
| `mv oldname.txt newname.txt` | 파일 이동/이름 변경 |
| `mv file.txt /path/to/destination/` | 다른 디렉토리로 이동 |
| `cp -p file.txt backup.txt` | 속성 보존하며 복사 |

### 파일 찾기: `find`, `locate`

<!-- quick: find . -name '*.log' -->

| 명령어 | 작업 |
| --- | --- |
| `find /path -name "filename"` | 이름으로 찾기 |
| `find /path -mtime -7` | 지난 7일 동안 수정된 파일 찾기 |
| `find /path -type f -name "*.txt"` | 파일 유형으로 찾기 |
| `locate filename` | 빠르게 파일 찾기 (updatedb 필요) |
| `find /path -name "*.log" -exec rm {} \;` | 찾아서 명령어 실행 |

### 파일 권한: `chmod`, `chown`

| 명령어 | 작업 |
| --- | --- |
| `chmod 755 filename` | 권한 변경 (숫자) |
| `chmod +x script.sh` | 실행 권한 추가 |
| `chown user:group filename` | 소유권 변경 |
| `chown -R user:group directory/` | 소유권 재귀적으로 변경 |
| `ls -l filename` | 파일 권한 보기 |

:::quiz linux-chmod-1
`chmod 755 filename`은 권한을 어떻게 설정합니까?

- [ ] 소유자에게 읽기, 쓰기, 실행; 그룹 및 다른 사용자에게 읽기
- [ ] 소유자에게 읽기, 쓰기; 그룹 및 다른 사용자에게 읽기, 실행
- [x] 소유자에게 읽기, 쓰기, 실행; 그룹 및 다른 사용자에게 읽기, 실행
- [ ] 소유자에게 읽기, 쓰기; 그룹 및 다른 사용자에게 읽기

`chmod 755`는 다음과 같이 설정합니다: 소유자 = 7 (rwx), 그룹 = 5 (r-x), 다른 사용자 = 5 (r-x). 이는 실행 가능한 파일 및 디렉토리에 대한 일반적인 권한 설정입니다.
:::

## 프로세스 관리

### 프로세스 목록: `ps`

<!-- quick: ps aux -->

| 명령어 | 작업 |
| --- | --- |
| `ps` | 사용자 프로세스 표시 |
| `ps aux` | 상세 정보와 함께 모든 프로세스 표시 |
| `ps -ef --forest` | 프로세스 트리 표시 |
| `ps -u username` | 사용자에 따른 프로세스 표시 |

### 프로세스 종료: `kill`, `killall`

| 명령어 | 작업 |
| --- | --- |
| `top` | 실시간 프로세스 모니터 |
| `kill 1234` | PID로 프로세스 종료 |
| `kill -9 1234` | 프로세스 강제 종료 |
| `killall processname` | 프로세스 이름으로 종료 |
| `kill -l` | 모든 시그널 목록 표시 |
| `kill -HUP 1234` | 특정 시그널 전송 |

:::quiz linux-kill-1
`kill -9`는 프로세스에 어떤 시그널을 보냅니까?

- [ ] SIGTERM (정상 종료)
- [ ] SIGHUP (연결 끊기)
- [ ] SIGINT (인터럽트)
- [x] SIGKILL (강제 종료, 무시 불가)

`kill -9`는 SIGKILL 을 보내 프로세스를 즉시 강제 종료합니다. 이 시그널은 프로세스에 의해 캡처되거나 무시될 수 없으므로 응답하지 않는 프로세스를 종료하는 데 유용합니다.
:::

### 백그라운드 작업: `jobs`, `bg`, `fg`

| 명령어 | 작업 |
| --- | --- |
| `jobs` | 활성 작업 목록 |
| `bg %1` | 작업을 백그라운드로 전송 |
| `fg %1` | 작업을 포그라운드로 가져오기 |
| `command &` | 명령을 백그라운드에서 실행 |
| `nohup command &` | 터미널에서 분리 |

### 시스템 모니터: `htop`, `systemctl`

| 명령어 | 작업 |
| --- | --- |
| `htop` | 향상된 프로세스 뷰어 (설치된 경우) |
| `systemctl status servicename` | 서비스 상태 확인 |
| `systemctl start servicename` | 서비스 시작 |
| `systemctl enable servicename` | 부팅 시 서비스 활성화 |
| `journalctl -f` | 시스템 로그 보기 |

## 네트워크 작업

### 네트워크 구성: `ip`, `ifconfig`

| 명령어 | 작업 |
| --- | --- |
| `ip addr show` | 네트워크 인터페이스 표시 |
| `ip route show` | 라우팅 테이블 표시 |
| `ip addr add 192.168.1.10/24 dev eth0` | 인터페이스 구성 (임시) |
| `ip link set eth0 up` | 인터페이스 활성화/비활성화 |
| `ifconfig` | 레거시 인터페이스 구성 |

### 네트워크 테스트: `ping`, `traceroute`

| 명령어 | 작업 |
| --- | --- |
| `ping google.com` | 연결 테스트 |
| `ping -c 4 192.168.1.1` | 횟수 제한을 두고 핑 |
| `traceroute google.com` | 목적지까지 경로 추적 |
| `mtr google.com` | MTR - 네트워크 진단 도구 |

:::quiz linux-ping-1
`ping -c 4` 명령어는 무엇을 합니까?

- [ ] 4 초 타임아웃으로 핑
- [x] 4 개의 핑 패킷을 보내고 중지
- [ ] 4 개의 다른 호스트에 핑
- [ ] 핑 사이에 4 초 대기

`-c` 옵션은 보낼 패킷 수를 지정합니다. `ping -c 4`는 정확히 4 개의 ICMP 에코 요청 패킷을 보내고 결과를 표시한 후 중지합니다.
:::

### 포트 및 연결 분석: `netstat`, `ss`

| 명령어 | 작업 |
| --- | --- |
| `netstat -tuln` | 모든 연결 표시 |
| `netstat -tuln \| grep LISTEN` | 수신 대기 중인 포트 표시 |
| `ss -tuln` | netstat의 최신 대체 도구 |
| `netstat -tulnp` | 포트를 사용하는 프로세스 표시 |
| `netstat -tuln \| grep :80` | 특정 포트 확인 |

### 파일 전송: `scp`, `rsync`

| 명령어 | 작업 |
| --- | --- |
| `scp file.txt user@host:/path/` | 원격 호스트로 파일 복사 |
| `scp user@host:/path/file.txt ./` | 원격 호스트에서 복사 |
| `rsync -avz localdir/ user@host:/remotedir/` | 디렉토리 동기화 |
| `rsync -avz --progress src/ dest/` | 진행률 표시하며 Rsync |

## 텍스트 처리 및 검색

### 텍스트 검색: `grep`

| 명령어 | 작업 |
| --- | --- |
| `grep "pattern" filename` | 파일에서 패턴 검색 |
| `grep -i "pattern" filename` | 대소문자 구분 없는 검색 |
| `grep -r "pattern" /path/` | 디렉토리에서 재귀적 검색 |
| `grep -n "pattern" filename` | 줄 번호 표시 |
| `grep -c "pattern" filename` | 일치하는 줄 수 계산 |

:::quiz linux-grep-1
대소문자를 구분하지 않는 검색을 수행하는 `grep` 옵션은 무엇입니까?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` 옵션은 grep 을 대소문자 구분 없이 만들어 "Error", "ERROR", "error" 모두 일치시킵니다.
:::

### 텍스트 조작: `sed`, `awk`

| 명령어 | 작업 |
| --- | --- |
| `sed 's/old/new/g' filename` | 파일 내 텍스트 바꾸기 |
| `sed '/pattern/d' filename` | 패턴을 포함하는 줄 삭제 |
| `awk '{print $1, $3}' filename` | 특정 필드 출력 |
| `awk '{sum += $1} END {print sum}' filename` | 열의 값 합산 |

### 정렬 및 개수: `sort`, `uniq`, `wc`

| 명령어 | 작업 |
| --- | --- |
| `sort filename` | 파일 내용 정렬 |
| `sort -n numbers.txt` | 숫자순 정렬 |
| `uniq filename` | 중복 줄 제거 |
| `sort filename \| uniq` | 정렬 후 중복 제거 |
| `wc filename` | 줄, 단어, 문자 수 계산 |
| `wc -l filename` | 줄 수만 계산 |

### 잘라내기 및 붙여넣기: `cut`, `paste`

| 명령어 | 작업 |
| --- | --- |
| `cut -d',' -f1 file.csv` | 첫 번째 열 추출 |
| `cut -c1-10 filename` | 문자 범위 추출 |
| `paste file1.txt file2.txt` | 파일들을 나란히 결합 |
| `cut -d':' -f1,3 /etc/passwd` | 사용자 지정 구분자 사용 |

## 아카이브 및 압축

### 아카이브 생성: `tar`

| 명령어 | 작업 |
| --- | --- |
| `tar -cf archive.tar files/` | tar 아카이브 생성 |
| `tar -czf archive.tar.gz files/` | 압축 아카이브 생성 |
| `tar -xf archive.tar` | 아카이브 추출 |
| `tar -xzf archive.tar.gz` | 압축 아카이브 추출 |
| `tar -tf archive.tar` | 아카이브 내용 목록 보기 |

### 압축: `gzip`, `zip`

| 명령어 | 작업 |
| --- | --- |
| `gzip filename` | gzip으로 파일 압축 |
| `gunzip filename.gz` | gzip 파일 압축 해제 |
| `zip archive.zip file1 file2` | zip 아카이브 생성 |
| `unzip archive.zip` | zip 아카이브 추출 |
| `unzip -l archive.zip` | zip 내용 목록 보기 |

### 고급 아카이브: `tar` 옵션

| 명령어 | 작업 |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | 압축을 사용하여 아카이브 생성 |
| `tar -xzf archive.tar.gz -C /destination/` | 특정 디렉토리에 추출 |
| `tar -rf archive.tar newfile.txt` | 기존 아카이브에 파일 추가 |
| `tar -uf archive.tar files/` | 최신 파일로 아카이브 업데이트 |

### 디스크 공간: `du`

<!-- quick: df -h -->

| 명령어 | 작업 |
| --- | --- |
| `du -h /path/` | 디렉토리 크기 표시 |
| `du -sh /path/` | 총 크기 요약 |
| `du -h --max-depth=1 /path/` | 모든 하위 디렉토리 크기 표시 |
| `du -h \| sort -hr \| head -10` | 가장 큰 디렉토리 먼저 |

## 시스템 모니터링 및 성능

### 메모리 사용량: `free`, `vmstat`

<!-- quick: free -h -->

| 명령어 | 작업 |
| --- | --- |
| `free -h` | 메모리 사용량 요약 |
| `cat /proc/meminfo` | 상세 메모리 통계 |
| `vmstat` | 가상 메모리 통계 |
| `vmstat 2` | 2초마다 메모리 사용량 |
| `swapon --show` | 스왑 사용량 표시 |

### 디스크 I/O: `iostat`, `iotop`

| 명령어 | 작업 |
| --- | --- |
| `iostat` | I/O 통계 (sysstat 필요) |
| `iostat 2` | 2초마다 I/O 통계 |
| `iotop` | 프로세스별 디스크 I/O 모니터링 |
| `iostat -x /dev/sda` | 특정 장치의 I/O 사용량 표시 |

### 시스템 로드: `top`, `htop`

| 명령어 | 작업 |
| --- | --- |
| `top` | 실시간 프로세스 모니터 |
| `htop` | 향상된 프로세스 뷰어 |
| `uptime` | 로드 평균 표시 |
| `lscpu` | CPU 정보 표시 |
| `top -p PID` | 특정 프로세스 모니터링 |

### 로그 파일: `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| 명령어 | 작업 |
| --- | --- |
| `journalctl` | 시스템 로그 보기 |
| `journalctl -f` | 실시간으로 로그 추적 |
| `journalctl -u servicename` | 특정 서비스의 로그 보기 |
| `dmesg` | 커널 메시지 |
| `dmesg \| tail` | 마지막 부팅 메시지 |

## 사용자 및 권한 관리

### 사용자 작업: `useradd`, `usermod`, `userdel`

| 명령어 | 작업 |
| --- | --- |
| `useradd username` | 새 사용자 추가 |
| `useradd -m username` | 홈 디렉토리와 함께 사용자 추가 |
| `usermod -aG groupname username` | 사용자 계정 수정 |
| `userdel username` | 사용자 계정 삭제 |
| `userdel -r username` | 홈 디렉토리와 함께 사용자 삭제 |

### 그룹 관리: `groupadd`, `groups`

| 명령어 | 작업 |
| --- | --- |
| `groupadd groupname` | 새 그룹 생성 |
| `groups username` | 사용자의 그룹 표시 |
| `cat /etc/group` | 모든 그룹 표시 |
| `usermod -aG groupname username` | 사용자를 그룹에 추가 |
| `usermod -g groupname username` | 사용자의 기본 그룹 변경 |

### 사용자 전환: `su`, `sudo`

| 명령어 | 작업 |
| --- | --- |
| `su -` | root 사용자로 전환 |
| `su - username` | 특정 사용자로 전환 |
| `sudo command` | root 권한으로 명령어 실행 |
| `sudo -u username command` | 특정 사용자로 명령어 실행 |
| `visudo` | sudoers 파일 편집 |

### 암호 관리: `passwd`, `chage`

| 명령어 | 작업 |
| --- | --- |
| `passwd` | 암호 변경 |
| `passwd username` | 다른 사용자의 암호 변경 (root 권한 필요) |
| `chage -l username` | 암호 만료 정보 표시 |
| `passwd -e username` | 다음 로그인 시 암호 변경 강제 적용 |

## 패키지 관리

### APT (Debian/Ubuntu): `apt`, `apt-get`

| 명령어 | 작업 |
| --- | --- |
| `apt update` | 패키지 목록 업데이트 |
| `apt upgrade` | 모든 패키지 업그레이드 |
| `apt install packagename` | 패키지 설치 |
| `apt remove packagename` | 패키지 제거 |
| `apt search packagename` | 패키지 검색 |
| `apt show packagename` | 패키지 정보 표시 |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| 명령어 | 작업 |
| --- | --- |
| `yum install packagename` | 패키지 설치 |
| `yum update` | 모든 패키지 업데이트 |
| `yum remove packagename` | 패키지 제거 |
| `yum search packagename` | 패키지 검색 |
| `yum list installed` | 설치된 패키지 목록 |

### Snap 패키지: `snap`

| 명령어 | 작업 |
| --- | --- |
| `snap install packagename` | snap 패키지 설치 |
| `snap list` | 설치된 snap 목록 |
| `snap refresh` | snap 패키지 업데이트 |
| `snap remove packagename` | snap 패키지 제거 |
| `snap find packagename` | snap 패키지 검색 |

### Flatpak 패키지: `flatpak`

| 명령어 | 작업 |
| --- | --- |
| `flatpak install packagename` | flatpak 설치 |
| `flatpak list` | 설치된 flatpak 목록 |
| `flatpak update` | flatpak 패키지 업데이트 |
| `flatpak uninstall packagename` | flatpak 제거 |
| `flatpak search packagename` | flatpak 패키지 검색 |

## 셸 및 스크립팅

### 명령어 기록: `history`

| 명령어 | 작업 |
| --- | --- |
| `history` | 명령어 기록 표시 |
| `history 10` | 마지막 10개 명령어 표시 |
| `!!` | 이전 명령어 실행 |
| `!123` | 번호로 명령어 실행 |
| `Ctrl+R` | 대화형으로 기록 검색 |

### 별칭 및 함수: `alias`

| 명령어 | 작업 |
| --- | --- |
| `alias ll='ls -la'` | 별칭 생성 |
| `alias` | 모든 별칭 표시 |
| `unalias ll` | 별칭 제거 |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | 별칭 영구화 (.bashrc에 추가) |

### 입출력 리디렉션

| 명령어 | 작업 |
| --- | --- |
| `command > output.txt` | 파일로 출력 리디렉션 |
| `command >> output.txt` | 파일에 출력 추가 |
| `command &> output.txt` | stdout 및 stderr 모두 리디렉션 |
| `command1 \| command2` | 출력을 다른 명령어로 파이프 |

```bash
# 파일로 출력 리디렉션
command > output.txt
# 파일에 출력 추가
command >> output.txt
# 파일에서 입력 리디렉션
command < input.txt
# stdout 및 stderr 모두 리디렉션
command &> output.txt
# 출력을 다른 명령어로 파이프
command1 | command2
```

### 환경 설정: `.bashrc`, `.profile`

| 명령어 | 작업 |
| --- | --- |
| `nano ~/.bashrc` | bash 구성 편집 |
| `source ~/.bashrc` | 구성 다시 불러오기 |
| `export VARIABLE=value` | 환경 변수 설정 |
| `export PATH=$PATH:/new/path` | PATH에 추가 |
| `printenv` | 환경 변수 표시 |

## 시스템 설치 및 설정

### 배포판 옵션: Ubuntu, CentOS, Debian

| 명령어 | 작업 |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu 서버 |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian 안정 버전 |
| `sha256sum linux.iso` | ISO 무결성 확인 |

### 부팅 및 설치: USB, 네트워크

| 명령어 | 작업 |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | 부팅 가능한 USB 생성 (Linux) |

```bash
# 부팅 가능한 USB 생성 (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# 부팅 가능한 USB 생성 (크로스 플랫폼)
# Rufus, Etcher 또는 UNetbootin과 같은 도구 사용
# 네트워크 설치
# 네트워크 설치를 위한 PXE 부팅 구성
```

### 초기 구성: 사용자, 네트워크, SSH

| 명령어 | 작업 |
| --- | --- |
| `hostnamectl set-hostname newname` | 호스트 이름 설정 |

```bash
# 호스트 이름 설정
hostnamectl set-hostname newname
# 정적 IP 구성
# Ubuntu의 경우 /etc/netplan/ 또는 /etc/network/interfaces 편집
# SSH 서비스 활성화
systemctl enable ssh
systemctl start ssh
# 방화벽 구성
ufw enable
ufw allow ssh
```

## 보안 및 모범 사례

### 방화벽 구성: `ufw`, `iptables`

| 명령어 | 작업 |
| --- | --- |
| `ufw enable` | UFW 방화벽 활성화 |
| `ufw allow 22/tcp` | 특정 포트 허용 |
| `ufw allow ssh` | 서비스 이름으로 허용 |
| `ufw deny 23` | 액세스 거부 |
| `ufw status verbose` | 방화벽 상태 보기 |
| `iptables -L` | 고급 규칙은 iptables 사용 |

### 파일 무결성: `checksums`

| 명령어 | 작업 |
| --- | --- |
| `md5sum filename` | MD5 체크섬 생성 |
| `sha256sum filename` | SHA256 체크섬 생성 |
| `sha256sum -c checksums.txt` | 체크섬 확인 |
| `sha256sum *.txt > checksums.txt` | 체크섬 파일 생성 |

### 시스템 업데이트: 보안 패치

| 명령어 | 작업 |
| --- | --- |
| `apt update && apt upgrade` | Ubuntu 보안 업데이트 |
| `unattended-upgrades` | 자동 보안 업데이트 |
| `yum update --security` | CentOS/RHEL 업데이트 |
| `apt list --upgradable` | 사용 가능한 업데이트 목록 |

### 로그 모니터링: 보안 이벤트

| 명령어 | 작업 |
| --- | --- |
| `tail -f /var/log/auth.log` | 인증 로그 모니터링 |
| `grep "Failed password" /var/log/auth.log` | 실패한 로그인 시도 확인 |
| `tail -f /var/log/syslog` | 시스템 로그 모니터링 |
| `last` | 로그인 기록 확인 |
| `journalctl -p err` | 의심스러운 활동 확인 |

## 문제 해결 및 복구

### 부팅 문제: GRUB 복구

| 명령어 | 작업 |
| --- | --- |
| `mount /dev/sda1 /mnt` | 루트 파일 시스템 마운트 |
| `chroot /mnt` | 시스템에 chroot |
| `grub-install /dev/sda` | GRUB 재설치 |
| `update-grub` | GRUB 구성 업데이트 |

```bash
# 복구 모드로 부팅
# 부팅 중 GRUB 메뉴 액세스
# 루트 파일 시스템 마운트
mount /dev/sda1 /mnt
# 시스템에 chroot
chroot /mnt
# GRUB 재설치
grub-install /dev/sda
# GRUB 구성 업데이트
update-grub
```

### 파일 시스템 복구: `fsck`

| 명령어 | 작업 |
| --- | --- |
| `fsck /dev/sda1` | 파일 시스템 확인 |
| `fsck -f /dev/sda1` | 파일 시스템 강제 확인 |
| `fsck -y /dev/sda1` | 자동 복구 |
| `fsck -A` | 마운트된 모든 파일 시스템 확인 |

### 서비스 문제: `systemctl`

| 명령어 | 작업 |
| --- | --- |
| `systemctl status servicename` | 서비스 상태 확인 |
| `journalctl -u servicename` | 서비스 로그 보기 |
| `systemctl restart servicename` | 실패한 서비스 재시작 |
| `systemctl enable servicename` | 부팅 시 서비스 활성화 |
| `systemctl --failed` | 실패한 서비스 목록 |

### 성능 문제: 리소스 분석

| 명령어 | 작업 |
| --- | --- |
| `df -h` | 디스크 공간 확인 |
| `iotop` | I/O 사용량 모니터링 |
| `free -h` | 메모리 사용량 확인 |
| `top` | CPU 사용량 식별 |
| `lsof` | 열린 파일 목록 |

## 관련 링크

- [셸 치트 시트](./shell.md)
- [tmux 치트시트](./tmux.md)
- [Red Hat Enterprise Linux 치트 시트](./rhel.md)
- [Docker 치트 시트](./docker.md)
- [Kubernetes 치트 시트](./kubernetes.md)
- [Git 치트 시트](./git.md)
- [Ansible 치트 시트](./ansible.md)
- [DevOps 치트 시트](./devops.md)
- [사이버 보안 치트 시트](./cybersecurity.md)
- [OpenSSL 치트 시트](./openssl.md)
