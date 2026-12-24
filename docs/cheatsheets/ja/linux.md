---
reference: commands
title: 'Ubuntu コマンドチートシート | LabEx'
description: 'Ubuntu でファイルを検索し、ディスクとメモリの使用量、実行中のプロセス、最近のシステムログを確認します。'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Ubuntu コマンドチートシート

> [Ubuntu と Linux コマンドをさらに探す](https://linux-commands.labex.io/)
>
> この Ubuntu コマンドチートシートを、実用的な Linux 管理リファレンスとして使用してください。システム情報、ファイル、権限、ユーザー、apt パッケージ、systemd サービス、プロセス、ネットワーク、ストレージ、ログ、ファイアウォール基礎、Ubuntu と互換 Linux 環境のセキュリティ更新を扱います。

## システム情報とステータス

### システム情報：`uname`

<!-- quick: uname -a -->

| コマンド | 操作 |
| --- | --- |
| `uname` | カーネル名を表示 |
| `uname -a` | すべてのシステム情報を表示 |
| `uname -r` | カーネルバージョンを表示 |
| `uname -m` | アーキテクチャを表示 |
| `uname -o` | オペレーティングシステムを表示 |

### ハードウェア情報：`lscpu`, `lsblk`

| コマンド | 操作 |
| --- | --- |
| `lscpu` | CPU情報 |
| `lsblk` | ブロックデバイス（ディスク、パーティション） |
| `free -h` | メモリ情報 |
| `df -h` | ファイルシステムごとのディスク使用量 |

### システム稼働時間：`uptime`

<!-- quick: uptime -->

| コマンド | 操作 |
| --- | --- |
| `uptime` | システム稼働時間と負荷 |
| `uptime -p` | より詳細な稼働時間情報 |
| `uptime -s` | 特定の日付からの稼働時間を表示 |

### 現在のユーザー: `who`, `w`

| コマンド | 操作 |
| --- | --- |
| `who` | ログイン中のユーザーを表示 |
| `w` | アクティビティを含む詳細なユーザー情報 |
| `whoami` | 現在のユーザー名を表示 |
| `last` | ログイン履歴を表示 |

### 環境変数：`env`

| コマンド | 操作 |
| --- | --- |
| `env` | すべての環境変数を表示 |
| `echo $HOME` | 特定の変数を表示 |
| `export PATH=$PATH:/new/path` | 環境変数を設定 |
| `echo $PATH` | PATH変数を表示 |

### 日付と時刻：`date`, `timedatectl`

| コマンド | 操作 |
| --- | --- |
| `date` | 現在の日付と時刻 |
| `date MMddhhmmyyyy` | システム時刻の設定（rootとして） |
| `timedatectl` | タイムゾーン情報 |
| `timedatectl set-timezone America/New_York` | タイムゾーンの設定 |

## ファイルとディレクトリの操作

### ファイル一覧表示：`ls`

<!-- quick: ls -lah -->

| コマンド | 操作 |
| --- | --- |
| `ls` | カレントディレクトリのファイルを一覧表示 |
| `ls -l` | 権限付きの詳細リスト |
| `ls -la` | 隠しファイルを表示 |
| `ls -lh` | 人間が読めるファイルサイズ |
| `ls -lt` | 変更時刻順にソート |

### ディレクトリ移動：`cd`, `pwd`

| コマンド | 操作 |
| --- | --- |
| `cd` | ホームディレクトリに移動 |
| `cd /path/to/directory` | 特定のディレクトリに移動 |
| `cd ..` | 1階層上に移動 |
| `pwd` | 現在のディレクトリを表示 |
| `cd -` | 前のディレクトリに移動 |

:::quiz linux-cd-pwd-1
現在の作業ディレクトリを表示するコマンドはどれですか？

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` コマンド（print working directory）は、現在いるディレクトリの完全なパスを表示します。
:::

### 作成と削除：`mkdir`, `rmdir`, `rm`

| コマンド | 操作 |
| --- | --- |
| `mkdir newdir` | ディレクトリを作成 |
| `mkdir -p path/to/nested/dir` | ネストされたディレクトリを作成 |
| `rmdir dirname` | 空のディレクトリを削除 |
| `rm filename` | ファイルを削除 |
| `rm -rf dirname` | ディレクトリを再帰的に削除 |

### ファイル内容の表示：`cat`, `less`, `head`, `tail`

| コマンド | 操作 |
| --- | --- |
| `cat filename` | ファイル全体を表示 |
| `less filename` | ページネーション付きで表示 |
| `head filename` | 最初の10行を表示 |
| `tail filename` | 最後の10行を表示 |
| `tail -f logfile` | リアルタイムでファイルの変更を追跡 |

### コピーと移動：`cp`, `mv`

| コマンド | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | ファイルをコピー |
| `cp -r sourcedir/ destdir/` | ディレクトリを再帰的にコピー |
| `mv oldname.txt newname.txt` | ファイルを移動/名前変更 |
| `mv file.txt /path/to/destination/` | 別のディレクトリに移動 |
| `cp -p file.txt backup.txt` | 属性を保持してコピー |

### ファイル検索：`find`, `locate`

<!-- quick: find . -name '*.log' -->

| コマンド | 操作 |
| --- | --- |
| `find /path -name "filename"` | 名前で検索 |
| `find /path -mtime -7` | 過去7日間に変更されたファイルを見つける |
| `find /path -type f -name "*.txt"` | ファイルタイプで検索 |
| `locate filename` | ファイルを素早く見つける（dbの更新が必要） |
| `find /path -name "*.log" -exec rm {} \;` | 検索してコマンドを実行 |

### ファイル権限：`chmod`, `chown`

| コマンド | 操作 |
| --- | --- |
| `chmod 755 filename` | 権限の変更（数値） |
| `chmod +x script.sh` | 実行権限の追加 |
| `chown user:group filename` | 所有権の変更 |
| `chown -R user:group directory/` | 所有権の再帰的な変更 |
| `ls -l filename` | ファイルの権限を表示 |

:::quiz linux-chmod-1
`chmod 755 filename` は権限をどのように設定しますか？

- [ ] 所有者には読み取り、書き込み、実行。グループとその他には読み取り
- [ ] 所有者には読み取り、書き込み。グループとその他には読み取り、実行
- [x] 所有者には読み取り、書き込み、実行。グループとその他には読み取り、実行
- [ ] 所有者には読み取り、書き込み。グループとその他には読み取り

`chmod 755` は以下を設定します：所有者 = 7 (rwx)、グループ = 5 (r-x)、その他 = 5 (r-x)。これは実行可能ファイルやディレクトリの一般的な権限設定です。
:::

## プロセス管理

### プロセス一覧表示：`ps`

<!-- quick: ps aux -->

| コマンド | 操作 |
| --- | --- |
| `ps` | ユーザープロセスを表示 |
| `ps aux` | 詳細付きで全プロセスを表示 |
| `ps -ef --forest` | プロセスツリーを表示 |
| `ps -u username` | ユーザーごとのプロセスを表示 |

### プロセスの終了：`kill`, `killall`

| コマンド | 操作 |
| --- | --- |
| `top` | リアルタイムプロセスモニター |
| `kill 1234` | PIDでプロセスを終了 |
| `kill -9 1234` | プロセスを強制終了 |
| `killall processname` | プロセス名で終了 |
| `kill -l` | すべてのシグナルを一覧表示 |
| `kill -HUP 1234` | 特定のシグナルを送信 |

:::quiz linux-kill-1
`kill -9` はプロセスにどのシグナルを送信しますか？

- [ ] SIGTERM (優雅な終了)
- [ ] SIGHUP (ハングアップ)
- [ ] SIGINT (割り込み)
- [x] SIGKILL (強制終了、無視不可)

`kill -9` は SIGKILL を送信し、プロセスを即座に強制終了させます。このシグナルはプロセスによって捕捉または無視されることはなく、応答しないプロセスを終了させるのに役立ちます。
:::

### バックグラウンドジョブ：`jobs`, `bg`, `fg`

| コマンド | 操作 |
| --- | --- |
| `jobs` | アクティブなジョブを一覧表示 |
| `bg %1` | ジョブをバックグラウンドに送る |
| `fg %1` | ジョブをフォアグラウンドに持ってくる |
| `command &` | コマンドをバックグラウンドで実行 |
| `nohup command &` | ターミナルからデタッチ |

### システムモニター: `htop`, `systemctl`

| コマンド | 操作 |
| --- | --- |
| `htop` | 強化されたプロセスビューア（インストールされている場合） |
| `systemctl status servicename` | サービスの状態を確認 |
| `systemctl start servicename` | サービスを開始 |
| `systemctl enable servicename` | ブート時にサービスを有効化 |
| `journalctl -f` | システムログを表示 |

## ネットワーク操作

### ネットワーク設定：`ip`, `ifconfig`

| コマンド | 操作 |
| --- | --- |
| `ip addr show` | ネットワークインターフェースを表示 |
| `ip route show` | ルーティングテーブルを表示 |
| `ip addr add 192.168.1.10/24 dev eth0` | インターフェースの設定（一時的） |
| `ip link set eth0 up` | インターフェースのアップ/ダウン |
| `ifconfig` | 従来のインターフェース設定 |

### ネットワークテスト：`ping`, `traceroute`

| コマンド | 操作 |
| --- | --- |
| `ping google.com` | 接続性をテスト |
| `ping -c 4 192.168.1.1` | カウント制限付きでping |
| `traceroute google.com` | 宛先へのルートトレース |
| `mtr google.com` | MTR - ネットワーク診断ツール |

:::quiz linux-ping-1
`ping -c 4` コマンドは何をしますか？

- [ ] 4 秒間タイムアウトで ping を実行
- [x] 4 つの ping パケットを送信して停止
- [ ] 4 つの異なるホストに ping を実行
- [ ] ping の間隔を 4 秒空ける

`-c` オプションは送信するパケット数を指定します。`ping -c 4`は正確に 4 つの ICMP エコーリクエストパケットを送信し、その後停止して結果を表示します。
:::

### ポートと接続分析：`netstat`, `ss`

| コマンド | 操作 |
| --- | --- |
| `netstat -tuln` | すべての接続を表示 |
| `netstat -tuln \| grep LISTEN` | リッスン中のポートを表示 |
| `ss -tuln` | netstatのモダンな代替 |
| `netstat -tulnp` | ポートを使用しているプロセスを表示 |
| `netstat -tuln \| grep :80` | 特定のポートを確認 |

### ファイル転送：`scp`, `rsync`

| コマンド | 操作 |
| --- | --- |
| `scp file.txt user@host:/path/` | リモートホストにファイルをコピー |
| `scp user@host:/path/file.txt ./` | リモートホストからコピー |
| `rsync -avz localdir/ user@host:/remotedir/` | ディレクトリを同期 |
| `rsync -avz --progress src/ dest/` | 進捗を表示してrsync |

## テキスト処理と検索

### テキスト検索：`grep`

| コマンド | 操作 |
| --- | --- |
| `grep "pattern" filename` | ファイル内のパターンを検索 |
| `grep -i "pattern" filename` | 大文字小文字を区別しない検索 |
| `grep -r "pattern" /path/` | ディレクトリ内を再帰的に検索 |
| `grep -n "pattern" filename` | 行番号を表示 |
| `grep -c "pattern" filename` | 一致した行数をカウント |

:::quiz linux-grep-1
大文字と小文字を区別しない検索を行う `grep` オプションはどれですか？

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` オプションは grep を大文字と小文字を区別しないようにするため、大文字と小文字の両方に一致します。例：`grep -i "error" file.txt` は "Error", "ERROR", "error" のすべてに一致します。
:::

### テキスト操作：`sed`, `awk`

| コマンド | 操作 |
| --- | --- |
| `sed 's/old/new/g' filename` | ファイル内のテキストを置換 |
| `sed '/pattern/d' filename` | パターンを含む行を削除 |
| `awk '{print $1, $3}' filename` | 特定のフィールドを出力 |
| `awk '{sum += $1} END {print sum}' filename` | 列の値を合計 |

### ソートとカウント：`sort`, `uniq`, `wc`

| コマンド | 操作 |
| --- | --- |
| `sort filename` | ファイル内容をソート |
| `sort -n numbers.txt` | 数値でソート |
| `uniq filename` | 重複行を削除 |
| `sort filename \| uniq` | ソートして重複を削除 |
| `wc filename` | 行数、単語数、文字数をカウント |
| `wc -l filename` | 行数のみカウント |

### 抽出と貼り付け：`cut`, `paste`

| コマンド | 操作 |
| --- | --- |
| `cut -d',' -f1 file.csv` | 最初の列を抽出 |
| `cut -c1-10 filename` | 文字範囲を抽出 |
| `paste file1.txt file2.txt` | ファイルを横に結合 |
| `cut -d':' -f1,3 /etc/passwd` | カスタム区切り文字を使用 |

## アーカイブと圧縮

### アーカイブの作成：`tar`

| コマンド | 操作 |
| --- | --- |
| `tar -cf archive.tar files/` | tarアーカイブの作成 |
| `tar -czf archive.tar.gz files/` | 圧縮アーカイブの作成 |
| `tar -xf archive.tar` | アーカイブの展開 |
| `tar -xzf archive.tar.gz` | 圧縮アーカイブの展開 |
| `tar -tf archive.tar` | アーカイブの内容を一覧表示 |

### 圧縮：`gzip`, `zip`

| コマンド | 操作 |
| --- | --- |
| `gzip filename` | gzipでファイルを圧縮 |
| `gunzip filename.gz` | gzipファイルを解凍 |
| `zip archive.zip file1 file2` | zipアーカイブの作成 |
| `unzip archive.zip` | zipアーカイブの展開 |
| `unzip -l archive.zip` | zipの内容を一覧表示 |

### 高度なアーカイブ：`tar` オプション

| コマンド | 操作 |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | 圧縮付きアーカイブの作成 |
| `tar -xzf archive.tar.gz -C /destination/` | 特定のディレクトリに展開 |
| `tar -rf archive.tar newfile.txt` | 既存のアーカイブにファイルを追加 |
| `tar -uf archive.tar files/` | 新しいファイルでアーカイブを更新 |

### ディスク使用量：`du`

<!-- quick: df -h -->

| コマンド | 操作 |
| --- | --- |
| `du -h /path/` | ディレクトリサイズを表示 |
| `du -sh /path/` | 合計サイズ |
| `du -h --max-depth=1 /path/` | すべてのサブディレクトリのサイズを表示 |
| `du -h \| sort -hr \| head -10` | 降順で上位10ディレクトリを表示 |

## システム監視とパフォーマンス

### メモリ使用量：`free`, `vmstat`

<!-- quick: free -h -->

| コマンド | 操作 |
| --- | --- |
| `free -h` | メモリ使用量の概要 |
| `cat /proc/meminfo` | 詳細なメモリ統計 |
| `vmstat` | 仮想メモリ統計 |
| `vmstat 2` | 2秒ごとにメモリ使用量を表示 |
| `swapon --show` | スワップ使用量を表示 |

### ディスク I/O: `iostat`, `iotop`

| コマンド | 操作 |
| --- | --- |
| `iostat` | I/O統計（sysstatが必要） |
| `iostat 2` | 2秒ごとのI/O統計 |
| `iotop` | プロセスごとのディスクI/Oを監視 |
| `iostat -x /dev/sda` | 特定デバイスのI/O使用量を表示 |

### システム負荷：`top`, `htop`

| コマンド | 操作 |
| --- | --- |
| `top` | リアルタイムプロセスモニター |
| `htop` | 強化されたプロセスビューア |
| `uptime` | 負荷平均を表示 |
| `lscpu` | CPU情報を表示 |
| `top -p PID` | 特定のプロセスを監視 |

### ログファイル：`journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| コマンド | 操作 |
| --- | --- |
| `journalctl` | システムログを表示 |
| `journalctl -f` | リアルタイムでログを追跡 |
| `journalctl -u servicename` | 特定のサービスに関するログを表示 |
| `dmesg` | カーネルメッセージ |
| `dmesg \| tail` | 最後のブートメッセージ |

## ユーザーと権限の管理

### ユーザー操作：`useradd`, `usermod`, `userdel`

| コマンド | 操作 |
| --- | --- |
| `useradd username` | 新しいユーザーを追加 |
| `useradd -m username` | ホームディレクトリ付きでユーザーを追加 |
| `usermod -aG groupname username` | ユーザーアカウントを変更 |
| `userdel username` | ユーザーアカウントを削除 |
| `userdel -r username` | ホームディレクトリ付きでユーザーを削除 |

### グループ管理：`groupadd`, `groups`

| コマンド | 操作 |
| --- | --- |
| `groupadd groupname` | 新しいグループを作成 |
| `groups username` | ユーザーのグループを表示 |
| `cat /etc/group` | すべてのグループを表示 |
| `usermod -aG groupname username` | ユーザーをグループに追加 |
| `usermod -g groupname username` | ユーザーのプライマリグループを変更 |

### ユーザー切り替え：`su`, `sudo`

| コマンド | 操作 |
| --- | --- |
| `su -` | rootユーザーに切り替え |
| `su - username` | 特定のユーザーに切り替え |
| `sudo command` | rootとしてコマンドを実行 |
| `sudo -u username command` | 特定のユーザーとしてコマンドを実行 |
| `visudo` | sudoersファイルを編集 |

### パスワード管理：`passwd`, `chage`

| コマンド | 操作 |
| --- | --- |
| `passwd` | パスワードを変更 |
| `passwd username` | 他のユーザーのパスワードを変更（rootとして） |
| `chage -l username` | パスワードの有効期限情報を表示 |
| `chage -M 90 username` | パスワードの有効期限を設定 |
| `passwd -e username` | 次回ログイン時にパスワード変更を強制 |

## パッケージ管理

### APT (Debian/Ubuntu): `apt`, `apt-get`

| コマンド | 操作 |
| --- | --- |
| `apt update` | パッケージリストを更新 |
| `apt upgrade` | すべてのパッケージをアップグレード |
| `apt install packagename` | パッケージをインストール |
| `apt remove packagename` | パッケージを削除 |
| `apt search packagename` | パッケージを検索 |
| `apt show packagename` | パッケージ情報を表示 |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| コマンド | 操作 |
| --- | --- |
| `yum install packagename` | パッケージをインストール |
| `yum update` | すべてのパッケージを更新 |
| `yum remove packagename` | パッケージを削除 |
| `yum search packagename` | パッケージを検索 |
| `yum list installed` | インストール済みパッケージを一覧表示 |

### Snap パッケージ：`snap`

| コマンド | 操作 |
| --- | --- |
| `snap install packagename` | snapパッケージをインストール |
| `snap list` | インストールされているsnapを一覧表示 |
| `snap refresh` | snapパッケージを更新 |
| `snap remove packagename` | snapパッケージを削除 |
| `snap find packagename` | snapパッケージを検索 |

### Flatpak パッケージ：`flatpak`

| コマンド | 操作 |
| --- | --- |
| `flatpak install packagename` | flatpakをインストール |
| `flatpak list` | インストールされているflatpakを一覧表示 |
| `flatpak update` | flatpakパッケージを更新 |
| `flatpak uninstall packagename` | flatpakを削除 |
| `flatpak search packagename` | flatpakパッケージを検索 |

## シェルとスクリプティング

### コマンド履歴：`history`

| コマンド | 操作 |
| --- | --- |
| `history` | コマンド履歴を表示 |
| `history 10` | 最後の10件のコマンドを表示 |
| `!!` | 前のコマンドを実行 |
| `!123` | 番号でコマンドを実行 |
| `Ctrl+R` | 対話的に履歴を検索 |

### エイリアスと関数：`alias`

| コマンド | 操作 |
| --- | --- |
| `alias ll='ls -la'` | エイリアスを作成 |
| `alias` | すべてのエイリアスを表示 |
| `unalias ll` | エイリアスを削除 |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | エイリアスを永続化（.bashrcに追加） |

### 入出力のリダイレクト

| コマンド | 操作 |
| --- | --- |
| `command > output.txt` | 出力をファイルにリダイレクト |
| `command >> output.txt` | 出力をファイルに追加 |
| `command &> output.txt` | stdoutとstderrの両方をリダイレクト |
| `command1 \| command2` | 出力を別のコマンドにパイプ |

```bash
# 出力をファイルにリダイレクト
command > output.txt
# 出力をファイルに追加
command >> output.txt
# ファイルから入力をリダイレクト
command < input.txt
# stdoutとstderrの両方をリダイレクト
command &> output.txt
# 出力を別のコマンドにパイプ
command1 | command2
```

### 環境設定：`.bashrc`, `.profile`

| コマンド | 操作 |
| --- | --- |
| `nano ~/.bashrc` | bash設定を編集 |
| `source ~/.bashrc` | 設定をリロード |
| `export VARIABLE=value` | 環境変数を設定 |
| `export PATH=$PATH:/new/path` | PATHに追加 |
| `printenv` | 環境変数を表示 |

## システムのインストールとセットアップ

### ディストリビューションオプション：Ubuntu, CentOS, Debian

| コマンド | 操作 |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Stable |
| `sha256sum linux.iso` | ISOの整合性を検証 |

### ブートとインストール：USB、ネットワーク

| コマンド | 操作 |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | ブータブルUSBの作成（Linux） |

```bash
# ブータブルUSBの作成（Linux）
dd if=linux.iso of=/dev/sdX bs=4M
# ブータブルUSBの作成（クロスプラットフォーム）
# Rufus, Etcher, または UNetbootin などのツールを使用
# ネットワークインストール
# ネットワークインストール用にPXEブートを設定
```

### 初期設定：ユーザー、ネットワーク、SSH

| コマンド | 操作 |
| --- | --- |
| `hostnamectl set-hostname newname` | ホスト名を設定 |

```bash
# ホスト名を設定
hostnamectl set-hostname newname
# 静的IPを設定
# Ubuntuでは /etc/netplan/ を編集
# または /etc/network/interfaces を編集
# SSHサービスを有効化
systemctl enable ssh
systemctl start ssh
# ファイアウォールを設定
ufw enable
ufw allow ssh
```

## セキュリティとベストプラクティス

### ファイアウォール設定：`ufw`, `iptables`

| コマンド | 操作 |
| --- | --- |
| `ufw enable` | UFWファイアウォールを有効化 |
| `ufw allow 22/tcp` | 特定のポートを許可 |
| `ufw allow ssh` | サービス名で許可 |
| `ufw deny 23` | アクセスを拒否 |
| `ufw status verbose` | ファイアウォールステータスを表示 |
| `iptables -L` | 高度なルールはiptablesで |

### ファイルの整合性：`checksums`

| コマンド | 操作 |
| --- | --- |
| `md5sum filename` | MD5チェックサムを生成 |
| `sha256sum filename` | SHA256チェックサムを生成 |
| `sha256sum -c checksums.txt` | チェックサムを検証 |
| `sha256sum *.txt > checksums.txt` | チェックサムファイルを作成 |

### システム更新：セキュリティパッチ

| コマンド | 操作 |
| --- | --- |
| `apt update && apt upgrade` | Ubuntuのセキュリティ更新 |
| `unattended-upgrades` | 自動セキュリティ更新 |
| `yum update --security` | CentOS/RHELの更新 |
| `apt list --upgradable` | アップグレード可能なパッケージを一覧表示 |

### ログ監視：セキュリティイベント

| コマンド | 操作 |
| --- | --- |
| `tail -f /var/log/auth.log` | 認証ログを監視 |
| `grep "Failed password" /var/log/auth.log` | ログイン失敗をチェック |
| `tail -f /var/log/syslog` | システムログを監視 |
| `last` | ログイン履歴を確認 |
| `journalctl -p err` | 不審なアクティビティをチェック |

## トラブルシューティングとリカバリ

### ブートの問題：GRUB リカバリ

| コマンド | 操作 |
| --- | --- |
| `mount /dev/sda1 /mnt` | ルートファイルシステムをマウント |
| `chroot /mnt` | システムにchroot |
| `grub-install /dev/sda` | GRUBを再インストール |
| `update-grub` | GRUB設定を更新 |

```bash
# レスキューモードで起動
# ブート中にGRUBメニューにアクセス
# ルートファイルシステムをマウント
mount /dev/sda1 /mnt
# システムにchroot
chroot /mnt
# GRUBを再インストール
grub-install /dev/sda
# GRUB設定を更新
update-grub
```

### ファイルシステム修復：`fsck`

| コマンド | 操作 |
| --- | --- |
| `fsck /dev/sda1` | ファイルシステムをチェック |
| `fsck -f /dev/sda1` | ファイルシステムチェックを強制 |
| `fsck -y /dev/sda1` | 自動修復 |
| `fsck -A` | マウントされているすべてのファイルシステムをチェック |

### サービスの問題：`systemctl`

| コマンド | 操作 |
| --- | --- |
| `systemctl status servicename` | サービスの状態を確認 |
| `journalctl -u servicename` | サービスログを表示 |
| `systemctl restart servicename` | 失敗したサービスを再起動 |
| `systemctl enable servicename` | ブート時にサービスを有効化 |
| `systemctl --failed` | 失敗したサービスを一覧表示 |

### パフォーマンスの問題：リソース分析

| コマンド | 操作 |
| --- | --- |
| `df -h` | ディスク空き容量を確認 |
| `iotop` | I/O使用量を監視 |
| `free -h` | メモリ使用量を確認 |
| `top` | CPU使用率を特定 |
| `lsof` | 開いているファイルを一覧表示 |

## 関連リンク

- [シェル チートシート](./shell.md)
- [tmux チートシート](./tmux.md)
- [Red Hat Enterprise Linux チートシート](./rhel.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Git チートシート](./git.md)
- [Ansible チートシート](./ansible.md)
- [DevOps チートシート](./devops.md)
- [サイバーセキュリティ チートシート](./cybersecurity.md)
- [OpenSSL チートシート](./openssl.md)
