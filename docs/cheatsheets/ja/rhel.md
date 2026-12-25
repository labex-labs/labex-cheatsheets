---
reference: commands
title: 'Red Hat Enterprise Linux チートシート | LabEx'
description: 'この包括的なチートシートで Red Hat Enterprise Linux (RHEL) 管理を学習しましょう。RHEL コマンド、システム管理、SELinux、パッケージ管理、エンタープライズ Linux 管理のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Red Hat Enterprise Linux チートシート

> [ハンズオンラボで Red Hat Enterprise Linux を学ぶ](https://labex.io/ja/learn/rhel)
>
> ハンズオンラボと現実世界のシナリオを通じて Red Hat Enterprise Linux を学びましょう。LabEx は、基本的なシステム管理、パッケージ管理、サービス管理、ネットワーク設定、ストレージ管理、セキュリティを網羅した包括的な RHEL コースを提供します。エンタープライズ Linux の操作とシステム管理技術を習得します。

## システム情報と監視

### システムバージョン：`cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| コマンド | 操作 |
| --- | --- |
| `cat /etc/redhat-release` | RHEL バージョンを表示 |
| `cat /etc/os-release` | 代替方法 |
| `uname -r` | カーネルバージョンを表示 |
| `uname -m` | システムアーキテクチャを表示 |

### システムパフォーマンス：`top` / `htop`

| コマンド | 操作 |
| --- | --- |
| `top` | リアルタイムプロセスモニター |
| `htop` | 強化されたプロセスビューア (インストールされている場合) |
| `pstree` | プロセスツリーを表示 |
| `ps aux` | すべてのプロセスを表示 |

### メモリ情報：`free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| コマンド | 操作 |
| --- | --- |
| `free -h` | 人間が読みやすい形式でメモリ使用状況を表示 |
| `cat /proc/meminfo` | 詳細なメモリ情報を表示 |
| `swapon --show` | スワップ使用状況を表示 |

### ディスク使用量：`df` / `du`

<!-- quick: df -h -->

| コマンド | 操作 |
| --- | --- |
| `df -h` | ファイルシステムの使用状況を表示 |
| `du -sh /var/log/*` | ディレクトリサイズを表示 |
| `du -h --max-depth=1 / \| sort -hr` | 最大のディレクトリを表示 |

### システム稼働時間：`uptime` / `who`

| コマンド | 操作 |
| --- | --- |
| `uptime` | システムの稼働時間とロードアベレージを表示 |
| `who` | ログイン中のユーザーを表示 |
| `whoami` | 現在のユーザーを表示 |
| `last` | 最終ログインを表示 |

### ハードウェア情報：`lscpu` / `lsblk`

| コマンド | 操作 |
| --- | --- |
| `lscpu` | CPU 情報を表示 |
| `lsblk` | ブロックデバイスを表示 |
| `lspci` | PCI デバイスを表示 |
| `lsusb` | USB デバイスを表示 |

## パッケージ管理

### パッケージのインストール：`dnf install` / `yum install`

| コマンド | 操作 |
| --- | --- |
| `sudo dnf install package-name` | パッケージをインストール (RHEL 8 以降) |
| `sudo yum install package-name` | パッケージをインストール (RHEL 7) |
| `sudo rpm -i package.rpm` | ローカル RPM ファイルをインストール |

```bash
# パッケージをインストール (RHEL 8 以降)
sudo dnf install package-name
# パッケージをインストール (RHEL 7)
sudo yum install package-name
# ローカル RPM ファイルをインストール
sudo rpm -i package.rpm
# 特定のリポジトリからインストール
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
RHEL における `dnf` と `yum` の違いは何ですか？

- [x] dnf は RHEL 8 以降の新しいパッケージマネージャーであり、yum は RHEL 7 で使用されます
- [ ] dnf は開発パッケージ用、yum は本番環境用です
- [ ] 違いはなく、同じものです
- [ ] dnf は非推奨であり、常に yum を使用すべきです

DNF (Dandified YUM) は YUM の次世代バージョンであり、RHEL 8 以降のデフォルトのパッケージマネージャーです。YUM は RHEL 7 で引き続き使用されます。DNF はパフォーマンスと依存関係の解決が優れています。
:::

### パッケージの更新：`dnf update` / `yum update`

| コマンド | 操作 |
| --- | --- |
| `sudo dnf update` | すべてのパッケージを更新 |
| `sudo dnf update package-name` | 特定のパッケージを更新 |
| `dnf check-update` | 利用可能な更新を確認 |
| `sudo dnf update --security` | セキュリティパッチのみを更新 |

### パッケージ情報：`dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| コマンド | 操作 |
| --- | --- |
| `dnf info package-name` | パッケージ情報を表示 |
| `rpm -qa` | インストールされているパッケージを一覧表示 |
| `dnf search keyword` | パッケージを検索 |
| `dnf deplist package-name` | パッケージの依存関係を表示 |

## ファイルとディレクトリの操作

### 移動：`cd` / `pwd` / `ls`

| コマンド | 操作 |
| --- | --- |
| `cd /path/to/directory` | ディレクトリを変更 |
| `pwd` | 現在のディレクトリを表示 |
| `ls -la` | ファイルとディレクトリを一覧表示 |
| `ls -lh` | ファイルサイズ付きで一覧表示 |
| `ls -a` | 隠しファイルを表示 |

### ファイル操作：`cp` / `mv` / `rm`

| コマンド | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | ファイルをコピー |
| `cp -r /source/dir/ /dest/dir/` | ディレクトリを再帰的にコピー |
| `mv oldname.txt newname.txt` | ファイルの移動/名前変更 |
| `rm filename.txt` | ファイルを削除 |
| `rm -rf directory/` | ディレクトリを再帰的に削除 |

:::quiz rhel-file-ops-1
`cp -r` は何を行いますか？

- [ ] ファイルのみをコピーします
- [x] ディレクトリを再帰的にコピーし、すべてのサブディレクトリとファイルを含めます
- [ ] ファイルを削除します
- [ ] ファイルを名前変更します

`-r` フラグ (再帰的) は、`cp` がディレクトリとその内容（すべてのサブディレクトリとファイルを含む）をコピーできるようにします。`-r` がないと、`cp` はディレクトリをコピーできません。
:::

### ファイル内容：`cat` / `less` / `head` / `tail`

| コマンド | 操作 |
| --- | --- |
| `cat filename.txt` | ファイル内容を表示 |
| `less filename.txt` | ページごとにファイルを表示 |
| `head filename.txt` | 最初の10行を表示 |
| `tail filename.txt` | 最後の10行を表示 |
| `tail -f /var/log/messages` | ログファイルをリアルタイムで追跡 |

:::quiz rhel-tail-1
`tail -f /var/log/messages` は何を行いますか？

- [ ] 最初の 10 行のみを表示します
- [ ] ログファイルを削除します
- [x] 最後の 10 行を表示し、新しいエントリをリアルタイムで追跡します
- [ ] ログファイルをアーカイブします

`-f` フラグは `tail` にファイルを追跡させ、ログが書き込まれる新しいエントリを表示します。これはリアルタイムのログ監視とトラブルシューティングに不可欠です。
:::

### ファイルパーミッション：`chmod` / `chown` / `chgrp`

| コマンド | 操作 |
| --- | --- |
| `chmod 755 script.sh` | ファイルパーミッションを変更 |
| `sudo chown user:group filename.txt` | ファイルの所有権を変更 |
| `sudo chgrp newgroup filename.txt` | グループ所有権を変更 |
| `sudo chmod -R 644 /path/to/directory/` | 再帰的なパーミッション変更 |

### ファイル検索：`find` / `locate` / `grep`

| コマンド | 操作 |
| --- | --- |
| `find /path -name "*.txt"` | 名前でファイルを検索 |
| `find /path -size +100M` | サイズでファイルを検索 |
| `grep "pattern" filename.txt` | ファイル内のテキストを検索 |
| `grep -r "pattern" /path/to/directory/` | ディレクトリ内を再帰的にテキスト検索 |

### アーカイブと圧縮：`tar` / `gzip`

| コマンド | 操作 |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | tar アーカイブを作成 |
| `tar -xzf archive.tar.gz` | tar アーカイブを展開 |
| `zip -r archive.zip /path/to/directory/` | zip アーカイブを作成 |
| `unzip archive.zip` | zip アーカイブを展開 |

## サービス管理

### サービス制御：`systemctl`

| コマンド | 操作 |
| --- | --- |
| `sudo systemctl start service-name` | サービスを開始 |
| `sudo systemctl stop service-name` | サービスを停止 |
| `sudo systemctl restart service-name` | サービスを再起動 |
| `systemctl status service-name` | サービスの状態を確認 |
| `sudo systemctl enable service-name` | ブート時にサービスを有効化 |
| `sudo systemctl disable service-name` | ブート時にサービスを無効化 |

### サービス情報：`systemctl list-units`

<!-- quick: systemctl status sshd -->

| コマンド | 操作 |
| --- | --- |
| `systemctl list-units --type=service` | すべてのアクティブなサービスを一覧表示 |
| `systemctl list-unit-files --type=service --state=enabled` | 有効化されているすべてのサービスを一覧表示 |
| `systemctl list-dependencies service-name` | サービスの依存関係を表示 |

### システムログ：`journalctl`

<!-- quick: journalctl -b -p err -->

| コマンド | 操作 |
| --- | --- |
| `journalctl` | すべてのログを表示 |
| `journalctl -u service-name` | 特定のサービスに関するログを表示 |
| `journalctl -f` | リアルタイムでログを追跡 |
| `journalctl -b` | 前回のブートからのログを表示 |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | 時間範囲でログを表示 |

### プロセス管理：`ps` / `kill` / `killall`

| コマンド | 操作 |
| --- | --- |
| `ps aux` | 実行中のプロセスを表示 |
| `kill 1234` | PID でプロセスを終了 |
| `killall process-name` | 名前でプロセスを終了 |
| `kill -9 1234` | プロセスを強制終了 |
| `pstree` | プロセス階層を表示 |

## ユーザーとグループの管理

### ユーザー管理：`useradd` / `usermod` / `userdel`

| コマンド | 操作 |
| --- | --- |
| `sudo useradd -m username` | 新しいユーザーを追加 |
| `sudo passwd username` | ユーザーパスワードを設定 |
| `sudo userdel -r username` | ユーザーアカウントを削除 |
| `sudo usermod -L username` | ユーザーアカウントをロック |

```bash
# 新しいユーザーを追加
sudo useradd -m username
# ユーザーパスワードを設定
sudo passwd username
# ユーザーアカウントを変更
sudo usermod -aG groupname
username
# ユーザーアカウントを削除
sudo userdel -r username
# ユーザーアカウントをロック
sudo usermod -L username
```

### グループ管理：`groupadd` / `groupmod` / `groupdel`

| コマンド | 操作 |
| --- | --- |
| `sudo groupadd groupname` | 新しいグループを追加 |
| `sudo groupdel groupname` | グループを削除 |
| `groups username` | ユーザーのグループを一覧表示 |

```bash
# 新しいグループを追加
sudo groupadd groupname
# ユーザーをグループに追加
sudo usermod -aG groupname
username
# ユーザーをグループから削除
sudo gpasswd -d username
groupname
# グループを削除
sudo groupdel groupname
# ユーザーのグループを一覧表示
groups username
```

### アクセス制御：`su` / `sudo`

| コマンド | 操作 |
| --- | --- |
| `su -` | root ユーザーに切り替え |
| `su - username` | 特定のユーザーに切り替え |
| `sudo command` | root としてコマンドを実行 |
| `sudo visudo` | sudoers ファイルを編集 |
| `sudo -l` | sudo 権限を確認 |

## ネットワーク設定

### ネットワーク情報：`ip` / `nmcli`

| コマンド | 操作 |
| --- | --- |
| `ip addr show` | ネットワークインターフェースを表示 |
| `ip route show` | ルーティングテーブルを表示 |
| `nmcli connection show` | ネットワークマネージャー接続を表示 |
| `nmcli device status` | デバイスの状態を表示 |

### ネットワーク設定：`nmtui` / `nmcli`

| コマンド | 操作 |
| --- | --- |
| `sudo nmtui` | テキストベースのネットワーク設定 |
| `sudo nmcli connection up "eth0"` | 接続をアクティブ化 |

```bash
# テキストベースのネットワーク設定
sudo nmtui
# 新しい接続を追加
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# 接続を変更
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# 接続をアクティブ化
sudo nmcli connection up "eth0"
```

### ネットワークテスト：`ping` / `curl` / `wget`

| コマンド | 操作 |
| --- | --- |
| `ping google.com` | 接続性をテスト |
| `telnet hostname 80` | 特定のポートをテスト |
| `wget http://example.com/file.txt` | ファイルをダウンロード |
| `curl -I http://example.com` | HTTP リクエストをテスト |

### ファイアウォール管理：`firewall-cmd`

| コマンド | 操作 |
| --- | --- |
| `sudo firewall-cmd --state` | ファイアウォールの状態を表示 |
| `sudo firewall-cmd --get-active-zones` | アクティブなゾーンを一覧表示 |
| `sudo firewall-cmd --permanent --add-service=http` | ファイアウォールにサービスを追加 |
| `sudo firewall-cmd --reload` | ファイアウォールルールをリロード |

## ストレージ管理

### ディスク管理：`fdisk` / `parted`

| コマンド | 操作 |
| --- | --- |
| `sudo fdisk -l` | ディスクパーティションを一覧表示 |
| `sudo fdisk /dev/sda` | 対話型パーティションエディタ |
| `sudo parted /dev/sda mklabel gpt` | パーティションテーブルを作成 |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | 新しいパーティションを作成 |

### ファイルシステム管理：`mkfs` / `mount`

| コマンド | 操作 |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | ext4 ファイルシステムを作成 |
| `sudo mount /dev/sda1 /mnt/data` | ファイルシステムをマウント |
| `sudo umount /mnt/data` | ファイルシステムをアンマウント |
| `sudo fsck /dev/sda1` | ファイルシステムをチェック |

### LVM 管理：`pvcreate` / `vgcreate` / `lvcreate`

| コマンド | 操作 |
| --- | --- |
| `sudo pvcreate /dev/sdb` | 物理ボリュームを作成 |
| `sudo vgcreate vg_data /dev/sdb` | ボリュームグループを作成 |
| `sudo lvcreate -L 10G -n lv_data vg_data` | 論理ボリュームを作成 |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | 論理ボリュームを拡張 |

### マウント設定：`/etc/fstab`

| コマンド | 操作 |
| --- | --- |
| `sudo vi /etc/fstab` | fstab ファイルを編集 |
| `sudo mount -a` | fstab エントリをテスト |
| `mount \| column -t` | マウントされているファイルシステムを表示 |

## セキュリティと SELinux

### SELinux 管理：`getenforce` / `setenforce`

| コマンド | 操作 |
| --- | --- |
| `getenforce` | SELinux の状態を確認 |
| `sudo setenforce 0` | SELinux を permissive モードに設定 |
| `sudo setenforce 1` | SELinux を enforcing モードに設定 |
| `ls -Z filename` | SELinux コンテキストを確認 |
| `sudo chcon -t httpd_exec_t /path/to/file` | SELinux コンテキストを変更 |

### SELinux ツール：`sealert` / `ausearch`

| コマンド | 操作 |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | SELinux アラートを確認 |
| `sudo ausearch -m avc -ts recent` | 監査ログを検索 |

```bash
# SELinux アラートを確認
sudo sealert -a /var/log/audit/audit.log
# 監査ログを検索
sudo ausearch -m avc -ts recent
# SELinux ポリシーを生成
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### SSH 設定：`/etc/ssh/sshd_config`

| コマンド | 操作 |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | SSH 設定を編集 |
| `sudo systemctl restart sshd` | SSH サービスを再起動 |
| `ssh user@hostname` | SSH 接続をテスト |
| `ssh-copy-id user@hostname` | SSH キーをコピー |

### システム更新：`dnf update`

| コマンド | 操作 |
| --- | --- |
| `sudo dnf update` | すべてのパッケージを更新 |
| `sudo dnf update --security` | セキュリティパッチのみを更新 |
| `dnf check-update --security` | 利用可能な更新を確認 |
| `sudo systemctl enable dnf-automatic.timer` | 自動更新を有効化 |

## パフォーマンス監視

### システム監視：`iostat` / `vmstat`

| コマンド | 操作 |
| --- | --- |
| `iostat -x 1` | I/O 統計情報を表示 |
| `vmstat 1` | 仮想メモリ統計情報を表示 |
| `ss -tuln` | ネットワーク統計情報を表示 |
| `iotop` | ディスク I/O を表示 |

### リソース使用状況：`sar` / `top`

| コマンド | 操作 |
| --- | --- |
| `sar -u 1 3` | システムアクティビティレポート |
| `sar -r` | メモリ使用状況レポート |
| `sar -n DEV` | ネットワークアクティビティレポート |
| `uptime` | ロードアベレージ監視 |

### プロセス分析：`strace` / `lsof`

| コマンド | 操作 |
| --- | --- |
| `strace -p 1234` | システムコールをトレース |
| `lsof` | 開いているファイルを一覧表示 |
| `lsof -p 1234` | プロセスが開いているファイルを表示 |
| `lsof -i` | ネットワーク接続を表示 |

### パフォーマンスチューニング：`tuned`

| コマンド | 操作 |
| --- | --- |
| `tuned-adm list` | 利用可能なプロファイルを一覧表示 |
| `tuned-adm active` | アクティブなプロファイルを表示 |
| `sudo tuned-adm profile throughput-performance` | パフォーマンスプロファイルを設定 |
| `sudo tuned-adm profile_mode` | カスタムプロファイルを作成 |

## RHEL インストールとセットアップ

### システム登録：`subscription-manager`

| コマンド | 操作 |
| --- | --- |
| `subscription-manager status` | システムを Red Hat カスタマーポータルに登録します。 |

```bash
# システムを登録
sudo subscription-manager
register --username
your_username
# サブスクリプションを自動アタッチ
sudo subscription-manager
attach --auto
# 利用可能なサブスクリプションを一覧表示
subscription-manager list --
available
# システムステータスを表示
subscription-manager status
```

### リポジトリ管理：`dnf config-manager`

| コマンド | 操作 |
| --- | --- |
| `dnf repolist` | ソフトウェアリポジトリを管理します。 |

```bash
# 有効なリポジトリを一覧表示
dnf repolist
# リポジトリを有効化
sudo dnf config-manager --
enable repository-name
# リポジトリを無効化
sudo dnf config-manager --
disable repository-name
# 新しいリポジトリを追加
sudo dnf config-manager --add-
repo https://example.com/repo
```

### システム設定：`hostnamectl` / `timedatectl`

| コマンド | 操作 |
| --- | --- |
| `hostnamectl` | システム情報を表示 |
| `timedatectl` | 時間設定を表示 |

```bash
# ホスト名を設定
sudo hostnamectl set-hostname
new-hostname
# システム情報を表示
hostnamectl
# タイムゾーンを設定
sudo timedatectl set-timezone
America/New_York
# 時間設定を表示
timedatectl
```

## トラブルシューティングと診断

### システムログ：`/var/log/`

| コマンド | 操作 |
| --- | --- |
| `sudo tail -f /var/log/messages` | システムメッセージを表示 |
| `sudo tail -f /var/log/secure` | 認証ログを表示 |
| `sudo journalctl -b` | ブートログを表示 |
| `dmesg \| tail` | カーネルメッセージを表示 |

### ハードウェア診断：`dmidecode` / `lshw`

| コマンド | 操作 |
| --- | --- |
| `sudo dmidecode -t system` | ハードウェア情報を表示 |
| `sudo lshw -short` | ハードウェアコンポーネントを一覧表示 |
| `sudo dmidecode -t memory` | メモリ情報を確認 |
| `lscpu` | CPU 情報を表示 |

### ネットワークトラブルシューティング：`netstat` / `ss`

| コマンド | 操作 |
| --- | --- |
| `ss -tuln` | ネットワーク接続を表示 |
| `ip route show` | ルーティングテーブルを表示 |
| `nslookup google.com` | DNS 解決をテスト |
| `traceroute google.com` | ネットワークパスをトレース |

### 回復とレスキュー: `systemctl rescue`

| コマンド | 操作 |
| --- | --- |
| `sudo systemctl rescue` | レスキューモードに入る |
| `sudo systemctl emergency` | 緊急モードに入る |
| `sudo systemctl reset-failed` | 失敗したサービスをリセット |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | ブートローダーを再設定 |

## 自動化とスクリプティング

### Cron ジョブ：`crontab`

| コマンド | 操作 |
| --- | --- |
| `crontab -e` | ユーザーの crontab を編集 |
| `crontab -l` | ユーザーの crontab を一覧表示 |
| `crontab -r` | ユーザーの crontab を削除 |
| `0 2 * * * /path/to/script.sh` | 例: 毎日午前2時にスクリプトを実行 |

### シェルスクリプティング：`bash`

| コマンド | 操作 |
| --- | --- |
| `bash -n script.sh` | 自動化のためのシェルスクリプトの作成と実行。 |

```bash
#!/bin/bash
# シンプルなバックアップスクリプト
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup completed: backup_$DATE.tar.gz"
```

### 環境変数：`export` / `env`

| コマンド | 操作 |
| --- | --- |
| `export MY_VAR="value"` | 環境変数を設定 |
| `env` | すべての環境変数を表示 |
| `echo $PATH` | 特定の変数を表示 |
| `export PATH=$PATH:/new/directory` | PATH に追加 |

### システム自動化：`systemd timers`

| コマンド | 操作 |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | タイマーユニットファイルを作成 |
| `systemctl list-timers` | アクティブなタイマーを一覧表示 |

```bash
# タイマーユニットファイルを作成
sudo vi /etc/systemd/system/backup.timer
# タイマーを有効化して開始
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# アクティブなタイマーを一覧表示
systemctl list-timers
```

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [Git チートシート](./git.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Ansible チートシート](./ansible.md)
- [DevOps チートシート](./devops.md)
- [サイバーセキュリティ チートシート](./cybersecurity.md)
