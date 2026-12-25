---
reference: commands
title: "Ubuntu コマンドチートシート | LabEx"
description: "Ubuntu のバージョン確認、APT の更新内容の確認、Snap の管理、systemd・Netplan・SSH・UFW のトラブルシューティングに使えるコマンド集です。"
pdfUrl: '/cheatsheets/pdf/ja/ubuntu-cheatsheet.pdf'
---

# Ubuntu コマンドチートシート

> [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
>
> Ubuntu のバージョン確認、APT の更新内容の確認、Snap の管理、systemd・Netplan・SSH・UFW のトラブルシューティングに使えるコマンド集です。

## Ubuntu のバージョンとアップグレード

<!-- anchors: システム情報とステータス システムのインストールとセットアップ ubuntu-centos-debian -->

### リリースとカーネル

<!-- quick[Ubuntu のバージョン]: cat /etc/os-release -->

<!-- anchors: uname lscpu-lsblk uptime date-timedatectl -->

| コマンド | 用途 |
| --- | --- |
| `cat /etc/os-release` | バージョンとコード名 |
| `uname -a` | 稼働中のカーネルとアーキテクチャ |
| `dpkg --print-architecture` | パッケージの標準アーキテクチャ |
| `uptime -s` | 最終起動時刻 |

### アップグレードの準備

<!-- anchors: システム更新：セキュリティパッチ -->

| コマンド | 用途 |
| --- | --- |
| `sudo apt update` | パッケージ一覧を更新 |
| `apt list --upgradable` | 更新可能なパッケージ |
| `sudo apt -s full-upgrade` | 削除を含む変更を試算 |
| `sudo apt full-upgrade` | 確定前に削除対象を確認 |
| `sudo do-release-upgrade -c` | 新しい Ubuntu があるか確認 |
| `sudo do-release-upgrade` | 更新とバックアップ後に実行 |

:::quiz ubuntu-release-1
Ubuntu のアップグレードを開始せずに次のリリースを確認するには？

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

-c は新しいリリースの有無だけを確認します。APT は現在のリリース内の更新を扱います。
:::

## パッケージとリポジトリ

<!-- anchors: パッケージ管理 yumdnf-rhelfedora-yum-dnf -->

### APT のバージョンと提供元

<!-- quick[APT の候補バージョン]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| コマンド | 用途 |
| --- | --- |
| `apt-cache policy curl` | 導入済み版と候補版 |
| `apt show curl` | 依存関係と説明 |
| `sudo apt install curl` | curl を導入・更新 |
| `apt-mark showhold` | 保留中のパッケージ |
| `ls /etc/apt/sources.list.d/` | .sources と .list の場所 |

### dpkg でファイルを調査

| コマンド | 用途 |
| --- | --- |
| `dpkg -S /usr/bin/apt` | このパスを含むパッケージ |
| `dpkg -L coreutils` | coreutils のファイル一覧 |
| `dpkg -s openssh-server` | インストール状態 |

### Snap パッケージ

<!-- quick[Snap の更新候補]: snap refresh --list -->

<!-- anchors: snap-snap flatpak-flatpak -->

| コマンド | 用途 |
| --- | --- |
| `snap list` | 導入済みの Snap とチャネル |
| `snap refresh --list` | 更新候補を確認 |
| `sudo snap refresh firefox` | Firefox の Snap を更新 |
| `snap changes` | 直近の処理履歴 |

:::quiz ubuntu-dpkg-1
ファイルを提供する導入済みパッケージを調べるには？

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

-S はパスから検索し、-L はパッケージのファイルを一覧表示します。
:::

## ユーザー、sudo、SSH

<!-- anchors: ユーザーと権限の管理 -->

### アカウントと権限

<!-- anchors: who-w useradd-usermod-userdel groupadd-groups su-sudo passwd-chage -->

| コマンド | 用途 |
| --- | --- |
| `id` | 自分の UID とグループ |
| `getent group sudo` | sudo グループの登録内容 |
| `sudo -l` | 許可されたコマンド |
| `sudo adduser devuser` | devuser アカウントを作成 |

### SSH 鍵とファイル権限

<!-- anchors: ファイルとディレクトリの操作 ls cd-pwd mkdir-rmdir-rm cat-less-head-tail cp-mv find-locate chmod-chown scp-rsync シェルとスクリプティング history alias 入出力のリダイレクト bashrc-profile env -->

| コマンド | 用途 |
| --- | --- |
| `pwd` | 作業ディレクトリを確認 |
| `ls -ld ~/.ssh` | 所有者と権限を確認 |
| `chmod 700 ~/.ssh` | 所有者だけにアクセスを許可 |
| `chmod 600 ~/.ssh/authorized_keys` | 所有者だけが読み書き可能 |

:::quiz linux-cd-pwd-1
現在の作業ディレクトリを表示するコマンドはどれですか？

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

`pwd` コマンド（print working directory）は、現在いるディレクトリの完全なパスを表示します。
:::

:::quiz linux-chmod-1
`chmod 755 filename` は権限をどのように設定しますか？

- [ ] 所有者には読み取り、書き込み、実行。グループとその他には読み取り
- [ ] 所有者には読み取り、書き込み。グループとその他には読み取り、実行
- [x] 所有者には読み取り、書き込み、実行。グループとその他には読み取り、実行
- [ ] 所有者には読み取り、書き込み。グループとその他には読み取り

`chmod 755` は以下を設定します：所有者 = 7 (rwx)、グループ = 5 (r-x)、その他 = 5 (r-x)。これは実行可能ファイルやディレクトリの一般的な権限設定です。
:::

### 再読み込み前に OpenSSH を検証

| コマンド | 用途 |
| --- | --- |
| `sudo sshd -t` | 構文とホスト鍵を検査 |
| `sudo sshd -T` | 有効なサーバー設定 |
| `sudo sshd -t && sudo systemctl reload ssh` | 接続を保ち別の端末でログイン確認 |

## サービスとプロセス

<!-- anchors: プロセス管理 htop-systemctl systemctl -->

### systemd の失敗したユニット

<!-- quick[失敗したユニット]: systemctl --failed -->

| コマンド | 用途 |
| --- | --- |
| `systemctl --failed` | 失敗したユニット一覧 |
| `systemctl status cron` | 状態と直近のログ |
| `systemctl is-enabled cron` | 自動起動の有無 |
| `systemctl cat cron` | ユニットと上書き設定 |

### サービスの変更を反映

| コマンド | 用途 |
| --- | --- |
| `sudo systemctl daemon-reload` | 変更したユニットを再読込 |
| `sudo systemctl restart cron` | cron を今すぐ再起動 |
| `sudo systemctl enable --now cron` | 起動し自動起動も有効化 |
| `systemctl list-timers --all` | APT などの実行予定 |

### プロセスを調べる

<!-- anchors: ps kill-killall jobs-bg-fg top-htop -->

| コマンド | 用途 |
| --- | --- |
| `pgrep -a -x cron` | cron を完全一致で検索 |
| `ps -C cron -o pid,user,etime,cmd` | 所有者と経過時間 |
| `kill -l 9` | 送信せずにシグナル 9 を確認 |

:::quiz linux-kill-1
`kill -9` はプロセスにどのシグナルを送信しますか？

- [ ] SIGTERM (優雅な終了)
- [ ] SIGHUP (ハングアップ)
- [ ] SIGINT (割り込み)
- [x] SIGKILL (強制終了、無視不可)

`kill -9` は SIGKILL を送信し、プロセスを即座に強制終了させます。このシグナルはプロセスによって捕捉または無視されることはなく、応答しないプロセスを終了させるのに役立ちます。
:::

## Netplan、IP、DNS

<!-- anchors: ネットワーク操作 -->

### Netplan 設定

<!-- anchors: ip-ifconfig -->

| コマンド | 用途 |
| --- | --- |
| `ls /etc/netplan/` | ローカルの YAML を確認 |
| `sudo netplan get ethernets` | 統合後の有線 LAN 設定 |
| `sudo netplan generate` | 設定を生成し適用は保留 |
| `sudo netplan try --timeout 120` | コンソールで疎通を確認し、120秒以内に承認 |

### 経路と名前解決

<!-- quick[IP アドレス]: ip -br addr -->

<!-- anchors: ping-traceroute -->

| コマンド | 用途 |
| --- | --- |
| `ip -br addr` | インターフェース別のアドレス |
| `ip route show default` | IPv4 の既定経路 |
| `resolvectl status` | リンク別 DNS サーバー |
| `resolvectl query ubuntu.com` | 名前解決をテスト |
| `ping -c 4 127.0.0.1` | ループバックのみを検査 |

:::quiz linux-ping-1
`ping -c 4` コマンドは何をしますか？

- [ ] 4 秒間タイムアウトで ping を実行
- [x] 4 つの ping パケットを送信して停止
- [ ] 4 つの異なるホストに ping を実行
- [ ] ping の間隔を 4 秒空ける

`-c` オプションは送信するパケット数を指定します。`ping -c 4`は正確に 4 つの ICMP エコーリクエストパケットを送信し、その後停止して結果を表示します。
:::

## UFW ファイアウォール

<!-- anchors: セキュリティとベストプラクティス ufw-iptables -->

### ポートとルールを確認

<!-- quick[UFW の状態]: sudo ufw status verbose -->

<!-- anchors: netstat-ss -->

| コマンド | 用途 |
| --- | --- |
| `sudo ss -lntp` | TCP 待受ソケットとプロセス |
| `sudo ufw status verbose` | 有効時の既定ポリシーと状態 |
| `sudo ufw status numbered` | 有効なルールの番号 |

### SSH 許可前の確認

| コマンド | 用途 |
| --- | --- |
| `sudo ufw app info OpenSSH` | 登録済みプロファイルのポート |
| `sudo ufw --dry-run allow OpenSSH` | プレビューのみ。実際のポートと照合 |
| `sudo ufw show added` | 無効時も登録ルールを表示 |

:::quiz ubuntu-ufw-1
UFW の変更を適用せずに確認できるオプションは？

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

変更案を表示するだけで、ファイアウォールは変更しません。
:::

## ログと復旧

<!-- anchors: テキスト処理と検索 journalctl-dmesg ログ監視：セキュリティイベント -->

### 起動と SSH のログ

<!-- quick[起動後のエラー]: sudo journalctl -b -p err -->

<!-- anchors: usb grub -->

| コマンド | 用途 |
| --- | --- |
| `sudo journalctl -b -p err` | 起動後のエラー以上のログ |
| `sudo journalctl --list-boots` | 保存済みの起動履歴 |
| `sudo journalctl -b -1 -e` | 前回の起動ログ末尾（保存時） |
| `sudo journalctl -u ssh -n 50 --no-pager` | SSH の直近 50 件 |

### APT の履歴と修復

<!-- anchors: grep sed-awk sort-uniq-wc cut-paste -->

| コマンド | 用途 |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | 現在のログで更新を検索 |
| `sudo dpkg --audit` | 未完了のインストールを検査 |
| `sudo dpkg --configure -a` | APT 停止後に未設定の処理を再開 |
| `sudo apt-get -s --fix-broken install` | 依存関係の修復を試算 |

:::quiz linux-grep-1
大文字と小文字を区別しない検索を行う `grep` オプションはどれですか？

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

`-i` オプションは grep を大文字と小文字を区別しないようにするため、大文字と小文字の両方に一致します。例：`grep -i "error" file.txt` は "Error", "ERROR", "error" のすべてに一致します。
:::

## ストレージとメモリ

<!-- anchors: システム監視とパフォーマンス トラブルシューティングとリカバリ パフォーマンスの問題：リソース分析 -->

### 容量・メモリ不足の調査

<!-- quick[ディスクの空き容量]: df -h / /boot -->

<!-- anchors: du free-vmstat io-iostat-iotop fsck -->

| コマンド | 用途 |
| --- | --- |
| `df -h / /boot` | カーネル更新前の空き容量 |
| `df -i /` | inode の枯渇を確認 |
| `sudo du -xhd1 /var` | 同じファイルシステム内で比較 |
| `sudo journalctl --disk-usage` | ジャーナルの使用量 |
| `free -h` | 利用可能なメモリとスワップ |

### APT 設定をバックアップ

<!-- anchors: アーカイブと圧縮 tar gzip-zip tar-1 checksums -->

| コマンド | 用途 |
| --- | --- |
| `umask 077` | このシェルの新規ファイルを所有者限定に |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | 未使用の名前で非公開保存 |
| `tar -tzf apt.tgz` | 展開せずに内容を確認 |

## 関連リンク

- [シェル チートシート](./shell.md)
- [tmux チートシート](./tmux.md)
- [Docker チートシート](./docker.md)
- [Ansible チートシート](./ansible.md)
- [DevOps チートシート](./devops.md)
