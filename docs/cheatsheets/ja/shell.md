---
reference: commands
title: 'Bash コマンドチートシート | LabEx'
description: 'Bash でディレクトリを移動し、ファイル名や内容を検索します。パイプとリダイレクトを使ってコマンドを組み合わせます。'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Bash コマンドチートシート

> [ハンズオンラボで Bash コマンドを練習](https://labex.io/ja/learn/shell)
>
> この Bash コマンドチートシートを、シェル作業のクイックリファレンスとして使用してください。ファイルとディレクトリ、移動、権限、検索、テキスト処理、パイプ、リダイレクト、プロセス管理、履歴、エイリアス、変数、ループ、関数、自動化スクリプトを扱います。

## ファイルとディレクトリの操作

### ファイル一覧表示：`ls`

<!-- quick: ls -la -->

| コマンド | 操作 |
| --- | --- |
| `ls` | 現在のディレクトリのファイルを一覧表示 |
| `ls -l` | 詳細情報付きで一覧表示 |
| `ls -a` | 隠しファイルを表示 |
| `ls -lh` | 人間が読みやすいファイルサイズで一覧表示 |
| `ls -lt` | 変更時刻順にソート |

### ファイル作成：`touch`

| コマンド | 操作 |
| --- | --- |
| `touch newfile.txt` | 新しいファイルを作成 |
| `touch file1.txt file2.txt file3.txt` | 複数のファイルを作成 |
| `touch existing_file.txt` | 既存ファイルのタイムスタンプを更新 |

### ディレクトリ作成：`mkdir`

| コマンド | 操作 |
| --- | --- |
| `mkdir my_directory` | ディレクトリを作成 |
| `mkdir -p parent/child/grandchild` | ネストされたディレクトリを作成 |
| `mkdir dir1 dir2 dir3` | 複数のディレクトリを作成 |

### ファイルコピー: `cp`

| コマンド | 操作 |
| --- | --- |
| `cp source.txt destination.txt` | ファイルをコピー |
| `cp -r source_dir dest_dir` | ディレクトリを再帰的にコピー |
| `cp -i file1.txt file2.txt` | 確認プロンプト付きでコピー |
| `cp -p original.txt copy.txt` | ファイル属性を保持してコピー |

### 移動/名前変更：`mv`

| コマンド | 操作 |
| --- | --- |
| `mv oldname.txt newname.txt` | ファイルの名前を変更 |
| `mv file.txt /path/to/directory/` | ファイルをディレクトリに移動 |
| `mv file1 file2 file3 target_directory/` | 複数のファイルを移動 |

### ファイル削除：`rm`

| コマンド | 操作 |
| --- | --- |
| `rm file.txt` | ファイルを削除 |
| `rm -r directory/` | ディレクトリとその内容を削除 |
| `rm -f file.txt` | 確認なしで強制削除 |
| `rm -i *.txt` | 対話形式で削除 (それぞれ確認) |

## 移動とパス管理

### 現在のディレクトリ：`pwd`

<!-- quick: pwd -->

| コマンド | 操作 |
| --- | --- |
| `pwd` | 現在の作業ディレクトリのパスを表示します。 |

```bash
# 現在のディレクトリを表示
pwd
# 出力例:
/home/user/documents
```

### ディレクトリ変更：`cd`

<!-- quick: cd - -->

| コマンド | 操作 |
| --- | --- |
| `cd ~` | ホームディレクトリに移動 |
| `cd ..` | 親ディレクトリに移動 |
| `cd -` | 前のディレクトリに移動 |
| `cd /path/to/directory` | 特定のディレクトリに移動 |

:::quiz shell-cd-1
`cd ~` は何を行いますか？

- [x] ホームディレクトリに変更する
- [ ] ルートディレクトリに変更する
- [ ] 親ディレクトリに変更する
- [ ] 新しいディレクトリを作成する

`~` 記号はホームディレクトリのショートカットです。`cd ~` はホームディレクトリに移動し、`cd $HOME` または `cd /home/username` と同等です。
:::

### ディレクトリツリー: `tree`

| コマンド | 操作 |
| --- | --- |
| `tree` | ディレクトリツリーを表示 |
| `tree -L 2` | 階層を2レベルに制限 |
| `tree -d` | ディレクトリのみ表示 |

## テキスト処理と検索

### ファイル表示：`cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| コマンド | 操作 |
| --- | --- |
| `cat file.txt` | ファイル全体を表示 |
| `less file.txt` | ページごとに表示 |
| `head file.txt` | 最初の10行を表示 |
| `tail file.txt` | 最後の10行を表示 |
| `tail -n 20 file.txt` | 最後の20行を表示 |
| `tail -f logfile.txt` | ファイルの変更を追跡 (ログに便利) |

### ファイル内検索：`grep`

<!-- quick: grep -n 'TODO' README.md -->

| コマンド | 操作 |
| --- | --- |
| `grep "pattern" file.txt` | ファイル内のパターンを検索 |
| `grep -i "pattern" file.txt` | 大文字・小文字を区別しない検索 |
| `grep -r "pattern" directory/` | ディレクトリ内で再帰的に検索 |
| `grep -n "pattern" file.txt` | 行番号を表示 |
| `grep -c "pattern" file.txt` | 一致した行数をカウント |

:::quiz shell-grep-1
`grep -r "pattern" directory/` は何を行いますか？

- [ ] 現在のファイルのみを検索する
- [x] ディレクトリ内のすべてのファイルを再帰的に検索する
- [ ] ファイル内のパターンを置換する
- [ ] パターンを含むファイルを削除する

`-r` フラグにより、grep はすべてのファイルとサブディレクトリを再帰的に検索します。これはディレクトリツリー全体でテキストパターンを見つけるのに役立ちます。
:::

### ファイル検索：`find`

<!-- quick: find . -type f -name '*.sh' -->

| コマンド | 操作 |
| --- | --- |
| `find . -name "*.txt"` | 名前でファイルを検索 |
| `find . -type f -name "config*"` | タイプでファイルを検索 |
| `find . -type d -name "backup"` | ディレクトリを検索 |
| `find . -mtime -7` | 過去7日間に変更されたファイルを検索 |
| `find . -name "*.log" -delete` | 検索してコマンドを実行 |

### テキスト操作：`sed` / `awk` / `sort`

| コマンド | 操作 |
| --- | --- |
| `sed 's/old/new/g' file.txt` | ファイル内のテキストを置換 |
| `awk '{print $1, $3}' file.txt` | 特定の列を抽出 |
| `sort file.txt` | ファイル内容をソート |
| `sort file.txt \| uniq` | 重複行を削除 |
| `cat file.txt \| tr ' ' '\n' \| sort \| uniq -c` | 単語の頻度をカウント |

## ファイルの権限と所有権

### 権限表示：`ls -l`

| コマンド | 操作 |
| --- | --- |
| `ls -l` | 詳細なファイル権限と所有権を表示します。 |

```bash
# 詳細なファイル情報を表示
ls -l
# 出力例:
# -rw-r--r-- 1 user group 1024 Jan 1 12:00 file.txt
# d = directory, r = read, w = write, x = execute
```

### 権限変更：`chmod`

| コマンド | 操作 |
| --- | --- |
| `chmod +x script.sh` | オーナーに実行権限を付与 |
| `chmod 755 file.txt` | 特定の権限 (755) を設定 |
| `chmod go-w file.txt` | グループとその他の書き込み権限を削除 |
| `chmod -R 644 directory/` | 再帰的な権限変更 |

:::quiz shell-chmod-1
`chmod 755 file.txt` は何をセットしますか？

- [ ] すべてのユーザーに読み取り、書き込み、実行
- [ ] オーナーに読み取りと書き込み、その他に読み取り
- [x] オーナーに読み取り、書き込み、実行。グループとその他に読み取り、実行
- [ ] すべてのユーザーに読み取りのみ

`chmod 755` は権限を次のように設定します：オーナー = 7 (rwx)、グループ = 5 (r-x)、その他 = 5 (r-x)。これは実行可能ファイルやディレクトリの一般的な権限設定です。
:::

### 所有権変更：`chown` / `chgrp`

| コマンド | 操作 |
| --- | --- |
| `chown newowner file.txt` | 所有者を変更 |
| `chown newowner:newgroup file.txt` | 所有者とグループを変更 |
| `chgrp newgroup file.txt` | グループのみ変更 |
| `chown -R user:group directory/` | 再帰的な所有権変更 |

### 権限の数値

| コマンド | 操作 |
| --- | --- |
| `755 = rwxr-xr-x` | 数値による権限表記の理解。 |

```text
# 権限の計算：
# 4 = 読み取り (r), 2 = 書き込み (w), 1 = 実行 (x)
# 755 = rwxr-xr-x (オーナー: rwx, グループ：r-x, その他：r-x)
# 644 = rw-r--r-- (オーナー: rw-, グループ：r--, その他：r--)
# 777 = rwxrwxrwx (すべてに完全な権限)
# 600 = rw------- (オーナー: rw-, グループ：---, その他：---)
```

## プロセス管理

### プロセス表示：`ps` / `top` / `htop`

| コマンド | 操作 |
| --- | --- |
| `ps` | 現在のユーザーのプロセスを表示 |
| `ps aux` | すべてのプロセスを詳細付きで表示 |
| `ps -ef --forest` | ツリー形式でプロセスを表示 |
| `top` | 対話型プロセスビューア |
| `htop` | 強化されたプロセスビューア (利用可能な場合) |

### バックグラウンドジョブ：`&` / `jobs` / `fg` / `bg`

| コマンド | 操作 |
| --- | --- |
| `command &` | コマンドをバックグラウンドで実行 |
| `jobs` | アクティブなジョブを一覧表示 |
| `fg %1` | ジョブをフォアグラウンドに持ってくる |
| `bg %1` | ジョブをバックグラウンドに送る |
| `Ctrl+Z` | 現在のプロセスを中断 |

### プロセス終了：`kill` / `killall`

| コマンド | 操作 |
| --- | --- |
| `kill 1234` | PIDでプロセスを終了 |
| `kill -9 1234` | プロセスを強制終了 |
| `killall firefox` | 名前が一致するすべてのプロセスを終了 |
| `kill -TERM 1234` | 特定のシグナルを送信 |

### システム監視：`free` / `df` / `du`

| コマンド | 操作 |
| --- | --- |
| `free -h` | メモリ使用量を表示 |
| `df -h` | ディスク空き容量を表示 |
| `du -sh directory/` | ディレクトリサイズを表示 |
| `du -h --max-depth=1 \| sort -hr` | 最も大きいディレクトリを表示 |

## 入出力のリダイレクト

### リダイレクト：`>` / `>>` / `<`

| コマンド | 操作 |
| --- | --- |
| `command > output.txt` | 出力をファイルにリダイレクト (上書き) |
| `command >> output.txt` | 出力をファイルに追加 |
| `command > output.txt 2>&1` | 出力とエラーの両方をリダイレクト |
| `command > /dev/null` | 出力を破棄 |

```bash
# 出力をファイルにリダイレクト (上書き)
command > output.txt
# 出力をファイルに追加
command >> output.txt
# 入力をファイルからリダイレクト
command < input.txt
# 出力とエラーの両方をリダイレクト
command > output.txt 2>&1
# 出力を破棄
command > /dev/null
```

:::quiz shell-redirect-1
シェルリダイレクトにおける `>` と `>>` の違いは何ですか？

- [ ] `>` は追加し、`>>` は上書きする
- [x] `>` はファイルを上書きし、`>>` はファイルに追加する
- [ ] `>` は stdout をリダイレクトし、`>>` は stderr をリダイレクトする
- [ ] 違いはない

`>` 演算子は、ファイルが存在する場合にターゲットファイルを上書きしますが、`>>` は出力の末尾に追記します。既存のコンテンツを保持したい場合は `>>` を使用します。
:::

### パイプ：`|`

| コマンド | 操作 |
| --- | --- |
| `command1 \| command2` | 基本的なパイプの使用 |
| `cat file.txt \| grep "pattern" \| sort \| uniq` | 複数のパイプ |
| `ps aux \| wc -l` | 出力行数をカウント |
| `ls -la \| less` | 長い出力をページ送り |

### Tee: `tee`

| コマンド | 操作 |
| --- | --- |
| `command \| tee output.txt` | 出力を保存し、表示する |
| `command \| tee -a output.txt` | ファイルに追加 |
| `command \| tee file1.txt file2.txt` | 複数の出力先 |

### Here Document: `<<`

コマンドに複数行の入力を提供します。

```bash
# Here Document を使用してファイルを作成
cat << EOF > file.txt
Line 1
Line 2
Line 3
EOF
# Here Document を使用してメールを送信
mail user@example.com << EOF
Subject: Test
This is a test message.
EOF
```

## 変数と環境

### 変数：代入と使用

| コマンド | 操作 |
| --- | --- |
| `name="Alice"` | シェル変数を作成し、使用します。 |

```bash
# 変数の代入 ( = の周りにスペースなし)
name="John"
count=42
# 変数の使用
echo $name
echo "Hello, $name"
echo "Count: ${count}"
# コマンド置換
current_dir=$(pwd)
date_today=$(date +%Y-%m-%d)
```

### 環境変数：`export` / `env`

| コマンド | 操作 |
| --- | --- |
| `env` | すべての環境変数を表示 |
| `unset MY_VAR` | 変数を解除 |

```bash
# 変数を環境にエクスポート
export PATH="/new/path:$PATH"
export MY_VAR="value"
# すべての環境変数を表示
env
# 特定の変数を表示
echo $HOME
echo $PATH
# 変数を解除
unset MY_VAR
```

### 特殊変数

| コマンド | 操作 |
| --- | --- |
| `$0` | スクリプト名 |
| `$1, $2, $3...` | 1番目、2番目、3番目の引数 |
| `$#` | 引数の数 |
| `$@` | すべての引数 (単語ごとに分離) |
| `$*` | すべての引数 (単一の単語として) |
| `$?` | 最後のコマンドの終了ステータス |
| `$$` | 現在のシェルのPID |
| `$!` | 最後にバックグラウンド実行されたプロセスのPID |

### パラメータ展開

| コマンド | 操作 |
| --- | --- |
| `${name:-Guest}` | 高度な変数操作技術。 |

```bash
# デフォルト値
${var:-default}  # varが空の場合にデフォルトを使用
${var:=default}  # varが空の場合にvarをデフォルトに設定
# 文字列操作
${var#pattern}   # 先頭から最短一致を削除
${var##pattern}  # 先頭から最長一致を削除
${var%pattern}   # 末尾から最短一致を削除
${var%%pattern}  # 末尾から最長一致を削除
```

## スクリプトの基本

### スクリプト構造

| コマンド | 操作 |
| --- | --- |
| `chmod +x script.sh` | スクリプトの実行権限を付与 |
| `./script.sh` | スクリプトを実行 |

```bash
#!/bin/bash
# これはコメントです
# 変数
greeting="Hello, World!"
user=$(whoami)
# 出力
echo $greeting
echo "Current user: $user"
# スクリプトの実行権限を付与:
chmod +x script.sh
# スクリプトを実行:
./script.sh
```

### 条件文：`if`

| コマンド | 操作 |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | 条件によってスクリプトの流れを制御します。 |

```bash
#!/bin/bash
if [ -f "file.txt" ]; then
    echo "File exists"
elif [ -d "directory" ]; then
    echo "Directory exists"
else
    echo "Neither exists"
fi
# 文字列比較
if [ "$USER" = "root" ]; then
    echo "Running as root"
fi
# 数値比較
if [ $count -gt 10 ]; then
    echo "Count is greater than 10"
fi
```

### ループ：`for` / `while`

| コマンド | 操作 |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | ループを使用してコマンドを繰り返します。 |

```bash
#!/bin/bash
# 範囲指定のForループ
for i in {1..5}; do
    echo "Number: $i"
done
# ファイル指定のForループ
for file in *.txt; do
    echo "Processing: $file"
done
# Whileループ
count=1
while [ $count -le 5 ]; do
    echo "Count: $count"
    count=$((count + 1))
done
```

### 関数

| コマンド | 操作 |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | 再利用可能なコードブロックを作成します。 |

```bash
#!/bin/bash
# 関数の定義
greet() {
    local name=$1
    echo "Hello, $name!"
}
# 戻り値を持つ関数
add_numbers() {
    local sum=$(($1 + $2))
    echo $sum
}
# 関数の呼び出し
greet "Alice"
result=$(add_numbers 5 3)
echo "Sum: $result"
```

## ネットワークとシステムコマンド

### ネットワークコマンド

| コマンド | 操作 |
| --- | --- |
| `ping -c 4 google.com` | 4パケットのみ送信 |
| `dig google.com` | ネットワーク設定 |
| `ip addr show` | IPアドレスを表示 |
| `ip route show` | ルーティングテーブルを表示 |

```bash
# ネットワーク接続性をテスト
ping google.com
ping -c 4 google.com  # 4パケットのみ送信
# DNSルックアップ
nslookup google.com
dig google.com
# ネットワーク設定
ip addr show  # IPアドレスを表示
ip route show # ルーティングテーブルを表示
# ファイルのダウンロード
wget https://example.com/file.txt
curl -O https://example.com/file.txt
```

### システム情報：`uname` / `whoami` / `date`

| コマンド | 操作 |
| --- | --- |
| `uname -a` | すべてのシステム情報 |
| `uname -r` | カーネルバージョン |
| `hostname` | コンピュータ名 |
| `whoami` | 現在のユーザー名 |
| `id` | ユーザーIDとグループ |
| `date` | 現在の日付/時刻 |
| `date +%Y-%m-%d` | カスタム形式 |
| `uptime` | システム稼働時間 |

### アーカイブと圧縮：`tar` / `zip`

| コマンド | 操作 |
| --- | --- |
| `tar -czf archive.tar.gz directory/` | tarアーカイブの作成 |
| `tar -xzf archive.tar.gz` | tarアーカイブの展開 |
| `zip -r archive.zip directory/` | zipアーカイブの作成 |
| `unzip archive.zip` | zipアーカイブの展開 |

```bash
# tarアーカイブの作成
tar -czf archive.tar.gz directory/
# tarアーカイブの展開
tar -xzf archive.tar.gz
# zipアーカイブの作成
zip -r archive.zip directory/
# zipアーカイブの展開
unzip archive.zip
# アーカイブの内容の表示
tar -tzf archive.tar.gz
unzip -l archive.zip
```

### ファイル転送：`scp` / `rsync`

| コマンド | 操作 |
| --- | --- |
| `scp file.txt user@server:/path/to/destination` | リモートサーバーにファイルをコピー |
| `scp user@server:/path/to/file.txt .` | リモートサーバーからコピー |
| `rsync -avz local_dir/ user@server:/remote_dir/` | ディレクトリの同期 (ローカルからリモートへ) |
| `rsync -avz --delete local_dir/ user@server:/remote_dir/` | 削除付きの同期 (ミラーリング) |

## コマンド履歴とショートカット

### コマンド履歴：`history`

| コマンド | 操作 |
| --- | --- |
| `history` | コマンド履歴を表示 |
| `history 10` | 最後の10個のコマンドを表示 |
| `!!` | 直前のコマンドを実行 |
| `!123` | 番号でコマンドを実行 |
| `!ls` | 'ls'で始まる最後のコマンドを実行 |
| `Ctrl+R` | 対話形式で履歴を検索 |

### 履歴展開

| コマンド | 操作 |
| --- | --- |
| `!$` | 直前のコマンドの最後の引数 |
| `!^` | 直前のコマンドの最初の引数 |
| `!*` | 直前のコマンドのすべての引数 |
| `cd !$` | /very/long/path/to/file.txt に移動 |

```bash
# 前のコマンドの引数
!$    # 直前のコマンドの最後の引数
!^    # 直前のコマンドの最初の引数
!*    # 直前のコマンドのすべての引数
# 使用例:
ls /very/long/path/to/file.txt
cd !$  # /very/long/path/to/file.txt に移動
```

### キーボードショートカット

| コマンド | 操作 |
| --- | --- |
| `Ctrl+A` | 行の先頭に移動 |
| `Ctrl+E` | 行の末尾に移動 |
| `Ctrl+F` | 1文字前に移動 |
| `Ctrl+B` | 1文字後ろに移動 |
| `Alt+F` | 1単語前に移動 |
| `Alt+B` | 1単語後ろに移動 |
| `Ctrl+U` | カーソルより前の行全体をクリア |
| `Ctrl+K` | カーソルより後の行全体をクリア |
| `Ctrl+W` | カーソルより前の単語を削除 |
| `Ctrl+Y` | 最後に削除したテキストを貼り付け |
| `Ctrl+C` | 現在のコマンドを中断 |
| `Ctrl+Z` | 現在のコマンドを一時停止 |
| `Ctrl+D` | シェルを終了またはEOF |

## コマンドの組み合わせとヒント

### 役立つコマンドの組み合わせ

| コマンド | 操作 |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/old/new/g' {} \;` | 複数ファイル内のテキストを検索・置換 |
| `du -ah . \| sort -rh \| head -10` | 現在のディレクトリで最大のファイルを見つける |
| `tail -f /var/log/syslog \| grep "ERROR"` | 特定のパターンについてログファイルを監視 |
| `ls -1 \| wc -l` | ディレクトリ内のファイルをカウント |
| `cp file.txt file.txt.backup.$(date +%Y%m%d-%H%M%S)` | タイムスタンプ付きでバックアップを作成 |

### エイリアスと関数

| コマンド | 操作 |
| --- | --- |
| `alias ll='ls -la'` | 頻繁に使用するコマンドのショートカットを作成します。 |

```bash
# エイリアスの作成 ( ~/.bashrc に追加)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# すべてのエイリアスを表示
alias
# 永続的なエイリアスを ~/.bashrc に作成:
echo "alias mycommand='long command here'" >>
~/.bashrc
source ~/.bashrc
```

### ジョブ制御と画面セッション

| コマンド | 操作 |
| --- | --- |
| `nohup long_running_command &` | コマンドをバックグラウンドで開始 |
| `screen -S mysession` | screenセッションの開始 |
| `screen -r mysession` | screenに再アタッチ |
| `screen -ls` | screenセッションの一覧表示 |
| `tmux new -s mysession` | 代替: tmux |

```bash
# コマンドをバックグラウンドで開始
nohup long_running_command &
# screenセッションの開始
screen -S mysession
# screenからデタッチ: Ctrl+A の後に D
# screenに再アタッチ
screen -r mysession
# screenセッションの一覧表示
screen -ls
# 代替: tmux
tmux new -s mysession
# デタッチ: Ctrl+B の後に D
tmux attach -t mysession
```

### システムメンテナンス

| コマンド | 操作 |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | パッケージリストの更新 (Ubuntu/Debian) |
| `dpkg -l \| grep package_name` | インストール済みパッケージの検索 |

```bash
# ディスク使用量の確認
df -h
du -sh /*
# メモリ使用量の確認
free -h
cat /proc/meminfo
# 実行中のサービスの状態確認
systemctl status service_name
systemctl list-units --type=service
# パッケージリストの更新 (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# インストール済みパッケージの検索
dpkg -l | grep package_name
```

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [tmux チートシート](./tmux.md)
- [Red Hat Enterprise Linux チートシート](./rhel.md)
- [Git チートシート](./git.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Ansible チートシート](./ansible.md)
- [DevOps チートシート](./devops.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [PowerShell コマンドチートシート](./powershell.md)
- [jq チートシート](./jq.md)
