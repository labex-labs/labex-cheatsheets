---
reference: commands
title: 'Git コマンドチートシート | LabEx'
description: 'コミット前に変更点を確認し、ブランチを比較して、直近の履歴を調べます。編集内容を残したままステージから外す方法も紹介します。'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Git コマンドチートシート

> [ハンズオンラボで Git コマンドを練習](https://labex.io/ja/learn/git)
>
> この Git コマンドチートシートを、日常的なバージョン管理作業のクイックリファレンスとして使用してください。リポジトリ設定、ステージング、コミット、ブランチ、マージ、リベース、リモート、stash、履歴確認、取り消しコマンド、GitHub 共同作業ワークフローを扱います。

## リポジトリのセットアップと設定

### リポジトリの初期化：`git init`

| コマンド | 操作 |
| --- | --- |
| `git init` | 新しいリポジトリを初期化 |
| `git init project-name` | 新しいディレクトリで初期化 |
| `git init --bare` | ベア（bare）リポジトリを初期化（作業ディレクトリなし） |
| `git init --template=path` | カスタムテンプレートディレクトリを使用 |

### リポジトリのクローン：`git clone`

| コマンド | 操作 |
| --- | --- |
| `git clone https://github.com/user/repo.git` | HTTPS 経由でクローン |
| `git clone git@github.com:user/repo.git` | SSH 経由でクローン |
| `git clone repo.git local-name` | カスタム名でクローン |
| `git clone --depth 1 repo.git` | シャロークローン（最新コミットのみ） |

### グローバル設定：`git config`

| コマンド | 操作 |
| --- | --- |
| `git config --global user.name "Your Name"` | コミットの名前 |
| `git config --global user.email "your.email@example.com"` | コミットのメールアドレス |
| `git config --global init.defaultBranch main` | 既定のブランチ |
| `git config --list` | すべての設定を表示 |

### ローカル設定：`git config --local`

| コマンド | 操作 |
| --- | --- |
| `git config user.name "Project Name"` | 現在のリポジトリのみに設定 |
| `git config user.email "project@example.com"` | プロジェクト固有のメールアドレス |

### リモート管理：`git remote`

| コマンド | 操作 |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | リモートの追加 |
| `git remote -v` | URL を含むすべて のリモートを一覧表示 |
| `git remote show origin` | リモートの詳細情報を表示 |
| `git remote rename origin upstream` | リモート名の変更 |
| `git remote remove upstream` | リモートの削除 |

### クレデンシャルストレージ：`git config credential`

| コマンド | 操作 |
| --- | --- |
| `git config --global credential.helper cache` | 15 分間キャッシュ |
| `git config --global credential.helper store` | 平文で保存 |
| `git config --global credential.helper 'cache --timeout=3600'` | 1 時間キャッシュ |

## リポジトリ情報の確認とステータス

### ステータスの確認：`git status`

<!-- quick: git status -sb -->

| コマンド | 操作 |
| --- | --- |
| `git status` | 完全なステータス情報 |
| `git status -s` | 短いステータス形式 |
| `git status --porcelain` | 機械可読形式 |
| `git status --ignored` | 追跡されていないファイルも表示 |

### 差分の表示：`git diff`

<!-- quick: git diff -->

| コマンド | 操作 |
| --- | --- |
| `git diff` | 作業ディレクトリとステージングエリアの変更 |
| `git diff --staged` | ステージングエリアと前回のコミットの変更 |
| `git diff HEAD` | すべての未コミットの変更 |
| `git diff file.txt` | 特定ファイルの変更 |

### 履歴の表示：`git log`

<!-- quick: git log --oneline -10 -->

| コマンド | 操作 |
| --- | --- |
| `git log` | 完全なコミット履歴 |
| `git log --oneline` | 凝縮された一行形式 |
| `git log -5` | 最後の 5 件のコミットを表示 |
| `git log --graph --all` | 分岐のグラフを視覚化 |

## 変更のステージングとコミット

### ファイルのステージング：`git add`

| コマンド | 操作 |
| --- | --- |
| `git add file.txt` | 特定のファイルをステージング |
| `git add .` | 現在ディレクトリ内のすべての変更をステージング |
| `git add -A` | すべての変更（削除を含む）をステージング |
| `git add *.js` | すべての JavaScript ファイルをステージング |
| `git add -p` | 対話的なステージング（パッチモード） |

### 変更のコミット：`git commit`

| コマンド | 操作 |
| --- | --- |
| `git commit -m "Add user authentication"` | メッセージ付きでコミット |
| `git commit -a -m "Update docs"` | 変更されたファイルをステージングしてコミット |
| `git commit --amend` | 前回のコミットを変更 |
| `git commit --no-edit --amend` | メッセージを変更せずに修正 |

:::quiz git-commit-1
`git commit -m "message"` は何を行いますか？

- [x] 指定されたメッセージで新しいコミットを作成する
- [ ] 作業ディレクトリ内のすべての変更をステージングする
- [ ] リモートリポジトリに変更をプッシュする
- [ ] 新しいブランチを作成する

`git commit -m` コマンドは、ステージングされた変更で新しいコミットを作成し、提供されたメッセージでリポジトリの履歴に保存します。リモートへのプッシュやブランチの作成は行いません。
:::

### ファイルのアンステージ：`git reset`

<!-- quick: git restore --staged README.md -->

| コマンド | 操作 |
| --- | --- |
| `git reset file.txt` | 特定のファイルをアンステージ |
| `git reset` | すべてのファイルをアンステージ |
| `git reset --soft HEAD~1` | 前回のコミットを取り消し、変更はステージングされたままにする |
| `git reset --hard HEAD~1` | 前回のコミットを取り消し、変更を破棄する |

### 変更の破棄：`git checkout` / `git restore`

| コマンド | 操作 |
| --- | --- |
| `git checkout -- file.txt` | ファイルの変更を破棄する（古い構文） |
| `git restore file.txt` | ファイルの変更を破棄する（新しい構文） |
| `git restore --staged file.txt` | ファイルのステージングを解除する（新しい構文） |
| `git checkout .` | すべての未コミットの変更を破棄する |

## ブランチ操作

### ブランチの一覧表示：`git branch`

<!-- quick: git branch -a -->

| コマンド | 操作 |
| --- | --- |
| `git branch` | ローカルブランチを一覧表示 |
| `git branch -a` | すべてのブランチ（ローカルおよびリモート）を一覧表示 |
| `git branch -r` | リモートブランチのみを一覧表示 |
| `git branch -v` | 各ブランチの最新コミットを表示 |

### 作成と切り替え：`git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| コマンド | 操作 |
| --- | --- |
| `git checkout -b feature-branch` | 新しいブランチを作成して切り替え |
| `git switch -c feature-branch` | 新しいブランチを作成して切り替え（新しい構文） |
| `git checkout main` | 既存のブランチに切り替え |
| `git switch main` | 既存のブランチに切り替え（新しい構文） |

:::quiz git-branch-1
`git checkout -b feature-branch` は何を行いますか？

- [ ] feature-branch を削除する
- [x] feature-branch という名前の新しいブランチを作成し、それに切り替える
- [ ] feature-branch を現在のブランチにマージする
- [ ] feature-branch のコミット履歴を表示する

`-b` フラグは新しいブランチを作成し、`checkout` はそれに切り替えます。このコマンドは両方の操作を結合します：ブランチを作成し、直ちにそれに切り替えます。
:::

### ブランチのマージ：`git merge`

| コマンド | 操作 |
| --- | --- |
| `git merge feature-branch` | feature-branch を現在のブランチにマージ |
| `git merge --no-ff feature-branch` | フォースマージコミット |
| `git merge --squash feature-branch` | マージ前にコミットをスクワッシュする |

### ブランチの削除：`git branch -d`

| コマンド | 操作 |
| --- | --- |
| `git branch -d feature-branch` | マージ済みのブランチを削除 |
| `git branch -D feature-branch` | マージされていないブランチを強制削除 |
| `git push origin --delete feature-branch` | リモートブランチを削除 |

## リモートリポジトリ操作

### 更新のフェッチ：`git fetch`

<!-- quick: git fetch origin -->

| コマンド | 操作 |
| --- | --- |
| `git fetch` | デフォルトのリモートからフェッチ |
| `git fetch origin` | 特定のリモートからフェッチ |
| `git fetch --all` | すべてのリモートからフェッチ |
| `git fetch origin main` | 特定のブランチをフェッチ |

### 変更のプル：`git pull`

| コマンド | 操作 |
| --- | --- |
| `git pull` | トラッキングブランチからプル |
| `git pull origin main` | 特定のリモートブランチからプル |
| `git pull --rebase` | マージではなくリベースでプル |
| `git pull --ff-only` | マージコミットなしでファストフォワードのみ |

:::quiz git-pull-1
`git fetch` と `git pull` の違いは何ですか？

- [ ] 違いはありません。同じことを行います
- [ ] git fetch は変更をプッシュし、git pull は変更をダウンロードします
- [x] git fetch はマージせずに変更をダウンロードし、git pull は変更をダウンロードしてマージします
- [ ] git fetch はローカルリポジトリで機能し、git pull はリモートリポジトリで機能します

`git fetch` はリモートリポジトリから変更をダウンロードしますが、現在のブランチにはマージしません。`git pull` は両方の操作を実行します：変更をフェッチし、次に現在のブランチにマージします。
:::

### 変更のプッシュ：`git push`

| コマンド | 操作 |
| --- | --- |
| `git push` | トラッキングブランチにプッシュ |
| `git push origin main` | 特定のリモートブランチにプッシュ |
| `git push -u origin feature` | プッシュしてアップストリームのトラッキングを設定 |
| `git push --force-with-lease` | 安全なフォースプッシュ |

:::quiz git-push-1
`git push -u origin feature` は何を行いますか？

- [ ] リモートから feature ブランチを削除する
- [ ] feature ブランチから変更をプルする
- [ ] feature ブランチを main にマージする
- [x] feature ブランチを origin にプッシュし、トラッキングを設定する

`-u` フラグ（または `--set-upstream`）は、ブランチをリモートリポジトリにプッシュし、トラッキングを設定するため、将来の `git push` および `git pull` コマンドは使用するリモートブランチを認識します。
:::

### リモートブランチの追跡：`git branch --track`

| コマンド | 操作 |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | トラッキングを設定 |
| `git checkout -b local-branch origin/remote-branch` | リモートブランチを追跡 |

## スタッシュと一時ストレージ

### 変更のスタッシュ：`git stash`

| コマンド | 操作 |
| --- | --- |
| `git stash` | 現在の変更をスタッシュ |
| `git stash save "Work in progress on feature X"` | メッセージ付きでスタッシュ |
| `git stash -u` | 未追跡ファイルを含める |
| `git stash --keep-index` | ステージされていない変更のみをスタッシュ |

### スタッシュの一覧表示：`git stash list`

<!-- quick: git stash list -->

| コマンド | 操作 |
| --- | --- |
| `git stash list` | すべてのスタッシュを表示 |
| `git stash show` | 最新のスタッシュの変更を表示 |
| `git stash show stash@{1}` | 特定のスタッシュの変更を表示 |

### スタッシュの適用：`git stash apply`

| コマンド | 操作 |
| --- | --- |
| `git stash apply` | 最新のスタッシュを適用 |
| `git stash apply stash@{1}` | 特定のスタッシュを適用 |
| `git stash pop` | 適用後に最新のスタッシュを削除 |
| `git stash drop` | 最新のスタッシュを削除 |
| `git stash branch new-branch stash@{1}` | スタッシュからブランチを作成 |
| `git stash clear` | すべてのスタッシュを削除 |

:::quiz git-stash-1
`git stash apply` と `git stash pop` の違いは何ですか？

- [ ] git stash apply はスタッシュを削除し、git stash pop は保持します
- [x] git stash apply はスタッシュを保持し、git stash pop は適用後に削除します
- [ ] git stash apply はリモートリポジトリで機能し、git stash pop はローカルで機能します
- [ ] 違いはありません。同じことを行います

`git stash apply` はスタッシュされた変更を復元しますが、スタッシュリストにはスタッシュを残します。`git stash pop` はスタッシュを適用し、その後スタッシュリストから削除します。これはスタッシュが不要になった場合に便利です。
:::

## 履歴とログの分析

### コミット履歴の表示：`git log`

| コマンド | 操作 |
| --- | --- |
| `git log --oneline --graph --all` | 分岐の履歴を視覚化 |
| `git log --author="John Doe"` | 特定の作成者によるコミット |
| `git log --since="2 weeks ago"` | 最近のコミット |
| `git log --grep="bug fix"` | コミットメッセージの検索 |

### 責務の追跡：`git blame`

| コマンド | 操作 |
| --- | --- |
| `git blame file.txt` | 行ごとの作成者を表示 |
| `git blame -L 10,20 file.txt` | 特定の行範囲を責務追跡 |
| `git annotate file.txt` | blame の代替 |

### リポジトリの検索：`git grep`

| コマンド | 操作 |
| --- | --- |
| `git grep "function"` | トラッキングされているファイル内のテキストを検索 |
| `git grep -n "TODO"` | 行番号付きで検索 |
| `git grep --cached "bug"` | ステージングされたファイル内を検索 |

### コミット詳細の表示：`git show`

| コマンド | 操作 |
| --- | --- |
| `git show` | 最新のコミットの詳細を表示 |
| `git show HEAD~1` | 前回のコミットを表示 |
| `git show abc123` | ハッシュで特定のコミットを表示 |
| `git show --stat` | 統計情報とともにコミットを表示 |

## 変更の取り消しと履歴の編集

### コミットの取り消し：`git revert`

| コマンド | 操作 |
| --- | --- |
| `git revert HEAD` | 最新のコミットを取り消す |
| `git revert abc123` | 特定のコミットを取り消す |
| `git revert HEAD~3..HEAD` | コミット範囲を取り消す |
| `git revert --no-commit abc123` | 自動コミットなしで取り消す |

### 履歴のリセット：`git reset`

| コマンド | 操作 |
| --- | --- |
| `git reset --soft HEAD~1` | コミットを取り消し、変更はステージングされたままにする |
| `git reset --mixed HEAD~1` | コミットとステージングを取り消す |
| `git reset --hard HEAD~1` | コミット、ステージング、作業ディレクトリを取り消す |

### 対話型リベース：`git rebase -i`

| コマンド | 操作 |
| --- | --- |
| `git rebase -i HEAD~3` | 最後の 3 つのコミットを対話的にリベース |
| `git rebase -i main` | 現在のブランチを main にリベース |
| `git rebase --continue` | 競合解決後に続行 |
| `git rebase --abort` | リベース操作を中止 |

### チェリーピック：`git cherry-pick`

| コマンド | 操作 |
| --- | --- |
| `git cherry-pick abc123` | 特定のコミットを現在のブランチに適用 |
| `git cherry-pick abc123..def456` | コミット範囲を適用 |
| `git cherry-pick -n abc123` | コミットせずにチェリーピック |

## 競合の解決

### マージの競合：解決プロセス

| コマンド | 操作 |
| --- | --- |
| `git status` | 競合しているファイルを確認 |
| `git add resolved-file.txt` | 競合を解決済みとしてマーク |
| `git commit` | マージを完了 |
| `git merge --abort` | マージを中止し、以前の状態に戻す |

### マージツール：`git mergetool`

| コマンド | 操作 |
| --- | --- |
| `git mergetool` | デフォルトのマージツールを起動 |
| `git config --global merge.tool vimdiff` | デフォルトのマージツールを設定 |
| `git mergetool --tool=meld` | このマージに特定ツールを使用 |

### 競合マーカー: フォーマットの理解

ファイル内の Git の競合マーカーの形式を解釈します。

```text
<<<<<<< HEAD
現在のブランチの内容
=======
取り込み中のブランチの内容
>>>>>>> feature-branch
```

ファイルを編集して解決した後：

```bash
git add conflicted-file.txt
git commit
```

### Diff ツール：`git difftool`

| コマンド | 操作 |
| --- | --- |
| `git difftool` | 変更のために diff ツールを起動 |
| `git config --global diff.tool vimdiff` | デフォルトの diff ツールを設定 |

## タグ付けとリリース

### タグの作成：`git tag`

| コマンド | 操作 |
| --- | --- |
| `git tag v1.0` | 軽量タグの作成 |
| `git tag -a v1.0 -m "Version 1.0 release"` | アノテーション付きタグの作成 |
| `git tag -a v1.0 abc123` | 特定のコミットにタグ付け |
| `git tag -s v1.0` | サイン付きタグの作成 |

### タグの一覧表示と表示：`git tag -l`

| コマンド | 操作 |
| --- | --- |
| `git tag` | すべてのタグを一覧表示 |
| `git tag -l "v1.*"` | パターンに一致するタグを一覧表示 |
| `git show v1.0` | タグの詳細を表示 |

### タグのプッシュ：`git push --tags`

| コマンド | 操作 |
| --- | --- |
| `git push origin v1.0` | 特定のタグをプッシュ |
| `git push --tags` | すべてのタグをプッシュ |
| `git push origin --tags` | 特定のリモートにすべてのタグをプッシュ |

### タグの削除：`git tag -d`

| コマンド | 操作 |
| --- | --- |
| `git tag -d v1.0` | ローカルタグを削除 |
| `git push origin --delete tag v1.0` | リモートタグを削除 |
| `git push origin :refs/tags/v1.0` | 代替の削除構文 |

## Git の設定とエイリアス

### 設定の表示：`git config --list`

| コマンド | 操作 |
| --- | --- |
| `git config --list` | すべての設定を表示 |
| `git config --global --list` | グローバル設定のみを表示 |
| `git config --local --list` | リポジトリ固有の設定を表示 |
| `git config user.name` | 特定の設定を表示 |

### エイリアスの作成：`git config alias`

| コマンド | 操作 |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### 高度なエイリアス：複雑なコマンド

| コマンド | 操作 |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### エディタの設定：`git config core.editor`

| コマンド | 操作 |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## パフォーマンスと最適化

### リポジトリのメンテナンス：`git gc`

| コマンド | 操作 |
| --- | --- |
| `git gc` | 標準のガベージコレクション |
| `git gc --aggressive` | より徹底的な最適化 |
| `git gc --auto` | 必要な場合にのみ実行 |
| `git fsck` | リポジトリの整合性をチェック |

### 大容量ファイル処理：`git lfs`

| コマンド | 操作 |
| --- | --- |
| `git lfs install` | リポジトリで LFS をインストール |
| `git lfs track "*.pdf"` | PDF ファイルを LFS で追跡 |
| `git lfs ls-files` | LFS によって追跡されているファイルを一覧表示 |
| `git lfs migrate import --include="*.zip"` | 既存のファイルを移行 |

### シャロークローン：リポジトリサイズの削減

| コマンド | 操作 |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | 最新のコミットのみ |
| `git clone --depth 10 repo.git` | 最後の 10 件のコミット |
| `git fetch --unshallow` | シャローをフルクローンに変換 |

### スパースチェックアウト：サブディレクトリの操作

大規模なリポジトリの特定の部分のみをチェックアウトします。

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# スパースチェックアウトを適用
git read-tree -m -u HEAD
```

## Git のインストールとセットアップ

### パッケージマネージャ：`apt`, `yum`, `brew`

| コマンド | 操作 |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS (Homebrew) |
| `winget install Git.Git` | Windows (winget) |

### ダウンロードとインストール：公式インストーラ

| コマンド | 操作 |
| --- | --- |
| `git --version` | インストールを確認 |
| `which git` | Git 実行可能ファイルのパスを表示 |

[git-scm.com](https://git-scm.com/downloads) からダウンロード

### 初回セットアップ：ユーザー設定

| コマンド | 操作 |
| --- | --- |
| `git config --global user.name "Your Full Name"` | コミットの名前 |
| `git config --global user.email "your.email@example.com"` | コミットのメールアドレス |
| `git config --global init.defaultBranch main` | 既定のブランチ |
| `git config --global pull.rebase false` | マージ動作を設定 |

## Git ワークフローとベストプラクティス

### 機能ブランチワークフロー

| コマンド | 操作 |
| --- | --- |
| `git checkout main` | main ブランチから開始 |
| `git pull origin main` | 最新の変更を取得 |
| `git checkout -b feature/user-auth` | 機能ブランチを作成 |
| `git push -u origin feature/user-auth` | 機能ブランチをプッシュ |

### Git Flow: 構造化されたブランチモデル

| コマンド | 操作 |
| --- | --- |
| `git flow init` | Git Flow を初期化 |
| `git flow feature start new-feature` | 機能の開始 |
| `git flow feature finish new-feature` | 機能の終了 |
| `git flow release start 1.0.0` | リリースブランチの開始 |

### コミットメッセージの規約

| コマンド | 操作 |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### アトミックコミット：ベストプラクティス

| コマンド | 操作 |
| --- | --- |
| `git add -p` | 対話的に変更をステージング |
| `git commit -m "Add validation to email field"` | 特定の変更 |

```bash
# 避けるべき: git commit -m "Fix stuff" # 曖昧すぎる
# 良い例:  git commit -m "Fix email validation regex pattern"
```

## トラブルシューティングとリカバリ

### Reflog: 回復ツール

| コマンド | 操作 |
| --- | --- |
| `git reflog` | 参照ログを表示 |
| `git reflog show HEAD` | HEAD の移動を表示 |
| `git checkout abc123` | 失われたコミットを回復 |
| `git branch recovery-branch abc123` | 失われたコミットからブランチを作成 |

### 破損したリポジトリ：修復

| コマンド | 操作 |
| --- | --- |
| `git fsck --full` | リポジトリの整合性をチェック |
| `git fsck --unreachable` | 到達不能なオブジェクトを確認 |
| `git ls-files --stage` | インデックスを確認 |

### 認証の問題

| コマンド | 操作 |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | HTTPS のリモート URL を設定 |
| `ssh-add ~/.ssh/id_rsa` | SSH キーをエージェントに追加 |
| `git config --global credential.helper manager-core` | Windows の資格情報マネージャー |

### パフォーマンスの問題：デバッグ

| コマンド | 操作 |
| --- | --- |
| `git count-objects -vH` | リポジトリサイズを表示 |
| `git log --oneline \| wc -l` | 合計コミット数をカウント |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | ブランチ数をカウント |

## 関連リンク

- [Linux コマンドチートシート](https://linux-commands.labex.io/ja)
- [Shell チートシート](./shell.md)
- [DevOps チートシート](./devops.md)
- [Docker チートシート](./docker.md)
- [Kubernetes チートシート](./kubernetes.md)
- [Ansible チートシート](./ansible.md)
- [Python チートシート](https://labex.io/pythoncheatsheet/ja)
- [JavaScript チートシート](./javascript.md)
- [Markdown チートシート](./markdown.md)
- [Claude Code チートシート](./claude-code.md)
