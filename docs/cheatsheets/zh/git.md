---
reference: commands
title: 'Git 命令速查表 | LabEx'
description: '提交前检查哪些文件有改动、比较差异，或查看最近 10 次提交。取消暂存时，工作区里的修改会保留。'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Git 命令速查表

> [通过动手实验练习 Git 命令](https://labex.io/zh/learn/git)
>
> 将此 Git 命令速查表作为日常版本控制任务的快速参考。内容涵盖仓库初始化、暂存、提交、分支、合并、变基、远程仓库、stash、历史查看、撤销命令和 GitHub 协作工作流。

## 仓库设置与配置

### 初始化仓库：`git init`

| 命令 | 操作 |
| --- | --- |
| `git init` | 初始化新仓库 |
| `git init project-name` | 在新目录中初始化 |
| `git init --bare` | 初始化裸仓库（无工作目录） |
| `git init --template=path` | 使用自定义模板目录 |

### 克隆仓库：`git clone`

| 命令 | 操作 |
| --- | --- |
| `git clone https://github.com/user/repo.git` | 通过 HTTPS 克隆 |
| `git clone git@github.com:user/repo.git` | 通过 SSH 克隆 |
| `git clone repo.git local-name` | 使用自定义名称克隆 |
| `git clone --depth 1 repo.git` | 浅克隆（仅最新提交） |

### 全局配置：`git config`

| 命令 | 操作 |
| --- | --- |
| `git config --global user.name "Your Name"` | 提交者姓名 |
| `git config --global user.email "your.email@example.com"` | 提交者邮箱 |
| `git config --global init.defaultBranch main` | 默认分支 |
| `git config --list` | 查看所有配置设置 |

### 本地配置：`git config --local`

| 命令 | 操作 |
| --- | --- |
| `git config user.name "Project Name"` | 仅为当前仓库设置 |
| `git config user.email "project@example.com"` | 项目特定的电子邮件 |

### 远程管理：`git remote`

| 命令 | 操作 |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | 添加远程仓库 |
| `git remote -v` | 列出所有远程仓库及其 URL |
| `git remote show origin` | 显示远程仓库的详细信息 |
| `git remote rename origin upstream` | 重命名远程仓库 |
| `git remote remove upstream` | 移除远程仓库 |

### 凭证存储：`git config credential`

| 命令 | 操作 |
| --- | --- |
| `git config --global credential.helper cache` | 缓存 15 分钟 |
| `git config --global credential.helper store` | 以明文保存 |
| `git config --global credential.helper 'cache --timeout=3600'` | 缓存 1 小时 |

## 仓库信息与状态

### 检查状态：`git status`

<!-- quick[查看工作区状态]: git status -sb -->

| 命令 | 操作 |
| --- | --- |
| `git status` | 完整状态信息 |
| `git status -s` | 简短状态格式 |
| `git status --porcelain` | 机器可读格式 |
| `git status --ignored` | 也显示被忽略的文件 |

### 查看差异：`git diff`

<!-- quick[查看未暂存的改动]: git diff -->

| 命令 | 操作 |
| --- | --- |
| `git diff` | 工作目录与暂存区的更改 |
| `git diff --staged` | 暂存区与上一次提交的更改 |
| `git diff HEAD` | 所有未提交的更改 |
| `git diff file.txt` | 特定文件的更改 |

### 查看历史：`git log`

<!-- quick[最近 10 次提交]: git log --oneline -10 -->

| 命令 | 操作 |
| --- | --- |
| `git log` | 完整的提交历史 |
| `git log --oneline` | 简洁的单行格式 |
| `git log -5` | 显示最后 5 次提交 |
| `git log --graph --all` | 可视化分支图 |

## 暂存与提交更改

### 暂存文件：`git add`

| 命令 | 操作 |
| --- | --- |
| `git add file.txt` | 暂存特定文件 |
| `git add .` | 暂存当前目录中的所有更改 |
| `git add -A` | 暂存所有更改（包括删除） |
| `git add *.js` | 暂存所有 JavaScript 文件 |
| `git add -p` | 交互式暂存（补丁模式） |

### 提交更改：`git commit`

| 命令 | 操作 |
| --- | --- |
| `git commit -m "Add user authentication"` | 带消息提交 |
| `git commit -a -m "Update docs"` | 暂存并提交修改过的文件 |
| `git commit --amend` | 修改上一次提交 |
| `git commit --no-edit --amend` | 不修改消息地修改 |

:::quiz git-commit-1
`git commit -m "message"` 的作用是什么？

- [x] 使用指定的消息创建一个新提交
- [ ] 暂存工作目录中的所有更改
- [ ] 将更改推送到远程仓库
- [ ] 创建一个新分支

`git commit -m` 命令会创建一个包含暂存更改的新提交，并使用提供的消息将其保存到仓库历史记录中。它不会推送到远程或创建分支。
:::

### 取消暂存文件：`git reset`

<!-- quick[取消暂存文件]: git restore --staged README.md -->

| 命令 | 操作 |
| --- | --- |
| `git reset file.txt` | 取消暂存特定文件 |
| `git reset` | 取消暂存所有文件 |
| `git reset --soft HEAD~1` | 撤销上一次提交，保留更改在暂存区 |
| `git reset --hard HEAD~1` | 撤销上一次提交，丢弃更改 |

### 丢弃更改：`git checkout` / `git restore`

| 命令 | 操作 |
| --- | --- |
| `git checkout -- file.txt` | 丢弃文件中的更改（旧语法） |
| `git restore file.txt` | 丢弃文件中的更改（新语法） |
| `git restore --staged file.txt` | 取消暂存文件（新语法） |
| `git checkout .` | 丢弃所有未提交的更改 |

## 分支操作

### 列出分支：`git branch`

<!-- quick[本地和远程分支]: git branch -a -->

| 命令 | 操作 |
| --- | --- |
| `git branch` | 列出本地分支 |
| `git branch -a` | 列出所有分支（本地和远程） |
| `git branch -r` | 仅列出远程分支 |
| `git branch -v` | 显示每个分支上的最后一次提交 |

### 创建与切换：`git checkout` / `git switch`

<!-- quick[创建并切换分支]: git switch -c feature/login -->

| 命令 | 操作 |
| --- | --- |
| `git checkout -b feature-branch` | 创建并切换到新分支 |
| `git switch -c feature-branch` | 创建并切换（新语法） |
| `git checkout main` | 切换到现有分支 |
| `git switch main` | 切换到现有分支（新语法） |

:::quiz git-branch-1
`git checkout -b feature-branch` 的作用是什么？

- [ ] 删除名为 feature-branch 的分支
- [x] 创建一个名为 feature-branch 的新分支并切换到它
- [ ] 将 feature-branch 合并到当前分支
- [ ] 显示 feature-branch 的提交历史

`-b` 标志创建新分支，`checkout` 切换到它。此命令结合了两个操作：创建分支并立即切换到它。
:::

### 合并分支：`git merge`

| 命令 | 操作 |
| --- | --- |
| `git merge feature-branch` | 将 feature-branch 合并到当前分支 |
| `git merge --no-ff feature-branch` | 强制合并提交 |
| `git merge --squash feature-branch` | 在合并前压缩提交 |

### 删除分支：`git branch -d`

| 命令 | 操作 |
| --- | --- |
| `git branch -d feature-branch` | 删除已合并的分支 |
| `git branch -D feature-branch` | 强制删除未合并的分支 |
| `git push origin --delete feature-branch` | 删除远程分支 |

## 远程仓库操作

### 获取更新：`git fetch`

<!-- quick[从 origin 获取更新]: git fetch origin -->

| 命令 | 操作 |
| --- | --- |
| `git fetch` | 从默认远程仓库获取 |
| `git fetch origin` | 从特定远程仓库获取 |
| `git fetch --all` | 从所有远程仓库获取 |
| `git fetch origin main` | 获取特定分支 |

### 拉取更改：`git pull`

| 命令 | 操作 |
| --- | --- |
| `git pull` | 从跟踪分支拉取 |
| `git pull origin main` | 从特定远程分支拉取 |
| `git pull --rebase` | 使用 rebase 而不是 merge 拉取 |
| `git pull --ff-only` | 仅快进，不创建合并提交 |

:::quiz git-pull-1
`git fetch` 和 `git pull` 有什么区别？

- [ ] 它们之间没有区别；它们做同样的事情
- [ ] git fetch 推送更改，git pull 下载更改
- [x] git fetch 下载更改但不合并，git pull 下载并合并更改
- [ ] git fetch 用于本地仓库，git pull 用于远程仓库

`git fetch` 从远程仓库下载更改，但不会合并到你当前的分支中。`git pull` 执行两个操作：它获取更改，然后将它们合并到你当前的分支中。
:::

### 推送更改：`git push`

| 命令 | 操作 |
| --- | --- |
| `git push` | 推送到跟踪分支 |
| `git push origin main` | 推送到特定远程分支 |
| `git push -u origin feature` | 推送并设置上游跟踪 |
| `git push --force-with-lease` | 安全地强制推送 |

:::quiz git-push-1
`git push -u origin feature` 的作用是什么？

- [ ] 从远程删除 feature 分支
- [ ] 从 feature 分支拉取更改
- [ ] 将 feature 分支合并到 main
- [x] 将 feature 分支推送到 origin 并设置跟踪

`-u` 标志（或 `--set-upstream`）会将分支推送到远程仓库，并设置跟踪，以便将来执行 `git push` 和 `git pull` 命令时知道应使用哪个远程分支。
:::

### 跟踪远程分支：`git branch --track`

| 命令 | 操作 |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | 设置跟踪 |
| `git checkout -b local-branch origin/remote-branch` | 跟踪远程分支 |

## 暂存与临时存储

### 暂存更改：`git stash`

| 命令 | 操作 |
| --- | --- |
| `git stash` | 暂存当前更改 |
| `git stash save "Work in progress on feature X"` | 带消息暂存 |
| `git stash -u` | 包含未跟踪的文件 |
| `git stash --keep-index` | 仅暂存未暂存的更改 |

### 列出暂存：`git stash list`

<!-- quick[查看 stash 列表]: git stash list -->

| 命令 | 操作 |
| --- | --- |
| `git stash list` | 显示所有暂存项 |
| `git stash show` | 显示最新暂存项的更改 |
| `git stash show stash@{1}` | 显示特定暂存项的更改 |

### 应用暂存：`git stash apply`

| 命令 | 操作 |
| --- | --- |
| `git stash apply` | 应用最新暂存项 |
| `git stash apply stash@{1}` | 应用特定暂存项 |
| `git stash pop` | 应用最新暂存项并移除它 |
| `git stash drop` | 删除最新暂存项 |
| `git stash branch new-branch stash@{1}` | 从暂存项创建分支 |
| `git stash clear` | 删除所有暂存项 |

:::quiz git-stash-1
`git stash apply` 和 `git stash pop` 有什么区别？

- [ ] git stash apply 会移除暂存项，git stash pop 会保留它
- [x] git stash apply 保留暂存项，git stash pop 在应用后将其移除
- [ ] git stash apply 用于远程仓库，git stash pop 用于本地
- [ ] 它们之间没有区别；它们做同样的事情

`git stash apply` 恢复暂存的更改，但会保留暂存项在列表中。`git stash pop` 应用暂存项，然后将其从暂存列表中删除，这在你不再需要该暂存项时很有用。
:::

## 历史与日志分析

### 查看提交历史：`git log`

| 命令 | 操作 |
| --- | --- |
| `git log --oneline --graph --all` | 可视化分支历史 |
| `git log --author="John Doe"` | 特定作者的提交 |
| `git log --since="2 weeks ago"` | 近期提交 |
| `git log --grep="bug fix"` | 搜索提交消息 |

### 追溯与注释：`git blame`

| 命令 | 操作 |
| --- | --- |
| `git blame file.txt` | 显示逐行作者信息 |
| `git blame -L 10,20 file.txt` | 追溯特定行 |
| `git annotate file.txt` | blame 的替代方法 |

### 搜索仓库：`git grep`

| 命令 | 操作 |
| --- | --- |
| `git grep "function"` | 搜索跟踪文件中的文本 |
| `git grep -n "TODO"` | 带行号搜索 |
| `git grep --cached "bug"` | 搜索暂存中的文件 |

### 显示提交详情：`git show`

| 命令 | 操作 |
| --- | --- |
| `git show` | 显示最新提交详情 |
| `git show HEAD~1` | 显示前一次提交 |
| `git show abc123` | 显示特定哈希的提交 |
| `git show --stat` | 显示带文件统计信息的提交 |

## 撤销更改与历史编辑

### 撤销提交：`git revert`

| 命令 | 操作 |
| --- | --- |
| `git revert HEAD` | 撤销最新提交 |
| `git revert abc123` | 撤销特定提交 |
| `git revert HEAD~3..HEAD` | 撤销提交范围 |
| `git revert --no-commit abc123` | 撤销但不自动提交 |

### 重置历史：`git reset`

| 命令 | 操作 |
| --- | --- |
| `git reset --soft HEAD~1` | 撤销提交，保留更改在暂存区 |
| `git reset --mixed HEAD~1` | 撤销提交和暂存 |
| `git reset --hard HEAD~1` | 撤销提交、暂存和工作目录 |

### 交互式 Rebase: `git rebase -i`

| 命令 | 操作 |
| --- | --- |
| `git rebase -i HEAD~3` | 交互式 rebase 最后 3 次提交 |
| `git rebase -i main` | 将当前分支 rebase 到 main |
| `git rebase --continue` | 解决冲突后继续 |
| `git rebase --abort` | 取消 rebase 操作 |

### 挑选提交：`git cherry-pick`

| 命令 | 操作 |
| --- | --- |
| `git cherry-pick abc123` | 将特定提交应用到当前分支 |
| `git cherry-pick abc123..def456` | 应用提交范围 |
| `git cherry-pick -n abc123` | 不提交地 cherry-pick |

## 冲突解决

### 合并冲突：解决流程

| 命令 | 操作 |
| --- | --- |
| `git status` | 检查冲突文件 |
| `git add resolved-file.txt` | 标记冲突已解决 |
| `git commit` | 完成合并 |
| `git merge --abort` | 取消合并并返回到先前状态 |

### 合并工具：`git mergetool`

| 命令 | 操作 |
| --- | --- |
| `git mergetool` | 启动默认合并工具 |
| `git config --global merge.tool vimdiff` | 设置默认合并工具 |
| `git mergetool --tool=meld` | 本次合并使用特定工具 |

### 冲突标记：理解格式

解释 Git 文件中的冲突标记。

```text
<<<<<<< HEAD
当前分支内容
=======
传入分支内容
>>>>>>> feature-branch
```

解决冲突并编辑文件后：

```bash
git add conflicted-file.txt
git commit
```

### Diff 工具：`git difftool`

| 命令 | 操作 |
| --- | --- |
| `git difftool` | 启动 diff 工具查看更改 |
| `git config --global diff.tool vimdiff` | 设置默认 diff 工具 |

## 标记与发布

### 创建标签：`git tag`

| 命令 | 操作 |
| --- | --- |
| `git tag v1.0` | 创建轻量级标签 |
| `git tag -a v1.0 -m "Version 1.0 release"` | 创建带注释的标签 |
| `git tag -a v1.0 abc123` | 标记特定提交 |
| `git tag -s v1.0` | 创建签名标签 |

### 列出和显示标签：`git tag -l`

| 命令 | 操作 |
| --- | --- |
| `git tag` | 列出所有标签 |
| `git tag -l "v1.*"` | 列出匹配模式的标签 |
| `git show v1.0` | 显示标签详情 |

### 推送标签：`git push --tags`

| 命令 | 操作 |
| --- | --- |
| `git push origin v1.0` | 推送特定标签 |
| `git push --tags` | 推送所有标签 |
| `git push origin --tags` | 将所有标签推送到特定远程 |

### 删除标签：`git tag -d`

| 命令 | 操作 |
| --- | --- |
| `git tag -d v1.0` | 删除本地标签 |
| `git push origin --delete tag v1.0` | 删除远程标签 |
| `git push origin :refs/tags/v1.0` | 替代删除语法 |

## Git 配置与别名

### 查看配置：`git config --list`

| 命令 | 操作 |
| --- | --- |
| `git config --list` | 显示所有配置设置 |
| `git config --global --list` | 仅显示全局设置 |
| `git config --local --list` | 仅显示特定于仓库的设置 |
| `git config user.name` | 显示特定设置 |

### 创建别名：`git config alias`

| 命令 | 操作 |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### 高级别名：复杂命令

| 命令 | 操作 |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### 编辑器配置：`git config core.editor`

| 命令 | 操作 |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## 性能与优化

### 仓库维护：`git gc`

| 命令 | 操作 |
| --- | --- |
| `git gc` | 标准垃圾回收 |
| `git gc --aggressive` | 更彻底的优化 |
| `git gc --auto` | 仅在需要时运行 |
| `git fsck` | 检查仓库完整性 |

### 大文件处理：`git lfs`

| 命令 | 操作 |
| --- | --- |
| `git lfs install` | 在仓库中安装 LFS |
| `git lfs track "*.pdf"` | 使用 LFS 跟踪 PDF 文件 |
| `git lfs ls-files` | 列出 LFS 跟踪的文件 |
| `git lfs migrate import --include="*.zip"` | 迁移现有文件 |

### 浅克隆：减小仓库大小

| 命令 | 操作 |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | 仅最新提交 |
| `git clone --depth 10 repo.git` | 最后 10 次提交 |
| `git fetch --unshallow` | 将浅层克隆转换为完整克隆 |

### 稀疏检出：处理子目录

仅检出大型仓库的特定部分。

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# 应用稀疏检出
git read-tree -m -u HEAD
```

## Git 安装与设置

### 包管理器：`apt`, `yum`, `brew`

| 命令 | 操作 |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS with Homebrew |
| `winget install Git.Git` | Windows with winget |

### 下载与安装：官方安装程序

| 命令 | 操作 |
| --- | --- |
| `git --version` | 验证安装 |
| `which git` | 显示 Git 可执行文件路径 |

从 [git-scm.com](https://git-scm.com/downloads) 下载

### 首次设置：用户配置

| 命令 | 操作 |
| --- | --- |
| `git config --global user.name "Your Full Name"` | 提交者姓名 |
| `git config --global user.email "your.email@example.com"` | 提交者邮箱 |
| `git config --global init.defaultBranch main` | 默认分支 |
| `git config --global pull.rebase false` | 设置合并行为 |

## Git 工作流程与最佳实践

### 功能分支工作流

| 命令 | 操作 |
| --- | --- |
| `git checkout main` | 从 main 分支开始 |
| `git pull origin main` | 获取最新更改 |
| `git checkout -b feature/user-auth` | 创建功能分支 |
| `git push -u origin feature/user-auth` | 推送功能分支 |

### Git Flow: 结构化分支模型

| 命令 | 操作 |
| --- | --- |
| `git flow init` | 初始化 Git Flow |
| `git flow feature start new-feature` | 开始功能 |
| `git flow feature finish new-feature` | 完成功能 |
| `git flow release start 1.0.0` | 开始发布分支 |

### 提交消息约定

| 命令 | 操作 |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### 原子提交：最佳实践

| 命令 | 操作 |
| --- | --- |
| `git add -p` | 交互式暂存更改 |
| `git commit -m "Add validation to email field"` | 特定更改 |

```bash
# 避免: git commit -m "Fix stuff" # 太模糊
# 好的:  git commit -m "Fix email validation regex pattern"
```

## 故障排除与恢复

### Reflog: 恢复工具

| 命令 | 操作 |
| --- | --- |
| `git reflog` | 显示引用日志 |
| `git reflog show HEAD` | 显示 HEAD 的移动记录 |
| `git checkout abc123` | 恢复丢失的提交 |
| `git branch recovery-branch abc123` | 从丢失的提交创建分支 |

### 仓库损坏：修复

| 命令 | 操作 |
| --- | --- |
| `git fsck --full` | 检查仓库完整性 |
| `git fsck --unreachable` | 检查无法访问的对象 |
| `git ls-files --stage` | 检查暂存区条目 |

### 身份验证问题

| 命令 | 操作 |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | 设置 HTTPS 远程地址 |
| `ssh-add ~/.ssh/id_rsa` | 将 SSH 密钥添加到代理 |
| `git config --global credential.helper manager-core` | Windows 凭证管理器 |

### 性能问题：调试

| 命令 | 操作 |
| --- | --- |
| `git count-objects -vH` | 显示仓库大小 |
| `git log --oneline \| wc -l` | 计算总提交数 |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | 计算分支数 |

## 相关链接

- [Linux 命令速查表](https://linux-commands.labex.io/zh)
- [Shell 速查表](./shell.md)
- [DevOps 速查表](./devops.md)
- [Docker 速查表](./docker.md)
- [Kubernetes 速查表](./kubernetes.md)
- [Ansible 速查表](./ansible.md)
- [Python 速查表](https://labex.io/pythoncheatsheet/zh)
- [JavaScript 速查表](./javascript.md)
- [Markdown 速查表](./markdown.md)
- [Claude Code 速查表](./claude-code.md)
