---
reference: commands
title: 'Git Commands Cheat Sheet | LabEx'
description: 'Check what changed before a commit, compare branches, inspect recent history and undo a staged change without losing your edits.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Git Commands Cheat Sheet

> [Practice Git Commands with Hands-On Labs](https://labex.io/learn/git)
>
> Use this Git commands cheat sheet as a quick reference for everyday version control tasks. It covers repository setup, staging, commits, branches, merges, rebases, remotes, stashes, history inspection, undo commands, and GitHub collaboration workflows.

## Repository Setup & Configuration

### Initialize Repository: `git init`

| Command | Task |
| --- | --- |
| `git init` | Initialize here |
| `git init project-name` | Create a project directory |
| `git init --bare` | Initialize bare repository (no working directory) |
| `git init --template=path` | Use custom template directory |

### Clone Repository: `git clone`

| Command | Task |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clone via HTTPS |
| `git clone git@github.com:user/repo.git` | Clone via SSH |
| `git clone repo.git local-name` | Clone with custom name |
| `git clone --depth 1 repo.git` | Shallow clone (latest commit only) |

### Global Configuration: `git config`

| Command | Task |
| --- | --- |
| `git config --global user.name "Your Name"` | Name on commits |
| `git config --global user.email "your.email@example.com"` | Email on commits |
| `git config --global init.defaultBranch main` | Default branch |
| `git config --list` | View all configuration settings |

### Local Configuration: `git config --local`

| Command | Task |
| --- | --- |
| `git config user.name "Project Name"` | Set for current repo only |
| `git config user.email "project@example.com"` | Project-specific email |

### Remote Management: `git remote`

| Command | Task |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Add remote |
| `git remote -v` | List all remotes with URLs |
| `git remote show origin` | Show detailed remote info |
| `git remote rename origin upstream` | Rename remote |
| `git remote remove upstream` | Remove remote |

### Credential Storage: `git config credential`

| Command | Task |
| --- | --- |
| `git config --global credential.helper cache` | Cache for 15 minutes |
| `git config --global credential.helper store` | Saved in plain text |
| `git config --global credential.helper 'cache --timeout=3600'` | Cache for 1 hour |

## Repository Info & Status

### Check Status: `git status`

<!-- quick[Check changes]: git status -sb -->

| Command | Task |
| --- | --- |
| `git status` | Full status information |
| `git status -s` | Short status format |
| `git status --porcelain` | Machine-readable format |
| `git status --ignored` | Show ignored files too |

### View Differences: `git diff`

<!-- quick[Unstaged changes]: git diff -->

| Command | Task |
| --- | --- |
| `git diff` | Changes in working directory vs staging |
| `git diff --staged` | Changes in staging vs last commit |
| `git diff HEAD` | All uncommitted changes |
| `git diff file.txt` | Changes in specific file |

### View History: `git log`

<!-- quick[Last 10 commits]: git log --oneline -10 -->

| Command | Task |
| --- | --- |
| `git log` | Full commit history |
| `git log --oneline` | Condensed one-line format |
| `git log -5` | Show last 5 commits |
| `git log --graph --all` | Visual branch graph |

## Staging & Committing Changes

### Stage Files: `git add`

| Command | Task |
| --- | --- |
| `git add file.txt` | Stage specific file |
| `git add .` | Stage all changes in current directory |
| `git add -A` | Stage all changes (including deletions) |
| `git add *.js` | Stage all JavaScript files |
| `git add -p` | Interactive staging (patch mode) |

### Commit Changes: `git commit`

| Command | Task |
| --- | --- |
| `git commit -m "Add user authentication"` | Commit with message |
| `git commit -a -m "Update docs"` | Stage and commit modified files |
| `git commit --amend` | Modify the last commit |
| `git commit --no-edit --amend` | Amend without changing message |

:::quiz git-commit-1
What does `git commit -m "message"` do?

- [x] Creates a new commit with the specified message
- [ ] Stages all changes in the working directory
- [ ] Pushes changes to the remote repository
- [ ] Creates a new branch

The `git commit -m` command creates a new commit with staged changes and saves them to the repository history with the provided message. It does not push to remote or create branches.
:::

### Unstage Files: `git reset`

<!-- quick[Unstage a file]: git restore --staged README.md -->

| Command | Task |
| --- | --- |
| `git reset file.txt` | Unstage specific file |
| `git reset` | Unstage all files |
| `git reset --soft HEAD~1` | Undo last commit, keep changes staged |
| `git reset --hard HEAD~1` | Undo last commit, discard changes |

### Discard Changes: `git checkout` / `git restore`

| Command | Task |
| --- | --- |
| `git checkout -- file.txt` | Discard changes in file (old syntax) |
| `git restore file.txt` | Discard changes in file (new syntax) |
| `git restore --staged file.txt` | Unstage file (new syntax) |
| `git checkout .` | Discard unstaged edits to tracked files here |

## Branch Operations

### List Branches: `git branch`

<!-- quick[All branches]: git branch -a -->

| Command | Task |
| --- | --- |
| `git branch` | List local branches |
| `git branch -a` | List all branches (local and remote) |
| `git branch -r` | List only remote branches |
| `git branch -v` | Show last commit on each branch |

### Create & Switch: `git checkout` / `git switch`

<!-- quick[Create and switch branches]: git switch -c feature/login -->

| Command | Task |
| --- | --- |
| `git checkout -b feature-branch` | Create and switch to new branch |
| `git switch -c feature-branch` | Create and switch (new syntax) |
| `git checkout main` | Switch to existing branch |
| `git switch main` | Switch to existing branch (new syntax) |

:::quiz git-branch-1
What does `git checkout -b feature-branch` do?

- [ ] Deletes the feature-branch
- [x] Creates a new branch called feature-branch and switches to it
- [ ] Merges feature-branch into the current branch
- [ ] Shows the commit history of feature-branch

The `-b` flag creates a new branch, and `checkout` switches to it. This command combines both operations: creating the branch and immediately switching to it.
:::

### Merge Branches: `git merge`

| Command | Task |
| --- | --- |
| `git merge feature-branch` | Merge feature-branch into current branch |
| `git merge --no-ff feature-branch` | Force merge commit |
| `git merge --squash feature-branch` | Squash commits before merging |

### Delete Branches: `git branch -d`

| Command | Task |
| --- | --- |
| `git branch -d feature-branch` | Delete merged branch |
| `git branch -D feature-branch` | Force delete unmerged branch |
| `git push origin --delete feature-branch` | Delete remote branch |

## Remote Repository Operations

### Fetch Updates: `git fetch`

<!-- quick[Fetch from origin]: git fetch origin -->

| Command | Task |
| --- | --- |
| `git fetch` | Fetch from default remote |
| `git fetch origin` | Fetch from specific remote |
| `git fetch --all` | Fetch from all remotes |
| `git fetch origin main` | Fetch specific branch |

### Pull Changes: `git pull`

| Command | Task |
| --- | --- |
| `git pull` | Pull from tracking branch |
| `git pull origin main` | Pull from specific remote branch |
| `git pull --rebase` | Pull with rebase instead of merge |
| `git pull --ff-only` | Only fast-forward, no merge commits |

:::quiz git-pull-1
What is the difference between `git fetch` and `git pull`?

- [ ] There is no difference; they do the same thing
- [ ] git fetch pushes changes, git pull downloads changes
- [x] git fetch downloads changes without merging, git pull downloads and merges changes
- [ ] git fetch works with local repos, git pull works with remote repos

`git fetch` downloads changes from the remote repository but does not merge them into your current branch. `git pull` performs both operations: it fetches the changes and then merges them into your current branch.
:::

### Push Changes: `git push`

| Command | Task |
| --- | --- |
| `git push` | Push to tracking branch |
| `git push origin main` | Push to specific remote branch |
| `git push -u origin feature` | Push and set upstream tracking |
| `git push --force-with-lease` | Force push with a remote-tip check |

:::quiz git-push-1
What does `git push -u origin feature` do?

- [ ] Deletes the feature branch from remote
- [ ] Pulls changes from the feature branch
- [ ] Merges the feature branch into main
- [x] Pushes the feature branch to origin and sets up tracking

The `-u` flag (or `--set-upstream`) pushes the branch to the remote repository and sets up tracking, so future `git push` and `git pull` commands know which remote branch to use.
:::

### Track Remote Branches: `git branch --track`

| Command | Task |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Set tracking |
| `git checkout -b local-branch origin/remote-branch` | Track remote branch |

## Stashing & Temporary Storage

### Stash Changes: `git stash`

| Command | Task |
| --- | --- |
| `git stash` | Stash current changes |
| `git stash save "Work in progress on feature X"` | Stash with message |
| `git stash -u` | Include untracked files |
| `git stash --keep-index` | Stash changes, keeping the index intact |

### List Stashes: `git stash list`

<!-- quick[List stashes]: git stash list -->

| Command | Task |
| --- | --- |
| `git stash list` | Show all stashes |
| `git stash show` | Show changes in latest stash |
| `git stash show stash@{1}` | Show changes in specific stash |

### Apply Stashes: `git stash apply`

| Command | Task |
| --- | --- |
| `git stash apply` | Apply latest stash |
| `git stash apply stash@{1}` | Apply specific stash |
| `git stash pop` | Apply and remove latest stash |
| `git stash drop` | Delete latest stash |
| `git stash branch new-branch stash@{1}` | Create branch from stash |
| `git stash clear` | Delete all stashes |

:::quiz git-stash-1
What is the difference between `git stash apply` and `git stash pop`?

- [ ] git stash apply removes the stash, git stash pop keeps it
- [x] git stash apply keeps the stash, git stash pop removes it after applying
- [ ] git stash apply works with remote repos, git stash pop works locally
- [ ] There is no difference; they do the same thing

`git stash apply` restores the stashed changes but keeps the stash in the stash list. `git stash pop` applies the stash and then removes it from the stash list, which is useful when you no longer need the stash.
:::

## History & Log Analysis

### View Commit History: `git log`

| Command | Task |
| --- | --- |
| `git log --oneline --graph --all` | Visual branch history |
| `git log --author="John Doe"` | Commits by specific author |
| `git log --since="2 weeks ago"` | Recent commits |
| `git log --grep="bug fix"` | Search commit messages |

### Blame & Annotation: `git blame`

| Command | Task |
| --- | --- |
| `git blame file.txt` | Show line-by-line authorship |
| `git blame -L 10,20 file.txt` | Blame specific lines |
| `git annotate file.txt` | Alternative to blame |

### Search Repository: `git grep`

| Command | Task |
| --- | --- |
| `git grep "function"` | Search for text in tracked files |
| `git grep -n "TODO"` | Search with line numbers |
| `git grep --cached "bug"` | Search in staged files |

### Show Commit Details: `git show`

| Command | Task |
| --- | --- |
| `git show` | Show latest commit details |
| `git show HEAD~1` | Show previous commit |
| `git show abc123` | Show specific commit by hash |
| `git show --stat` | Show commit with file statistics |

## Undoing Changes & History Editing

### Revert Commits: `git revert`

| Command | Task |
| --- | --- |
| `git revert HEAD` | Revert latest commit |
| `git revert abc123` | Revert specific commit |
| `git revert HEAD~3..HEAD` | Revert range of commits |
| `git revert --no-commit abc123` | Revert without auto-commit |

### Reset History: `git reset`

| Command | Task |
| --- | --- |
| `git reset --soft HEAD~1` | Undo commit, keep changes staged |
| `git reset --mixed HEAD~1` | Undo commit and staging |
| `git reset --hard HEAD~1` | Undo commit, staging, and working dir |

### Interactive Rebase: `git rebase -i`

| Command | Task |
| --- | --- |
| `git rebase -i HEAD~3` | Interactive rebase last 3 commits |
| `git rebase -i main` | Rebase current branch onto main |
| `git rebase --continue` | Continue after resolving conflicts |
| `git rebase --abort` | Cancel rebase operation |

### Cherry-pick: `git cherry-pick`

| Command | Task |
| --- | --- |
| `git cherry-pick abc123` | Apply specific commit to current branch |
| `git cherry-pick abc123..def456` | Apply range of commits |
| `git cherry-pick -n abc123` | Cherry-pick without committing |

## Conflict Resolution

### Merge Conflicts: Resolution Process

| Command | Task |
| --- | --- |
| `git status` | Check conflicted files |
| `git add resolved-file.txt` | Mark conflict as resolved |
| `git commit` | Complete the merge |
| `git merge --abort` | Cancel merge and return to previous state |

### Merge Tools: `git mergetool`

| Command | Task |
| --- | --- |
| `git mergetool` | Launch default merge tool |
| `git config --global merge.tool vimdiff` | Set default merge tool |
| `git mergetool --tool=meld` | Use specific tool for this merge |

### Conflict Markers: Understanding the Format

Interpret Git's conflict markers in files.

```text
<<<<<<< HEAD
Current branch content
=======
Incoming branch content
>>>>>>> feature-branch
```

After editing file to resolve:

```bash
git add conflicted-file.txt
git commit
```

### Diff Tools: `git difftool`

| Command | Task |
| --- | --- |
| `git difftool` | Launch diff tool for changes |
| `git config --global diff.tool vimdiff` | Set default diff tool |

## Tagging & Releases

### Create Tags: `git tag`

| Command | Task |
| --- | --- |
| `git tag v1.0` | Create lightweight tag |
| `git tag -a v1.0 -m "Version 1.0 release"` | Create annotated tag |
| `git tag -a v1.0 abc123` | Tag specific commit |
| `git tag -s v1.0` | Create signed tag |

### List & Show Tags: `git tag -l`

| Command | Task |
| --- | --- |
| `git tag` | List all tags |
| `git tag -l "v1.*"` | List tags matching pattern |
| `git show v1.0` | Show tag details |

### Push Tags: `git push --tags`

| Command | Task |
| --- | --- |
| `git push origin v1.0` | Push specific tag |
| `git push --tags` | Push all tags |
| `git push origin --tags` | Push all tags to specific remote |

### Delete Tags: `git tag -d`

| Command | Task |
| --- | --- |
| `git tag -d v1.0` | Delete local tag |
| `git push origin --delete tag v1.0` | Delete remote tag |
| `git push origin :refs/tags/v1.0` | Alternative delete syntax |

## Git Configuration & Aliases

### View Configuration: `git config --list`

| Command | Task |
| --- | --- |
| `git config --list` | Show all config settings |
| `git config --global --list` | Show global settings only |
| `git config --local --list` | Show repository-specific settings |
| `git config user.name` | Show specific setting |

### Create Aliases: `git config alias`

| Command | Task |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Advanced Aliases: Complex Commands

| Command | Task |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Editor Configuration: `git config core.editor`

| Command | Task |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Performance & Optimization

### Repository Maintenance: `git gc`

| Command | Task |
| --- | --- |
| `git gc` | Standard garbage collection |
| `git gc --aggressive` | More thorough optimization |
| `git gc --auto` | Run only if needed |
| `git fsck` | Check repository integrity |

### Large File Handling: `git lfs`

| Command | Task |
| --- | --- |
| `git lfs install` | Install LFS in repository |
| `git lfs track "*.pdf"` | Track PDF files with LFS |
| `git lfs ls-files` | List files tracked by LFS |
| `git lfs migrate import --include="*.zip"` | Migrate existing files |

### Shallow Clones: Reducing Repository Size

| Command | Task |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Latest commit only |
| `git clone --depth 10 repo.git` | Last 10 commits |
| `git fetch --unshallow` | Convert shallow to full clone |

### Sparse Checkout: Working with Subdirectories

Check out only specific parts of large repositories.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Apply sparse checkout
git read-tree -m -u HEAD
```

## Git Installation & Setup

### Package Managers: `apt`, `yum`, `brew`

| Command | Task |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS with Homebrew |
| `winget install Git.Git` | Windows with winget |

### Download & Install: Official Installers

| Command | Task |
| --- | --- |
| `git --version` | Verify installation |
| `which git` | Show Git executable path |

Download from [git-scm.com](https://git-scm.com/downloads)

### First-Time Setup: User Configuration

| Command | Task |
| --- | --- |
| `git config --global user.name "Your Full Name"` | Name on commits |
| `git config --global user.email "your.email@example.com"` | Email on commits |
| `git config --global init.defaultBranch main` | Default branch |
| `git config --global pull.rebase false` | Set merge behavior |

## Git Workflows & Best Practices

### Feature Branch Workflow

| Command | Task |
| --- | --- |
| `git checkout main` | Start from main branch |
| `git pull origin main` | Get latest changes |
| `git checkout -b feature/user-auth` | Create feature branch |
| `git push -u origin feature/user-auth` | Push feature branch |

### Git Flow: Structured Branching Model

| Command | Task |
| --- | --- |
| `git flow init` | Initialize Git Flow |
| `git flow feature start new-feature` | Start feature |
| `git flow feature finish new-feature` | Finish feature |
| `git flow release start 1.0.0` | Start release branch |

### Commit Message Conventions

| Command | Task |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### Atomic Commits: Best Practices

| Command | Task |
| --- | --- |
| `git add -p` | Stage changes interactively |
| `git commit -m "Add validation to email field"` | Describe a single change |

```bash
# Avoid: git commit -m "Fix stuff" # Too vague
# Good:  git commit -m "Fix email validation regex pattern"
```

## Troubleshooting & Recovery

### Reflog: Recovery Tool

| Command | Task |
| --- | --- |
| `git reflog` | Show reference log |
| `git reflog show HEAD` | Show HEAD movements |
| `git checkout abc123` | Recover lost commit |
| `git branch recovery-branch abc123` | Create branch from lost commit |

### Corrupted Repository: Repair

| Command | Task |
| --- | --- |
| `git fsck --full` | Check repository integrity |
| `git fsck --unreachable` | Check for unreachable objects |
| `git ls-files --stage` | Inspect the index |

### Authentication Issues

| Command | Task |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | Set the HTTPS remote URL |
| `ssh-add ~/.ssh/id_rsa` | Add SSH key to agent |
| `git config --global credential.helper manager-core` | Windows credential manager |

### Performance Issues: Debugging

| Command | Task |
| --- | --- |
| `git count-objects -vH` | Show repository size |
| `git log --oneline \| wc -l` | Count total commits |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Count branches |

## Relevant Links

- [Ubuntu Commands Cheat Sheet](./ubuntu.md)
- [Bash Commands Cheat Sheet](./shell.md)
- [Vim Commands Cheat Sheet](./vim.md)
- [DevOps Cheat Sheet](./devops.md)
- [Docker Commands Cheat Sheet](./docker.md)
- [Kubernetes Commands Cheat Sheet](./kubernetes.md)
- [Ansible Cheat Sheet](./ansible.md)
- [Python Cheat Sheet](https://labex.io/pythoncheatsheet/)
- [JavaScript Cheat Sheet](./javascript.md)
- [Markdown Cheat Sheet](./markdown.md)
- [Claude Code Cheat Sheet](./claude-code.md)
