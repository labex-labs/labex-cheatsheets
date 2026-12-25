---
reference: commands
title: 'Git 명령어 치트 시트 | LabEx'
description: '커밋 전 변경 사항을 확인하고 브랜치를 비교하거나 최근 커밋을 살펴보세요. 편집 내용을 유지한 채 스테이징을 취소할 수도 있습니다.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Git 명령어 치트 시트

> [실습으로 Git 명령어 연습하기](https://labex.io/ko/learn/git)
>
> 이 Git 명령어 치트 시트를 일상적인 버전 관리 작업의 빠른 참고 자료로 활용하세요. 저장소 설정, 스테이징, 커밋, 브랜치, 병합, 리베이스, 원격 저장소, stash, 기록 확인, 되돌리기 명령 및 GitHub 협업 워크플로우를 다룹니다.

## 저장소 설정 및 구성

### 저장소 초기화: `git init`

| 명령어 | 작업 |
| --- | --- |
| `git init` | 새 저장소 초기화 |
| `git init project-name` | 새 디렉토리에서 초기화 |
| `git init --bare` | 베어 저장소 초기화 (작업 디렉토리 없음) |
| `git init --template=path` | 사용자 지정 템플릿 디렉토리 사용 |

### 저장소 복제: `git clone`

| 명령어 | 작업 |
| --- | --- |
| `git clone https://github.com/user/repo.git` | HTTPS를 통한 복제 |
| `git clone git@github.com:user/repo.git` | SSH를 통한 복제 |
| `git clone repo.git local-name` | 사용자 지정 이름으로 복제 |
| `git clone --depth 1 repo.git` | 얕은 복제 (최신 커밋만) |

### 전역 구성: `git config`

| 명령어 | 작업 |
| --- | --- |
| `git config --global user.name "Your Name"` | 커밋 작성자 |
| `git config --global user.email "your.email@example.com"` | 작성자 이메일 |
| `git config --global init.defaultBranch main` | 기본 브랜치 |
| `git config --list` | 모든 구성 설정 보기 |

### 로컬 구성: `git config --local`

| 명령어 | 작업 |
| --- | --- |
| `git config user.name "Project Name"` | 현재 저장소에만 설정 |
| `git config user.email "project@example.com"` | 프로젝트별 이메일 |

### 원격 관리: `git remote`

| 명령어 | 작업 |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | 원격 추가 |
| `git remote -v` | URL과 함께 모든 원격 목록 보기 |
| `git remote show origin` | 원격에 대한 자세한 정보 보기 |
| `git remote rename origin upstream` | 원격 이름 변경 |
| `git remote remove upstream` | 원격 제거 |

### 자격 증명 저장: `git config credential`

| 명령어 | 작업 |
| --- | --- |
| `git config --global credential.helper cache` | 15분 동안 캐시 |
| `git config --global credential.helper store` | 평문으로 저장 |
| `git config --global credential.helper 'cache --timeout=3600'` | 1시간 동안 캐시 |

## 저장소 정보 및 상태

### 상태 확인: `git status`

<!-- quick: git status -sb -->

| 명령어 | 작업 |
| --- | --- |
| `git status` | 전체 상태 정보 |
| `git status -s` | 짧은 상태 형식 |
| `git status --porcelain` | 기계가 읽을 수 있는 형식 |
| `git status --ignored` | 무시된 파일도 표시 |

### 차이점 보기: `git diff`

<!-- quick: git diff -->

| 명령어 | 작업 |
| --- | --- |
| `git diff` | 작업 디렉토리 대 스테이징 영역의 변경 사항 |
| `git diff --staged` | 스테이징 영역 대 마지막 커밋의 변경 사항 |
| `git diff HEAD` | 모든 커밋되지 않은 변경 사항 |
| `git diff file.txt` | 특정 파일의 변경 사항 |

### 기록 보기: `git log`

<!-- quick: git log --oneline -10 -->

| 명령어 | 작업 |
| --- | --- |
| `git log` | 전체 커밋 기록 |
| `git log --oneline` | 간결한 한 줄 형식 |
| `git log -5` | 마지막 5개 커밋 보기 |
| `git log --graph --all` | 시각적 브랜치 그래프 |

## 스테이징 및 커밋 변경 사항

### 파일 스테이징: `git add`

| 명령어 | 작업 |
| --- | --- |
| `git add file.txt` | 특정 파일 스테이징 |
| `git add .` | 현재 디렉토리의 모든 변경 사항 스테이징 |
| `git add -A` | 모든 변경 사항 스테이징 (삭제 포함) |
| `git add *.js` | 모든 JavaScript 파일 스테이징 |
| `git add -p` | 대화형 스테이징 (패치 모드) |

### 변경 사항 커밋: `git commit`

| 명령어 | 작업 |
| --- | --- |
| `git commit -m "Add user authentication"` | 메시지와 함께 커밋 |
| `git commit -a -m "Update docs"` | 수정된 파일 스테이징 및 커밋 |
| `git commit --amend` | 마지막 커밋 수정 |
| `git commit --no-edit --amend` | 메시지 변경 없이 수정 |

:::quiz git-commit-1
`git commit -m "message"`는 무엇을 수행합니까?

- [x] 지정된 메시지로 새 커밋을 생성합니다
- [ ] 작업 디렉토리의 모든 변경 사항을 스테이징합니다
- [ ] 변경 사항을 원격 저장소에 푸시합니다
- [ ] 새 브랜치를 생성합니다

`git commit -m` 명령어는 스테이징된 변경 사항으로 새 커밋을 생성하고 제공된 메시지와 함께 저장소 기록에 저장합니다. 원격에 푸시하거나 브랜치를 생성하지는 않습니다.
:::

### 파일 스테이징 해제: `git reset`

<!-- quick: git restore --staged README.md -->

| 명령어 | 작업 |
| --- | --- |
| `git reset file.txt` | 특정 파일 스테이징 해제 |
| `git reset` | 모든 파일 스테이징 해제 |
| `git reset --soft HEAD~1` | 마지막 커밋 취소, 변경 사항 스테이징 유지 |
| `git reset --hard HEAD~1` | 마지막 커밋 취소, 변경 사항 삭제 |

### 변경 사항 폐기: `git checkout` / `git restore`

| 명령어 | 작업 |
| --- | --- |
| `git checkout -- file.txt` | 파일의 변경 사항 폐기 (이전 구문) |
| `git restore file.txt` | 파일의 변경 사항 폐기 (새 구문) |
| `git restore --staged file.txt` | 파일 스테이징 해제 (새 구문) |
| `git checkout .` | 모든 커밋되지 않은 변경 사항 폐기 |

## 브랜치 작업

### 브랜치 목록: `git branch`

<!-- quick: git branch -a -->

| 명령어 | 작업 |
| --- | --- |
| `git branch` | 로컬 브랜치 목록 |
| `git branch -a` | 모든 브랜치 목록 (로컬 및 원격) |
| `git branch -r` | 원격 브랜치만 목록 표시 |
| `git branch -v` | 각 브랜치의 마지막 커밋 표시 |

### 생성 및 전환: `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| 명령어 | 작업 |
| --- | --- |
| `git checkout -b feature-branch` | 새 브랜치 생성 및 전환 |
| `git switch -c feature-branch` | 새 브랜치 생성 및 전환 (새 구문) |
| `git checkout main` | 기존 브랜치로 전환 |
| `git switch main` | 기존 브랜치로 전환 (새 구문) |

:::quiz git-branch-1
`git checkout -b feature-branch`는 무엇을 수행합니까?

- [ ] feature-branch 를 삭제합니다
- [x] feature-branch 라는 새 브랜치를 생성하고 해당 브랜치로 전환합니다
- [ ] feature-branch 를 현재 브랜치로 병합합니다
- [ ] feature-branch 의 커밋 기록을 표시합니다

`-b` 플래그는 새 브랜치를 생성하고, `checkout` 은 해당 브랜치로 전환합니다. 이 명령어는 두 작업을 결합합니다: 브랜치 생성 및 즉시 전환.
:::

### 브랜치 병합: `git merge`

| 명령어 | 작업 |
| --- | --- |
| `git merge feature-branch` | feature-branch를 현재 브랜치로 병합 |
| `git merge --no-ff feature-branch` | 강제 병합 커밋 |
| `git merge --squash feature-branch` | 병합 전에 커밋 스쿼시 |

### 브랜치 삭제: `git branch -d`

| 명령어 | 작업 |
| --- | --- |
| `git branch -d feature-branch` | 병합된 브랜치 삭제 |
| `git branch -D feature-branch` | 병합되지 않은 브랜치 강제 삭제 |
| `git push origin --delete feature-branch` | 원격 브랜치 삭제 |

## 원격 저장소 작업

### 업데이트 가져오기: `git fetch`

<!-- quick: git fetch origin -->

| 명령어 | 작업 |
| --- | --- |
| `git fetch` | 기본 원격에서 가져오기 |
| `git fetch origin` | 특정 원격에서 가져오기 |
| `git fetch --all` | 모든 원격에서 가져오기 |
| `git fetch origin main` | 특정 브랜치 가져오기 |

### 변경 사항 가져오기: `git pull`

| 명령어 | 작업 |
| --- | --- |
| `git pull` | 추적 브랜치에서 가져오기 |
| `git pull origin main` | 특정 원격 브랜치에서 가져오기 |
| `git pull --rebase` | 병합 대신 rebase 사용 |
| `git pull --ff-only` | Fast-forward만 허용, 병합 커밋 없음 |

:::quiz git-pull-1
`git fetch`와 `git pull`의 차이점은 무엇입니까?

- [ ] 차이점이 없습니다. 둘 다 동일한 작업을 수행합니다
- [ ] git fetch 는 변경 사항을 푸시하고, git pull 은 변경 사항을 다운로드합니다
- [x] git fetch 는 병합 없이 변경 사항을 다운로드하고, git pull 은 변경 사항을 다운로드하고 병합합니다
- [ ] git fetch 는 로컬 저장소에서 작동하고, git pull 은 원격 저장소에서 작동합니다

`git fetch`는 원격 저장소에서 변경 사항을 다운로드하지만 현재 브랜치에 병합하지는 않습니다. `git pull`은 두 작업을 모두 수행합니다: 변경 사항을 가져온 다음 현재 브랜치에 병합합니다.
:::

### 변경 사항 푸시: `git push`

| 명령어 | 작업 |
| --- | --- |
| `git push` | 추적 브랜치로 푸시 |
| `git push origin main` | 특정 원격 브랜치로 푸시 |
| `git push -u origin feature` | 원격 추적 설정 및 푸시 |
| `git push --force-with-lease` | 안전하게 강제 푸시 |

:::quiz git-push-1
`git push -u origin feature`는 무엇을 수행합니까?

- [ ] 원격에서 feature 브랜치를 삭제합니다
- [ ] feature 브랜치에서 변경 사항을 가져옵니다
- [ ] feature 브랜치를 main 으로 병합합니다
- [x] feature 브랜치를 origin 으로 푸시하고 추적을 설정합니다

`-u` 플래그 (또는 `--set-upstream`) 는 브랜치를 원격 저장소로 푸시하고 추적을 설정하여 향후 `git push` 및 `git pull` 명령어가 사용할 원격 브랜치를 알 수 있게 합니다.
:::

### 원격 브랜치 추적: `git branch --track`

| 명령어 | 작업 |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | 추적 설정 |
| `git checkout -b local-branch origin/remote-branch` | 원격 브랜치 추적 |

## 스테이싱 및 임시 저장소

### 변경 사항 스테이싱: `git stash`

| 명령어 | 작업 |
| --- | --- |
| `git stash` | 현재 변경 사항 스테이징 |
| `git stash save "Work in progress on feature X"` | 메시지와 함께 스테이징 |
| `git stash -u` | 추적되지 않은 파일 포함 |
| `git stash --keep-index` | 스테이징되지 않은 변경 사항만 스테이징 |

### 스테이시 목록 보기: `git stash list`

<!-- quick: git stash list -->

| 명령어 | 작업 |
| --- | --- |
| `git stash list` | 모든 스테이시 표시 |
| `git stash show` | 최신 스테이시의 변경 사항 표시 |
| `git stash show stash@{1}` | 특정 스테이시의 변경 사항 표시 |

### 스테이시 적용: `git stash apply`

| 명령어 | 작업 |
| --- | --- |
| `git stash apply` | 최신 스테이시 적용 |
| `git stash apply stash@{1}` | 특정 스테이시 적용 |
| `git stash pop` | 스테이시 적용 후 제거 |
| `git stash drop` | 최신 스테이시 삭제 |
| `git stash branch new-branch stash@{1}` | 스테이시로 브랜치 생성 |
| `git stash clear` | 모든 스테이시 삭제 |

:::quiz git-stash-1
`git stash apply`와 `git stash pop`의 차이점은 무엇입니까?

- [ ] git stash apply 는 스테이시를 제거하고, git stash pop 은 유지합니다
- [x] git stash apply 는 스테이시를 유지하고, git stash pop 은 적용 후 제거합니다
- [ ] git stash apply 는 원격 저장소에서 작동하고, git stash pop 은 로컬에서 작동합니다
- [ ] 차이점이 없습니다. 둘 다 동일한 작업을 수행합니다

`git stash apply`는 스테이시를 스테이시 목록에 유지하면서 저장된 변경 사항을 복원합니다. `git stash pop`은 스테이시를 적용한 다음 스테이시 목록에서 제거하므로 더 이상 스테이시가 필요하지 않을 때 유용합니다.
:::

## 기록 및 로그 분석

### 커밋 기록 보기: `git log`

| 명령어 | 작업 |
| --- | --- |
| `git log --oneline --graph --all` | 시각적 브랜치 기록 |
| `git log --author="John Doe"` | 특정 작성자의 커밋 |
| `git log --since="2 weeks ago"` | 최근 커밋 |
| `git log --grep="bug fix"` | 커밋 메시지 검색 |

### 블레임 및 주석: `git blame`

| 명령어 | 작업 |
| --- | --- |
| `git blame file.txt` | 줄별 작성자 표시 |
| `git blame -L 10,20 file.txt` | 특정 줄 범위 블레임 |
| `git annotate file.txt` | 블레임의 대안 |

### 저장소 검색: `git grep`

| 명령어 | 작업 |
| --- | --- |
| `git grep "function"` | 추적 파일에서 텍스트 검색 |
| `git grep -n "TODO"` | 줄 번호와 함께 검색 |
| `git grep --cached "bug"` | 스테이징된 파일에서 검색 |

### 커밋 세부 정보 보기: `git show`

| 명령어 | 작업 |
| --- | --- |
| `git show` | 최신 커밋 세부 정보 보기 |
| `git show HEAD~1` | 이전 커밋 보기 |
| `git show abc123` | 특정 커밋 해시로 보기 |
| `git show --stat` | 파일 통계와 함께 보기 |

## 변경 사항 취소 및 기록 편집

### 커밋 되돌리기: `git revert`

| 명령어 | 작업 |
| --- | --- |
| `git revert HEAD` | 최신 커밋 되돌리기 |
| `git revert abc123` | 특정 커밋 되돌리기 |
| `git revert HEAD~3..HEAD` | 커밋 범위 되돌리기 |
| `git revert --no-commit abc123` | 자동 커밋 없이 되돌리기 |

### 기록 재설정: `git reset`

| 명령어 | 작업 |
| --- | --- |
| `git reset --soft HEAD~1` | 커밋 취소, 변경 사항 스테이징 유지 |
| `git reset --mixed HEAD~1` | 커밋 및 스테이징 취소 |
| `git reset --hard HEAD~1` | 커밋, 스테이징 및 작업 디렉토리 취소 |

### 대화형 리베이스: `git rebase -i`

| 명령어 | 작업 |
| --- | --- |
| `git rebase -i HEAD~3` | 마지막 3개 커밋 대화형 리베이스 |
| `git rebase -i main` | 현재 브랜치를 main 위에 리베이스 |
| `git rebase --continue` | 충돌 해결 후 계속 |
| `git rebase --abort` | 리베이스 작업 취소 |

### 체리픽: `git cherry-pick`

| 명령어 | 작업 |
| --- | --- |
| `git cherry-pick abc123` | 현재 브랜치에 특정 커밋 적용 |
| `git cherry-pick abc123..def456` | 커밋 범위 적용 |
| `git cherry-pick -n abc123` | 커밋하지 않고 체리픽 |

## 충돌 해결

### 병합 충돌: 해결 프로세스

| 명령어 | 작업 |
| --- | --- |
| `git status` | 충돌 파일 확인 |
| `git add resolved-file.txt` | 충돌 해결됨으로 표시 |
| `git commit` | 병합 완료 |
| `git merge --abort` | 병합을 취소하고 이전 상태로 돌아가기 |

### 병합 도구: `git mergetool`

| 명령어 | 작업 |
| --- | --- |
| `git mergetool` | 기본 병합 도구 실행 |
| `git config --global merge.tool vimdiff` | 기본 병합 도구 설정 |
| `git mergetool --tool=meld` | 이 병합에 특정 도구 사용 |

### 충돌 마커: 형식 이해

파일 내의 Git 충돌 마커 해석.

```text
<<<<<<< HEAD
현재 브랜치 내용
=======
들어오는 브랜치 내용
>>>>>>> feature-branch
```

파일을 편집하여 해결한 후:

```bash
git add conflicted-file.txt
git commit
```

### Diff 도구: `git difftool`

| 명령어 | 작업 |
| --- | --- |
| `git difftool` | 변경 사항에 대한 diff 도구 실행 |
| `git config --global diff.tool vimdiff` | 기본 diff 도구 설정 |

## 태그 지정 및 릴리스

### 태그 생성: `git tag`

| 명령어 | 작업 |
| --- | --- |
| `git tag v1.0` | 경량 태그 생성 |
| `git tag -a v1.0 -m "Version 1.0 release"` | 주석 태그 생성 |
| `git tag -a v1.0 abc123` | 특정 커밋 태그 지정 |
| `git tag -s v1.0` | 서명된 태그 생성 |

### 태그 목록 및 보기: `git tag -l`

| 명령어 | 작업 |
| --- | --- |
| `git tag` | 모든 태그 목록 표시 |
| `git tag -l "v1.*"` | 패턴과 일치하는 태그 목록 표시 |
| `git show v1.0` | 태그 세부 정보 보기 |

### 태그 푸시: `git push --tags`

| 명령어 | 작업 |
| --- | --- |
| `git push origin v1.0` | 특정 태그 푸시 |
| `git push --tags` | 모든 태그 푸시 |
| `git push origin --tags` | 모든 태그를 특정 원격으로 푸시 |

### 태그 삭제: `git tag -d`

| 명령어 | 작업 |
| --- | --- |
| `git tag -d v1.0` | 로컬 태그 삭제 |
| `git push origin --delete tag v1.0` | 원격 태그 삭제 |
| `git push origin :refs/tags/v1.0` | 대안 삭제 구문 |

## Git 구성 및 별칭

### 구성 보기: `git config --list`

| 명령어 | 작업 |
| --- | --- |
| `git config --list` | 모든 구성 설정 표시 |
| `git config --global --list` | 전역 설정만 표시 |
| `git config --local --list` | 저장소별 설정 표시 |
| `git config user.name` | 특정 설정 보기 |

### 별칭 생성: `git config alias`

| 명령어 | 작업 |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### 고급 별칭: 복잡한 명령어

| 명령어 | 작업 |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### 편집기 구성: `git config core.editor`

| 명령어 | 작업 |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## 성능 및 최적화

### 저장소 유지 관리: `git gc`

| 명령어 | 작업 |
| --- | --- |
| `git gc` | 표준 가비지 컬렉션 |
| `git gc --aggressive` | 보다 철저한 최적화 |
| `git gc --auto` | 필요할 때만 실행 |
| `git fsck` | 저장소 무결성 확인 |

### 대용량 파일 처리: `git lfs`

| 명령어 | 작업 |
| --- | --- |
| `git lfs install` | 저장소에 LFS 설치 |
| `git lfs track "*.pdf"` | PDF 파일을 LFS로 추적 |
| `git lfs ls-files` | LFS로 추적되는 파일 목록 보기 |
| `git lfs migrate import --include="*.zip"` | 기존 파일 마이그레이션 |

### 얕은 복제: 저장소 크기 줄이기

| 명령어 | 작업 |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | 최신 커밋만 |
| `git clone --depth 10 repo.git` | 마지막 10개 커밋 |
| `git fetch --unshallow` | 얕은 복제를 전체 복제로 변환 |

### 희소 체크아웃: 대용량 저장소의 하위 디렉토리 작업

대용량 저장소의 특정 부분만 체크아웃합니다.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# 희소 체크아웃 적용
git read-tree -m -u HEAD
```

## Git 설치 및 설정

### 패키지 관리자: `apt`, `yum`, `brew`

| 명령어 | 작업 |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS with Homebrew |
| `winget install Git.Git` | Windows with winget |

### 다운로드 및 설치: 공식 설치 프로그램

| 명령어 | 작업 |
| --- | --- |
| `git --version` | 설치 확인 |
| `which git` | Git 실행 파일 경로 보기 |

[git-scm.com](https://git-scm.com/downloads) 에서 다운로드

### 첫 실행 설정: 사용자 구성

| 명령어 | 작업 |
| --- | --- |
| `git config --global user.name "Your Full Name"` | 커밋 작성자 |
| `git config --global user.email "your.email@example.com"` | 작성자 이메일 |
| `git config --global init.defaultBranch main` | 기본 브랜치 |
| `git config --global pull.rebase false` | 병합 동작 설정 |

## Git 워크플로우 및 모범 사례

### 기능 브랜치 워크플로우

| 명령어 | 작업 |
| --- | --- |
| `git checkout main` | main 브랜치에서 시작 |
| `git pull origin main` | 최신 변경 사항 가져오기 |
| `git checkout -b feature/user-auth` | 기능 브랜치 생성 |
| `git push -u origin feature/user-auth` | 기능 브랜치 푸시 |

### Git Flow: 구조화된 브랜칭 모델

| 명령어 | 작업 |
| --- | --- |
| `git flow init` | Git Flow 초기화 |
| `git flow feature start new-feature` | 기능 시작 |
| `git flow feature finish new-feature` | 기능 완료 |
| `git flow release start 1.0.0` | 릴리스 브랜치 시작 |

### 커밋 메시지 규칙

| 명령어 | 작업 |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### 원자적 커밋: 모범 사례

| 명령어 | 작업 |
| --- | --- |
| `git add -p` | 대화형으로 변경 사항 스테이징 |
| `git commit -m "Add validation to email field"` | 특정 변경 사항 |

```bash
# 피해야 할 사항: git commit -m "Fix stuff" # 너무 모호함
# 좋은 예: git commit -m "Fix email validation regex pattern"
```

## 문제 해결 및 복구

### Reflog: 복구 도구

| 명령어 | 작업 |
| --- | --- |
| `git reflog` | 참조 로그 표시 |
| `git reflog show HEAD` | HEAD 이동 표시 |
| `git checkout abc123` | 손실된 커밋 복구 |
| `git branch recovery-branch abc123` | 손실된 커밋으로 브랜치 생성 |

### 손상된 저장소: 복구

| 명령어 | 작업 |
| --- | --- |
| `git fsck --full` | 저장소 무결성 확인 |
| `git fsck --unreachable` | 도달할 수 없는 객체 확인 |
| `git ls-files --stage` | 인덱스 항목 확인 |

### 인증 문제

| 명령어 | 작업 |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | HTTPS 원격 주소 설정 |
| `ssh-add ~/.ssh/id_rsa` | SSH 키를 에이전트에 추가 |
| `git config --global credential.helper manager-core` | Windows 자격 증명 관리자 |

### 성능 문제: 디버깅

| 명령어 | 작업 |
| --- | --- |
| `git count-objects -vH` | 저장소 크기 표시 |
| `git log --oneline \| wc -l` | 총 커밋 수 계산 |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | 브랜치 수 계산 |

## 관련 링크

- [Linux 명령어 치트 시트](https://linux-commands.labex.io/ko)
- [Shell 치트 시트](./shell.md)
- [DevOps 치트 시트](./devops.md)
- [Docker 치트 시트](./docker.md)
- [Kubernetes 치트 시트](./kubernetes.md)
- [Ansible 치트 시트](./ansible.md)
- [Python 치트 시트](https://labex.io/pythoncheatsheet/ko)
- [JavaScript 치트 시트](./javascript.md)
- [Markdown 치트 시트](./markdown.md)
- [Claude Code 치트 시트](./claude-code.md)
