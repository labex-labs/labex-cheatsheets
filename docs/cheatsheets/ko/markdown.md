---
reference: syntax
title: "Markdown 치트 시트 · 문법, 표, 링크 | LabEx"
description: "Markdown 제목, 목록, 링크, 이미지, 코드 문법을 복사하고 GitHub README에 표와 작업 목록을 추가하세요."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Markdown 치트 시트

> [LabEx 실습 · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Markdown 제목, 목록, 링크, 이미지, 코드 문법을 복사하고 GitHub README에 표와 작업 목록을 추가하세요.

## 제목과 텍스트

### 제목 수준

<!-- quick: ## Setup -->

| 작업 | 구문 |
| --- | --- |
| H1 | `# Project` |
| H2 | `## Setup` |
| H3 | `### Linux` |
| H6 | `###### Note` |

:::quiz markdown-heading
H2 (ATX) = ?

- [ ] `# Setup`
- [ ] `Setup`
- [ ] `### Setup`
- [x] `## Setup`

H1 = `# Setup`, H2 = `## Setup`, H3 = `### Setup`.
:::

### 강조와 이스케이프

<!-- quick: **bold** -->

| 작업 | 구문 |
| --- | --- |
| 굵게 | `**bold**` |
| 기울임 | `*italic*` |
| 굵은 기울임 | `***both***` |
| *text* | `\*text\*` |
| 빈 줄 뒤 구분선 | `---` |

### 줄 바꿈

줄 끝에 역슬래시 또는 공백 두 개를 넣어 줄을 바꿉니다. 문단 사이에는 빈 줄을 둡니다.

```text
LabEx\
Docs

Setup
```

## 목록과 인용

### 중첩 목록

<!-- quick: - Linux -->

하위 기호를 상위 항목 본문의 첫 글자에 맞춥니다.

| 작업 | 구문 |
| --- | --- |
| 글머리표 | `- Linux` |
| 번호 항목 | `1. Install` |
| 인용 | `> Note` |
| 중첩 인용 | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## 링크와 이미지

### README 링크

<!-- quick: [Docs](./docs/start.md) -->

| 작업 | 구문 |
| --- | --- |
| 상대 링크 | `[Docs](./docs/start.md)` |
| 웹 링크 | `[LabEx](https://labex.io)` |
| 자동 링크 | `<https://labex.io>` |
| GitHub 제목 | `[Setup](#setup)` |

### 대체 텍스트

<!-- quick: ![Map](map.png) -->

대괄호에 이미지 설명을 넣고 장식용이면 비워 두세요.

| 작업 | 구문 |
| --- | --- |
| 이미지 | `![Map](map.png)` |
| 클릭 가능한 이미지 | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Map을 PDF 링크로 표시하는 문법은?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

대괄호에 이름을, 소괄호에 경로를 넣습니다.
:::

## 코드 블록

### 백틱

<!-- quick: `git status` -->

백틱 자체를 표시하려면 바깥에 더 많은 백틱을 연속으로 씁니다.

| 작업 | 구문 |
| --- | --- |
| 인라인 코드 | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| 셸 블록 시작 | ```` ```bash ```` |
| 별도 줄에서 종료 | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### 작업 목록

<!-- quick: - [ ] Test -->

| 작업 | 구문 |
| --- | --- |
| 할 일 | `- [ ] Test` |
| 완료 | `- [x] Build` |
| 취소선 | `~~old~~` |

### 표 정렬

<!-- quick: :---: -->

| 작업 | 구문 |
| --- | --- |
| 왼쪽 | `:---` |
| 가운데 | `:---:` |
| 오른쪽 | `---:` |
| 셀 안의 세로줄 | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
숫자를 오른쪽에 맞추는 표시는?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

구분자 오른쪽에만 콜론을 둡니다.
:::

## 관련 링크

[Markdown 참조](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Git 명령어 치트 시트](./git.md)
- [HTML 치트 시트](./html.md)
- [정규 표현식 치트 시트](./regex.md)
