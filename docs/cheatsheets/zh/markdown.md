---
reference: syntax
title: "Markdown 速查表：语法、表格与链接 | LabEx"
description: "速查 Markdown 标题、列表、链接、图片和代码块语法。在 GitHub README 中使用表格、任务列表和竖线转义。"
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Markdown 速查表

> [LabEx 实验 · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> 速查 Markdown 标题、列表、链接、图片和代码块语法。在 GitHub README 中使用表格、任务列表和竖线转义。

## 标题与文本

### 标题层级

<!-- quick: ## Setup -->

| 操作 | 语法 |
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

### 强调与转义

<!-- quick: **bold** -->

| 操作 | 语法 |
| --- | --- |
| 粗体 | `**bold**` |
| 斜体 | `*italic*` |
| 粗斜体 | `***both***` |
| *text* | `\*text\*` |
| 空行后的分隔线 | `---` |

### 换行

行末加反斜杠或两个空格强制换行，段落间留一个空行。

```text
LabEx\
Docs

Setup
```

## 列表与引用

### 嵌套列表

<!-- quick: - Linux -->

子项标记与父项正文首字符对齐。

| 操作 | 语法 |
| --- | --- |
| 无序项 | `- Linux` |
| 有序项 | `1. Install` |
| 引用 | `> Note` |
| 嵌套引用 | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## 链接与图片

### README 链接

<!-- quick: [Docs](./docs/start.md) -->

| 操作 | 语法 |
| --- | --- |
| 相对链接 | `[Docs](./docs/start.md)` |
| 网页链接 | `[LabEx](https://labex.io)` |
| 自动链接 | `<https://labex.io>` |
| GitHub 标题 | `[Setup](#setup)` |

### 替代文本

<!-- quick: ![Map](map.png) -->

方括号内描述图片，纯装饰图可留空。

| 操作 | 语法 |
| --- | --- |
| 图片 | `![Map](map.png)` |
| 带链接的图片 | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
哪种写法将 Map 显示为 PDF 链接？

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

方括号内是文字，圆括号内是目标。
:::

## 代码块

### 反引号

<!-- quick: `git status` -->

要原样显示反引号，用更多连续反引号包住内容。

| 操作 | 语法 |
| --- | --- |
| 行内代码 | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| 开始 Shell 代码块 | ```` ```bash ```` |
| 单独一行结束 | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### 任务列表

<!-- quick: - [ ] Test -->

| 操作 | 语法 |
| --- | --- |
| 待办 | `- [ ] Test` |
| 已完成 | `- [x] Build` |
| 删除线 | `~~old~~` |

### 表格对齐

<!-- quick: :---: -->

| 操作 | 语法 |
| --- | --- |
| 左对齐 | `:---` |
| 居中 | `:---:` |
| 右对齐 | `---:` |
| 单元格内的竖线 | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
哪个标记让数字右对齐？

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

分隔符仅右侧加冒号。
:::

## 相关链接

[Markdown 参考资料](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Git 命令速查表](./git.md)
- [HTML 速查表](./html.md)
- [正则表达式速查表](./regex.md)
