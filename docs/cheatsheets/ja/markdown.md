---
reference: syntax
title: "Markdown チートシート：構文・表・リンク | LabEx"
description: "Markdown の見出し、リスト、リンク、画像、コードの書式をコピー。GitHub の README に表やタスクを追加できます。"
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Markdown チートシート

> [LabEx 演習 · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Markdown の見出し、リスト、リンク、画像、コードの書式をコピー。GitHub の README に表やタスクを追加できます。

## 見出しと本文

### 見出しレベル

<!-- quick: ## Setup -->

| 操作 | 構文 |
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

### 強調とエスケープ

<!-- quick: **bold** -->

| 操作 | 構文 |
| --- | --- |
| 太字 | `**bold**` |
| 斜体 | `*italic*` |
| 太字と斜体 | `***both***` |
| *text* | `\*text\*` |
| 空行後の区切り線 | `---` |

### 改行

行末にバックスラッシュか空白 2 個を入れると改行します。段落間には空行を入れます。

```text
LabEx\
Docs

Setup
```

## リストと引用

### 入れ子のリスト

<!-- quick: - Linux -->

子の記号を親の本文の先頭に合わせます。

| 操作 | 構文 |
| --- | --- |
| 箇条書き | `- Linux` |
| 番号付き項目 | `1. Install` |
| 引用 | `> Note` |
| 入れ子の引用 | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## リンクと画像

### README のリンク

<!-- quick: [Docs](./docs/start.md) -->

| 操作 | 構文 |
| --- | --- |
| 相対リンク | `[Docs](./docs/start.md)` |
| ウェブリンク | `[LabEx](https://labex.io)` |
| 自動リンク | `<https://labex.io>` |
| GitHub の見出し | `[Setup](#setup)` |

### 代替テキスト

<!-- quick: ![Map](map.png) -->

角括弧に画像の説明を入れます。装飾用なら空にします。

| 操作 | 構文 |
| --- | --- |
| 画像 | `![Map](map.png)` |
| リンク付き画像 | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Map を PDF へのリンクとして表示するのは？

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

角括弧に表示名、丸括弧にリンク先を入れます。
:::

## コードブロック

### バッククォート

<!-- quick: `git status` -->

バッククォート自体は、それより長い連続したバッククォートで囲みます。

| 操作 | 構文 |
| --- | --- |
| インラインコード | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| シェルの開始 | ```` ```bash ```` |
| 単独行で閉じる | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### タスクリスト

<!-- quick: - [ ] Test -->

| 操作 | 構文 |
| --- | --- |
| 未完了 | `- [ ] Test` |
| 完了 | `- [x] Build` |
| 取り消し線 | `~~old~~` |

### 表の配置

<!-- quick: :---: -->

| 操作 | 構文 |
| --- | --- |
| 左揃え | `:---` |
| 中央 | `:---:` |
| 右揃え | `---:` |
| セル内の縦棒 | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
数値を右揃えにする記号は？

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

区切りの右だけにコロンを置きます。
:::

## 関連リンク

[Markdown リファレンス](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Git コマンドチートシート](./git.md)
- [HTML チートシート](./html.md)
- [正規表現チートシート](./regex.md)
