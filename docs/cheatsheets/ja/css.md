---
reference: syntax
title: 'CSS チートシート | LabEx'
description: 'この包括的なチートシートで CSS3 を学習しましょう。ウェブ開発者向けの CSS セレクタ、Flexbox、Grid、アニメーション、レスポンシブデザイン、最新のスタイリング技術のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/css-cheatsheet.pdf'
---

# CSS チートシート

> [ハンズオンラボで CSS を学ぶ](https://labex.io/ja/learn/css)
>
> ハンズオンラボと実世界のシナリオを通じて CSS ウェブスタイリングを学びましょう。LabEx は、必須プロパティ、セレクタ、レイアウト技術、レスポンシブデザイン、最新機能を網羅した包括的な CSS コースを提供します。最新のウェブ開発ワークフローのための効率的なウェブスタイリングとレイアウトデザインを習得します。

## CSS 構文とセレクタ

### 基本構文

| 操作 | 構文 |
| --- | --- |
| 基本構文 | `selector { property: value; property: value; }` |
| 例 | `p { color: red; font-size: 16px; }` |

### 要素セレクタ

| 操作 | 構文 |
| --- | --- |
| すべての段落を選択 | `p { color: blue; }` |
| すべての見出しを選択 | `h1 { font-size: 2em; }` |
| すべてのリンクを選択 | `a { text-decoration: none; }` |

### クラスセレクタ

| 操作 | 構文 |
| --- | --- |
| 複数のクラス | `.large.bold { font-size: 20px; font-weight: bold; }` |

```css
/* class="highlight" を持つ要素を選択 */
.highlight {
  background-color: yellow;
}

/* class="intro" を持つ段落を選択 */
p.intro {
  font-weight: bold;
}

/* 複数のクラス */
.large.bold {
  font-size: 20px;
  font-weight: bold;
}
```

:::quiz css-class-1
CSS で class="highlight"を持つ要素を選択するにはどうしますか？

- [ ] highlight { }
- [x] .highlight { }
- [ ] #highlight { }
- [ ] class="highlight" { }

クラスセレクタはドット（.）プレフィックスを使用します。`.highlight`は `class="highlight"`を持つすべての要素を選択します。ID セレクタは`#` を、要素セレクタはプレフィックスを使用しません。
:::

### ID セレクタ

| 操作 | 構文 |
| --- | --- |
| 特定のid属性を持つ要素をターゲットにします。 | `#header { padding: 1rem; }` |

```css
/* id="header" を持つ要素を選択 */
#header {
  background-color: #333;
}

/* ID はページごとに一意であるべきです */
#navigation {
  position: fixed;
}
```

### 属性セレクタ

| 操作 | 構文 |
| --- | --- |
| title 属性を持つ要素 | `[title] { cursor: help; }` |
| 外部リンクへのリンク | `a[href^='http'] { color: red; }` |
| type が text の入力要素 | `input[type='text'] { border: 1px solid #ccc; }` |

### 疑似クラス

| 操作 | 構文 |
| --- | --- |
| 疑似クラスは、状態変更やユーザーインタラクションに基づいて CSS を適用します。 | `a:hover { text-decoration: underline; }` |

```css
/* リンクの状態 */
a:hover {
  color: red;
}
a:visited {
  color: purple;
}
a:active {
  color: orange;
}

/* フォームの状態 */
input:focus {
  border-color: blue;
}
input:invalid {
  border-color: red;
}

/* 構造的疑似クラス */
li:first-child {
  font-weight: bold;
}
li:nth-child(odd) {
  background-color: #f0f0f0;
}
```

## ボックスモデルとレイアウト

### コンテンツ：`width` / `height`

| 操作 | 構文 |
| --- | --- |
| サイズ設定 | `div { width: 300px; height: 200px; }` |
| レスポンシブサイズ設定 | `.container { width: 100%; max-width: 1200px; }` |
| 最小/最大制約 | `.box { min-height: 100px; max-width: 500px; }` |

### パディング：`padding`

<!-- quick: padding: 12px 16px; -->

| 操作 | 構文 |
| --- | --- |
| 全側面 | `div { padding: 20px; }` |
| 個別の側面 | `div { padding-top: 10px; padding-right: 15px; }` |
| ショートハンド：上 右 下 左 | `div { padding: 10px 15px 20px 5px; }` |

:::quiz css-padding-1
`padding: 10px 20px`は何を設定しますか？

- [ ] 上下 10px、左右 20px
- [ ] 全側面 10px
- [x] 上下 10px、左右 20px
- [ ] 上 10px、下 20px

2 つの値が指定されている場合、最初の値は上下に、2 番目の値は左右に適用されます。したがって、`padding: 10px 20px`は垂直方向のパディングが 10px、水平方向のパディングが 20px であることを意味します。
:::

### ボーダー: `border`

| 操作 | 構文 |
| --- | --- |
| ボーダーのショートハンド | `div { border: 2px solid #333; }` |
| 個別のプロパティ | `div { border-width: 1px; border-style: dashed; border-color: red; }` |
| 個別の側面 | `div { border-bottom: 3px solid blue; }` |

### マージン: `margin`

<!-- quick: margin-inline: auto; -->

| 操作 | 構文 |
| --- | --- |
| 全側面 | `div { margin: 20px; }` |
| 水平方向の中央揃え | `div { margin: 0 auto; }` |
| 個別の側面 | `div { margin-top: 30px; margin-bottom: 10px; }` |
| 負のマージン | `div { margin-left: -20px; }` |

:::quiz css-margin-1
`margin: 0 auto`は何を行いますか？

- [ ] すべてマージンを削除する
- [ ] 全側面に均等なマージンを追加する
- [x] ブロック要素を水平方向の中央に配置する
- [ ] ブロック要素を垂直方向の中央に配置する

`margin: 0 auto`は上下のマージンを0に設定し、左右のマージンをautoに設定することで、ブロックレベル要素をコンテナ内で水平方向に中央揃えにします。
:::

## テキストとタイポグラフィ

### フォントプロパティ

| 操作 | 構文 |
| --- | --- |
| フォントファミリ、サイズ、太さ、スタイルを制御します。 | `body { font: 1rem/1.5 system-ui, sans-serif; }` |

```css
/* フォントファミリ */
body {
  font-family: Arial, sans-serif;
}

/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;700&display=swap');
body {
  font-family: 'Roboto', sans-serif;
}

/* フォントサイズ */
h1 {
  font-size: 2rem;
}
p {
  font-size: 16px;
}

/* フォントの太さ */
h2 {
  font-weight: bold;
}
span {
  font-weight: 300;
}
```

### テキスト配置

| 操作 | 構文 |
| --- | --- |
| テキストの位置と間隔を制御します。 | `p { text-align: center; }` |

```css
/* 水平方向の配置 */
h1 {
  text-align: center;
}
p {
  text-align: justify;
}

/* 行の高さ */
p {
  line-height: 1.6;
}

/* 文字間隔と単語間隔 */
h1 {
  letter-spacing: 2px;
}
p {
  word-spacing: 4px;
}
```

### テキストスタイリング

| 操作 | 構文 |
| --- | --- |
| テキストに装飾や変換を追加します。 | `em { text-decoration: underline; }` |

```css
/* テキスト装飾 */
a {
  text-decoration: underline;
}
.strike {
  text-decoration: line-through;
}

/* テキスト変換 */
.uppercase {
  text-transform: uppercase;
}
.capitalize {
  text-transform: capitalize;
}

/* テキストシャドウ */
h1 {
  text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.5);
}
```

### 色

| 操作 | 構文 |
| --- | --- |
| CSSには、さまざまなスタイリングニーズに合わせて色を指定する方法がいくつかあります。 | `.box { color: #285c40; background: white; }` |

```css
/* 色の形式 */
p {
  color: red;
}
div {
  background-color: #ff5733;
}
span {
  color: rgb(255, 87, 51);
}
section {
  background-color: rgba(255, 87, 51, 0.8);
}

/* HSL colors */
header {
background-color: hsl(200, 100%, 50%);
}

/* CSS Variables for colors */
:root {
--primary-color: #3498db;
}
.button {
background-color: var(--primary-color);
}

```

:::quiz css-colors-1
ウェブデザインで最も一般的に使用されるCSSの色形式は何ですか？

- [ ] RGBのみ
- [ ] 名前付きの色のみ
- [ ] HSLのみ
- [x] 16進数コード（#RRGGBB）は、名前付きの色とRGBと並んで非常に一般的です

16進数カラーコード（#RRGGBB）は、デザインツールからコピーしやすく簡潔なため広く使用されています。名前付きの色やRGB/rgbaも一般的です。選択は特定のユースケースと好みに依存します。
:::

## Flexbox レイアウト

### Flex コンテナプロパティ

<!-- quick: display: flex; gap: 1rem; -->

| 操作 | 構文 |
| --- | --- |
| 親コンテナに適用されるプロパティ。 | `.row { display: flex; justify-content: space-between; }` |

```css
/* Flexbox を有効にする */
.container {
  display: flex;
}

/* Flex の方向 */
.container {
  flex-direction: row; /* デフォルト */
  flex-direction: column;
  flex-direction: row-reverse;
}

/* Justify content (主軸) */
.container {
  justify-content: flex-start; /* デフォルト */
  justify-content: center;
  justify-content: space-between;
  justify-content: space-around;
}

/* Align items (交差軸) */
.container {
  align-items: stretch; /* デフォルト */
  align-items: center;
  align-items: flex-start;
}
```

### Flex アイテムプロパティ

| 操作 | 構文 |
| --- | --- |
| 子要素に適用されるプロパティ。 | `.item { flex: 1 1 auto; }` |

```css
/* Flex の成長/収縮 */
.item {
  flex-grow: 1; /* スペースを埋めるために成長 */
  flex-shrink: 1; /* 必要に応じて収縮 */
  flex-basis: auto; /* 初期サイズ */
}

/* ショートハンド */
.item {
  flex: 1; /* flex: 1 1 0% */
  flex: 0 0 200px; /* 固定幅 */
}

/* 個別の配置 */
.item {
  align-self: center;
  align-self: flex-end;
}

/* Order */
.item {
  order: 2; /* 視覚的な順序を変更 */
}
```

## CSS Grid レイアウト

### Grid コンテナ

<!-- quick: grid-template-columns: repeat(3, 1fr); -->

| 操作 | 構文 |
| --- | --- |
| Grid を有効にする | `.grid-container { display: grid; }` |
| 列と行を定義 | `.grid-container { grid-template-columns: 1fr 2fr 1fr; grid-template-rows: 100px auto 50px; }` |
| Grid の間隔 | `.grid-container { gap: 20px; column-gap: 30px; row-gap: 10px; }` |
| 名前付きグリッドエリア | `.grid-container { grid-template-areas: 'header header header' 'sidebar main main' 'footer footer footer'; }` |

### Grid アイテム

| 操作 | 構文 |
| --- | --- |
| グリッドアイテムを配置し、サイズを設定します。 | `.item { grid-column: 1 / 3; }` |

```css
/* Grid の配置 */
.grid-item {
  grid-column: 1 / 3; /* 列 1 から 2 までをまたぐ */
  grid-row: 2 / 4; /* 行 2 から 3 までをまたぐ */
}

/* ショートハンド */
.grid-item {
  grid-area: 2 / 1 / 4 / 3; /* row-start / col-start / row-end / col-end */
}

/* 名前付きエリア */
.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}

/* 自動配置 */
.grid-item {
  grid-column: span 2; /* 2 列をまたぐ */
  grid-row: span 3; /* 3 行をまたぐ */
}
```

## ポジショニング

### position プロパティ

| 操作 | 構文 |
| --- | --- |
| static (デフォルト) | `.element { position: static; }` |
| relative ポジショニング | `.element { position: relative; top: 20px; left: 10px; }` |
| absolute ポジショニング | `.element { position: absolute; top: 0; right: 0; }` |
| fixed ポジショニング | `.navbar { position: fixed; top: 0; width: 100%; }` |
| sticky ポジショニング | `.sidebar { position: sticky; top: 20px; }` |

### Z-Index とスタッキング

| 操作 | 構文 |
| --- | --- |
| z-indexを使用して、要素が互いに重なり合う順序を制御し、スタッキングコンテキストを作成します。 | `.overlay { position: fixed; z-index: 10; }` |

```css
/* スタッキング順序 */
.modal {
  position: fixed;
  z-index: 1000;
}
.overlay {
  position: absolute;
  z-index: 999;
}

/* スタッキングコンテキストの作成 */
.container {
  position: relative;
  z-index: 0;
}

/* 一般的な z-index 値 */
.dropdown {
  z-index: 100;
}
.modal {
  z-index: 1000;
}
.tooltip {
  z-index: 10000;
}
```

## レスポンシブデザイン

### メディアクエリ

<!-- quick: @media (width < 640px) { .nav { display: none; } } -->

| 操作 | 構文 |
| --- | --- |
| デバイスの特性に基づいてスタイルを適用します。 | `@media (max-width: 40rem) { main { padding: 1rem; } }` |

```css
/* モバイルファーストのアプローチ */
.container {
  width: 100%;
}

/* タブレットのスタイル */
@media (min-width: 768px) {
  .container {
    width: 750px;
  }
}

/* デスクトップのスタイル */
@media (min-width: 1024px) {
  .container {
    width: 960px;
  }
}

/* 印刷スタイル */
@media print {
  body {
    font-size: 12pt;
  }
  .no-print {
    display: none;
  }
}

/* 方向 */
@media (orientation: landscape) {
  .sidebar {
    display: block;
  }
}
```

### レスポンシブ単位

| 操作 | 構文 |
| --- | --- |
| CSS Grid のレスポンシブ | `.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }` |
| Flexbox のレスポンシブ | `.flex-container { display: flex; flex-wrap: wrap; }` |

```css
/* ビューポート単位 */
.hero {
  height: 100vh;
} /* ビューポートの高さ全体 */
.sidebar {
  width: 25vw;
} /* ビューポート幅の 25% */

/* 相対単位 */
p {
  font-size: 1.2em;
} /* 親のフォントサイズの 1.2 倍 */
h1 {
  font-size: 2rem;
} /* ルートフォントサイズの 2 倍 */

/* パーセンテージ単位 */
.container {
  width: 80%;
}
.column {
  width: 50%;
}

/* CSS Grid のレスポンシブ */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
}

/* Flexbox のレスポンシブ */
.flex-container {
  display: flex;
  flex-wrap: wrap;
}
```

## アニメーションとトランジション

### CSS トランジション

| 操作 | 構文 |
| --- | --- |
| プロパティ値間のスムーズな変更。 | `button { transition: color 150ms ease; }` |

```css
/* 基本的なトランジション */
.button {
  background-color: blue;
  transition: background-color 0.3s ease;
}
.button:hover {
  background-color: red;
}

/* 複数のプロパティ */
.card {
  transform: scale(1);
  opacity: 1;
  transition: all 0.3s ease-in-out;
}
.card:hover {
  transform: scale(1.05);
  opacity: 0.8;
}

/* 個別のトランジション */
.element {
  transition-property: width, height;
  transition-duration: 0.5s, 1s;
  transition-timing-function: ease, linear;
}
```

### CSS アニメーション

| 操作 | 構文 |
| --- | --- |
| キーフレームを使用して複雑なアニメーションを作成します。 | `@keyframes fade { from { opacity: 0; } to { opacity: 1; } }` |

```css
/* キーフレームの定義 */
@keyframes slideIn {
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(0);
  }
}

@keyframes pulse {
  0%,
  100% {
    transform: scale(1);
  }
  50% {
    transform: scale(1.1);
  }
}

/* アニメーションの適用 */
.slide-in {
  animation: slideIn 0.5s ease-out;
}
.pulse {
  animation: pulse 2s infinite;
}

/* アニメーションのショートハンド */
.spinner {
  animation: spin 1s linear infinite;
}
@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
```

## CSS 変数と関数

### CSS 変数

<!-- quick: color: var(--ink, #222); -->

| 操作 | 構文 |
| --- | --- |
| 変数の使用 | `.button { background-color: var(--primary-color); border-radius: var(--border-radius); }` |
| フォールバック値 | `.text { color: var(--text-color, #333); }` |
| ローカル変数 | `.card { --card-padding: 20px; padding: var(--card-padding); }` |

```css
/* 変数の定義 */
:root {
  --primary-color: #3498db;
  --secondary-color: #2ecc71;
  --font-size-large: 24px;
  --border-radius: 8px;
}

/* 変数の使用 */
.button {
  background-color: var(--primary-color);
  border-radius: var(--border-radius);
}

/* フォールバック値 */
.text {
  color: var(--text-color, #333);
}

/* ローカル変数 */
.card {
  --card-padding: 20px;
  padding: var(--card-padding);
}
```

### CSS 関数

| 操作 | 構文 |
| --- | --- |
| calc 関数 | `.container { width: calc(100% - 40px); height: calc(100vh - 60px); }` |
| min/max関数 | `.responsive { width: min(90%, 1200px); font-size: max(16px, 1.2vw); height: clamp(200px, 50vh, 400px); }` |
| 色の関数 | `.element { background-color: hsl(200, 50%, 50%); color: rgb(255, 87, 51); }` |

```css
/* calc 関数 */
.container {
  width: calc(100% - 40px);
  height: calc(100vh - 60px);
}

/* min/max関数 */
.responsive {
  width: min(90%, 1200px);
  font-size: max(16px, 1.2vw);
  height: clamp(200px, 50vh, 400px);
}

/* 色の関数 */
.element {
  background-color: hsl(200, 50%, 50%);
  color: rgb(255, 87, 51);
}

/* Transform 関数 */
.rotate {
  transform: rotate(45deg);
}
.scale {
  transform: scale(1.5);
}
.translate {
  transform: translate(20px, 30px);
}
```

## ベストプラクティスと構成

### CSS の構成

| 操作 | 構文 |
| --- | --- |
| 保守性のために CSS を構造化します。 | `.card__title { font-weight: 600; }` |

```css
/* 意味のあるクラス名を使用する */
.hero-section {
}
.primary-button {
}
.navigation-menu {
}

/* BEM の命名規則 */
.block {
}
.block__element {
}
.block--modifier {
}

/* 例 */
.card {
}
.card__header {
}
.card__body {
}
.card--featured {
}

/* 関連するスタイルをグループ化する */
/* ===== レイアウト ===== */
.container {
}
.grid {
}

/* ===== コンポーネント ===== */
.button {
}
.card {
}
```

### パフォーマンスと最適化

| 操作 | 構文 |
| --- | --- |
| 悪い例 | `.header .nav ul li a { }` |
| 良い例 | `.nav-link { }` |
| 悪い例 | `body div.container > p { }` |
| 良い例 | `.content-text { }` |
| ベンダープレフィックスのグループ化 | `.element { -webkit-border-radius: 5px; -moz-border-radius: 5px; border-radius: 5px; }` |

```css
/* 深いネストを避ける */
/* 悪い例 */
.header .nav ul li a {
}

/* 良い例 */
.nav-link {
}

/* 効率的なセレクタの使用 */
/* 悪い例 */
body div.container > p {
}

/* 良い例 */
.content-text {
}

/* 再描画の最小化 */
/* position の変更の代わりに transform を使用する */
.element {
  transform: translateX(100px);
  /* left: 100px; の代わりに */
}

/* ベンダープレフィックスのグループ化 */
.element {
  -webkit-border-radius: 5px;
  -moz-border-radius: 5px;
  border-radius: 5px;
}
```

## CSS デバッグ

### ブラウザ開発者ツール

| 操作 | 構文 |
| --- | --- |
| リアルタイムで CSS を検査および変更します。 | `getComputedStyle(document.body).color` |

```css
/* 一般的なデバッグ手順 */
/* 1. 右クリック → 要素を検証 */
/* 2. 計算済みスタイルを確認 */
/* 3. オーバーライドされているプロパティを確認 */
/* 4. リアルタイムで変更をテスト */
/* 5. 変更した CSS をファイルにコピーし直す */
```

### 一般的な CSS の問題

| 操作 | 構文 |
| --- | --- |
| float のクリア | `.clearfix::after { content: ''; display: table; clear: both; }` |
| z-index を機能させるには、要素が配置されている必要があります | `.element { position: relative; z-index: 1; }` |

```css
/* ボックスモデルの問題 */
* {
  box-sizing: border-box;
}

/* float のクリア */
.clearfix::after {
  content: '';
  display: table;
  clear: both;
}

/* z-index の問題 */
/* z-index を機能させるには、要素が配置されている必要があります */
.element {
  position: relative;
  z-index: 1;
}
```

### CSS の検証

| 操作 | 構文 |
| --- | --- |
| 標準とベストプラクティスに従っていることを確認します。 | `npx stylelint "**/*.css"` |

```css
/* CSS バリデーターの使用 */
/* W3C CSS Validator */
/* ブラウザ互換性ツール */

/* コードにコメントを付ける */
/* ===== ヘッダースタイル ===== */
.header {
}

/* TODO: モバイルスタイルを追加 */
/* FIXME: IE 互換性を修正 */

/* 一貫したフォーマットを使用する */
.element {
  property: value;
  property: value;
}
```

## CSS フレームワークとツール

### CSS プリプロセッサ

| 操作 | 構文 |
| --- | --- |
| 変数、ネスト、関数などで CSS を拡張します。 | `$accent: teal;` |

```scss
/* SCSS/Sassの例 */
$primary-color: #3498db;
$border-radius: 8px;

.button {
  background-color: $primary-color;
  border-radius: $border-radius;

  &:hover {
    background-color: darken($primary-color, 10%);
  }
}
```

```less
/* Less の例 */
@primary-color: #3498db;

.button {
  background-color: @primary-color;

  &:hover {
    background-color: lighten(@primary-color, 10%);
  }
}
```

### CSS-in-JS と最新ツール

| 操作 | 構文 |
| --- | --- |
| Web アプリケーションにおけるスタイリングの最新のアプローチ。 | `const styles = { color: 'teal' }` |

```css
/* PostCSS プラグイン */
/* Autoprefixer - ベンダープレフィックスを追加 */
/* PurgeCSS - 未使用の CSS を削除 */

/* CSS モジュール */
.button {
  composes: base-button;
  background-color: blue;
}
```

```javascript
/* ユーティリティファースト CSS (Tailwind) */
;<div class="flex items-center justify-center p-4 bg-blue-500">
  <span class="text-white font-bold">Button</span>
</div>

/* CSS-in-JS (Styled Components) */
const Button = styled.button`
  background: ${(props) => (props.primary ? 'blue' : 'white')};
  padding: 1rem 2rem;
`
```

## 関連リンク

- [HTML チートシート](./html.md)
- [JavaScript チートシート](./javascript.md)
- [React チートシート](./react.md)
- [Web 開発チートシート](./web-development.md)
