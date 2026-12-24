---
reference: syntax
title: 'Web 開発チートシート | LabEx'
description: 'この包括的なチートシートで Web 開発を学ぶ。HTML、CSS、JavaScript、API、レスポンシブデザイン、パフォーマンス最適化、フルスタック開発の必須事項を素早く参照。'
pdfUrl: '/cheatsheets/pdf/web-development-cheatsheet.pdf'
---

# Web 開発チートシート

> [LabEx でハンズオンラボで Web 開発を学ぶ](https://labex.io/ja/learn/web-development)
>
> ハンズオンラボと現実世界のシナリオを通じて Web 開発を学びましょう。LabEx は、不可欠な HTML、CSS、JavaScript、DOM 操作、レスポンシブデザインを網羅した包括的な Web 開発コースを提供します。最新の Web 開発ワークフローのために、インタラクティブでレスポンシブなウェブサイトの構築を習得します。

## HTML の基本とドキュメント構造

### 基本的な HTML 構造：`<!DOCTYPE html>`

| 操作 | 構文 |
| --- | --- |
| すべての Web ページの基盤を作成します。 | `<!doctype html>` |

```html
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>My Web Page</title>
    <link rel="stylesheet" href="style.css" />
  </head>
  <body>
    <h1>Hello World!</h1>
    <script src="script.js"></script>
  </body>
</html>
```

### セマンティック要素：`<header>` / `<main>` / `<footer>`

<!-- quick: <main>Content</main> -->

| 操作 | 構文 |
| --- | --- |
| 構造のために意味のある HTML5 セマンティック要素を使用します。 | `<main><article>Text</article></main>` |

```html
<header>
  <nav>
    <ul>
      <li><a href="#home">Home</a></li>
      <li><a href="#about">About</a></li>
    </ul>
  </nav>
</header>
<main>
  <section>
    <h1>Welcome</h1>
    <p>Main content here</p>
  </section>
</main>
<footer>
  <p>© 2024 My Website</p>
</footer>
```

:::quiz webdev-semantic-1
`header`、`main`、`footer` のようなセマンティック HTML 要素を使用する主な利点は何ですか？

- [ ] ページがより速くロードされる
- [x] アクセシビリティと SEO を構造の意味付けによって向上させる
- [ ] ページを自動的にスタイル設定する
- [ ] JavaScript が動作するために必要である

セマンティック HTML 要素はドキュメント構造に意味を与え、スクリーンリーダー、検索エンジン、開発者がコンテンツの構成を理解しやすくします。これにより、アクセシビリティと SEO が向上します。
:::

### テキスト要素：`<h1>` から `<h6>` / `<p>`

| 操作 | 構文 |
| --- | --- |
| 適切な見出し階層と段落でコンテンツを構成します。 | `<h1>Title</h1><p>Body</p>` |

```html
<h1>Main Title</h1>
<h2>Section Heading</h2>
<h3>Subsection</h3>
<p>
  This is a paragraph with <strong>bold text</strong> and <em>italic text</em>.
</p>
<p>Another paragraph with a <a href="https://example.com">link</a>.</p>
```

### リスト：`<ul>` / `<ol>` / `<li>`

| 操作 | 構文 |
| --- | --- |
| 情報の整理されたリストを作成します。 | `<ul><li>Item</li></ul>` |

```html
<!-- Unordered list -->
<ul>
  <li>First item</li>
  <li>Second item</li>
  <li>Third item</li>
</ul>

<!-- Ordered list -->
<ol>
  <li>Step 1</li>
  <li>Step 2</li>
  <li>Step 3</li>
</ol>
```

### 画像とメディア：`<img>` / `<video>` / `<audio>`

| 操作 | 構文 |
| --- | --- |
| 適切な属性を使用してマルチメディアコンテンツを埋め込みます。 | `<img src="logo.svg" alt="LabEx">` |

```html
<!-- Image with alt text -->
<img src="image.jpg" alt="Description of image" width="300" />

<!-- Video element -->
<video controls width="400">
  <source src="video.mp4" type="video/mp4" />
  Your browser doesn't support video.
</video>

<!-- Audio element -->
<audio controls>
  <source src="audio.mp3" type="audio/mpeg" />
</audio>
```

### テーブル：`<table>` / `<tr>` / `<td>`

| 操作 | 構文 |
| --- | --- |
| 適切な構造で表形式のデータを表示します。 | `<table><tr><td>Value</td></tr></table>` |

```html
<table>
  <thead>
    <tr>
      <th>Name</th>
      <th>Age</th>
      <th>City</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>John</td>
      <td>25</td>
      <td>New York</td>
    </tr>
  </tbody>
</table>
```

## フォームとユーザー入力

### フォームの構造：`<form>`

| 操作 | 構文 |
| --- | --- |
| ユーザー入力コントロールのコンテナを作成します。 | `<form method="post"><button>Submit</button></form>` |

```html
<form action="/submit" method="POST">
  <label for="name">Name:</label>
  <input type="text" id="name" name="name" required />

  <label for="email">Email:</label>
  <input type="email" id="email" name="email" required />

  <button type="submit">Submit</button>
</form>
```

### 入力タイプ：`type="text"` / `type="email"`

<!-- quick: <input type="email" required> -->

| 操作 | 構文 |
| --- | --- |
| 異なるデータに対して適切な入力タイプを使用します。 | `<input type="email" required>` |

```html
<input type="text" placeholder="Enter your name" />
<input type="email" placeholder="email@example.com" />
<input type="password" placeholder="Password" />
<input type="number" min="1" max="100" />
<input type="date" />
<input type="checkbox" id="agree" />
<input type="radio" name="gender" value="male" />
<input type="file" accept=".jpg,.png" />
```

### フォームコントロール：`<select>` / `<textarea>`

| 操作 | 構文 |
| --- | --- |
| ユーザーが情報を入力するためのさまざまな方法を提供します。 | `<select><option>First</option></select>` |

```html
<select name="country" id="country">
  <option value="">Select a country</option>
  <option value="us">United States</option>
  <option value="ca">Canada</option>
</select>

<textarea
  name="message"
  rows="4"
  cols="50"
  placeholder="Enter your message"
></textarea>
```

## CSS の基本とスタイリング

### CSS セレクタ：`element` / `.class` / `#id`

| 操作 | 構文 |
| --- | --- |
| 異なるセレクタタイプを使用して HTML 要素をターゲットにしてスタイルを設定します。 | `.item { color: teal; }` |

```css
/* Element selector */
h1 {
  color: blue;
  font-size: 2rem;
}

/* Class selector */
.highlight {
  background-color: yellow;
  padding: 10px;
}

/* ID selector */
#header {
  background-color: navy;
  color: white;
}

/* Descendant selector */
.container p {
  line-height: 1.6;
}
```

### ボックスモデル：`margin` / `padding` / `border`

| 操作 | 構文 |
| --- | --- |
| CSS ボックスモデルを使用して、間隔とレイアウトを制御します。 | `.box { box-sizing: border-box; padding: 1rem; }` |

```css
.box {
  width: 300px;
  height: 200px;
  margin: 20px; /* Outside spacing */
  padding: 15px; /* Inside spacing */
  border: 2px solid black; /* Border properties */
}

/* Shorthand properties */
.element {
  margin: 10px 20px; /* top/bottom left/right */
  padding: 10px 15px 20px 25px; /* top right bottom left */
  border-radius: 5px; /* Rounded corners */
}
```

:::quiz webdev-boxmodel-1
CSS の `margin`と`padding` の違いは何ですか？

- [ ] 違いはありません
- [x] Margin は要素の外側のスペース、padding は要素の内側のスペースです
- [ ] Margin は水平方向の間隔、padding は垂直方向の間隔に使用されます
- [ ] Margin は境界線用、padding はコンテンツ用です

Margin は要素の境界線の外側にスペースを作成し（要素間）、padding は要素のコンテンツと境界線の間にスペースを作成します。どちらも間隔に影響しますが、領域が異なります。
:::

### Flexbox: `display: flex`

<!-- quick: display: flex; gap: 1rem; -->

| 操作 | 構文 |
| --- | --- |
| 柔軟でレスポンシブなレイアウトを簡単に作成します。 | `.row { display: flex; gap: 1rem; }` |

```css
.container {
  display: flex;
  justify-content: center; /* Horizontal alignment */
  align-items: center; /* Vertical alignment */
  gap: 20px; /* Space between items */
}

.flex-item {
  flex: 1; /* Equal width items */
}

/* Flexbox direction */
.column-layout {
  display: flex;
  flex-direction: column;
}
```

:::quiz webdev-flexbox-1
Flexbox で`justify-content: center`は何をしますか？

- [x] フレックスアイテムを主軸に沿って中央揃えにします（デフォルトでは水平方向）
- [ ] アイテムを垂直方向に中央揃えにします
- [ ] アイテムを均等に配置します
- [ ] アイテムをストレッチしてスペースを埋めます

`justify-content`は主軸（デフォルトでは水平方向）に沿った配置を制御します。`center`はすべてのフレックスアイテムをコンテナ内で中央に配置します。交差軸（垂直方向）の配置を制御するには `align-items` を使用します。
:::

### Grid レイアウト：`display: grid`

<!-- quick: display: grid; place-items: center; -->

| 操作 | 構文 |
| --- | --- |
| 複雑な二次元レイアウトを作成します。 | `.grid { display: grid; grid-template-columns: repeat(2, 1fr); }` |

```css
.grid-container {
  display: grid;
  grid-template-columns: repeat(3, 1fr); /* 3 equal columns */
  grid-gap: 20px;
  grid-template-areas:
    'header header header'
    'sidebar main main'
    'footer footer footer';
}

.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}
```

## JavaScript の基本とプログラミングの基礎

### 変数：`let` / `const` / `var`

| 操作 | 構文 |
| --- | --- |
| 異なる変数宣言を使用してデータを格納および操作します。 | `const count = 3` |

```javascript
// Modern variable declarations
let name = 'John' // Can be reassigned
const age = 25 // Cannot be reassigned
const colors = ['red', 'blue'] // Array (contents can change)

// Variable types
let message = 'Hello World' // String
let count = 42 // Number
let isActive = true // Boolean
let data = null // Null
let user = {
  // Object
  name: 'Alice',
  email: 'alice@example.com',
}
```

### 関数：`function` / アロー関数

| 操作 | 構文 |
| --- | --- |
| 異なる関数構文を使用して、再利用可能なコードブロックを作成します。 | `const double = x => x * 2` |

```javascript
// Function declaration
function greet(name) {
  return `Hello, ${name}!`
}

// Arrow function
const add = (a, b) => a + b

// Arrow function with block
const calculateArea = (width, height) => {
  const area = width * height
  return area
}

// Function with default parameters
function createUser(name, age = 18) {
  return { name, age }
}
```

### 条件ロジック：`if` / `else` / `switch`

| 操作 | 構文 |
| --- | --- |
| 条件文を使用してプログラムの流れを制御します。 | `const label = active ? 'On' : 'Off'` |

```javascript
// If/else statement
if (age >= 18) {
  console.log('Adult')
} else if (age >= 13) {
  console.log('Teenager')
} else {
  console.log('Child')
}

// Ternary operator
const status = age >= 18 ? 'adult' : 'minor'

// Switch statement
switch (day) {
  case 'Monday':
    console.log('Start of work week')
    break
  case 'Friday':
    console.log('TGIF!')
    break
  default:
    console.log('Regular day')
}
```

### ループ：`for` / `while` / Array メソッド

| 操作 | 構文 |
| --- | --- |
| データを反復処理し、操作を繰り返します。 | `for (const item of items) console.log(item)` |

```javascript
// For loop
for (let i = 0; i < 5; i++) {
  console.log(i)
}

// For...of loop
for (const item of items) {
  console.log(item)
}

// Array methods
const numbers = [1, 2, 3, 4, 5]
numbers.forEach((num) => console.log(num))
const doubled = numbers.map((num) => num * 2)
const evens = numbers.filter((num) => num % 2 === 0)
const sum = numbers.reduce((total, num) => total + num, 0)
```

## DOM 操作とイベント

### 要素の選択：`querySelector` / `getElementById`

<!-- quick: document.querySelector('main') -->

| 操作 | 構文 |
| --- | --- |
| JavaScript で HTML 要素を見つけてアクセスします。 | `document.querySelector('main')` |

```javascript
// Select single elements
const title = document.getElementById('title')
const button = document.querySelector('.btn')
const firstParagraph = document.querySelector('p')

// Select multiple elements
const allButtons = document.querySelectorAll('.btn')
const allParagraphs = document.getElementsByTagName('p')

// Check if element exists
if (button) {
  button.style.color = 'blue'
}
```

### コンテンツの変更：`innerHTML` / `textContent`

| 操作 | 構文 |
| --- | --- |
| HTML 要素の内容と属性を変更します。 | `element.textContent = 'Ready'` |

```javascript
// Change text content
title.textContent = 'New Title'
title.innerHTML = '<strong>Bold Title</strong>'

// Modify attributes
button.setAttribute('disabled', 'true')
const src = image.getAttribute('src')

// Add/remove classes
button.classList.add('active')
button.classList.remove('hidden')
button.classList.toggle('highlighted')
```

### イベント処理：`addEventListener`

| 操作 | 構文 |
| --- | --- |
| ユーザーの操作やブラウザイベントに応答します。 | `button.addEventListener('click', handleClick)` |

```javascript
// Click event
button.addEventListener('click', function () {
  alert('Button clicked!')
})

// Form submit event
form.addEventListener('submit', function (e) {
  e.preventDefault() // Prevent form submission
  const formData = new FormData(form)
  console.log(formData.get('username'))
})

// Keyboard events
document.addEventListener('keydown', function (e) {
  if (e.key === 'Enter') {
    console.log('Enter key pressed')
  }
})
```

### 要素の作成：`createElement` / `appendChild`

| 操作 | 構文 |
| --- | --- |
| 新しい HTML 要素を動的に作成し、追加します。 | `list.appendChild(document.createElement('li'))` |

```javascript
// Create new element
const newDiv = document.createElement('div')
newDiv.textContent = 'New content'
newDiv.className = 'highlight'
// Add to page
document.body.appendChild(newDiv)

// Create list item
const li = document.createElement('li')
li.innerHTML = "<a href='#'>New Link</a>"
document.querySelector('ul').appendChild(li)

// Remove element
const oldElement = document.querySelector('.remove-me')
oldElement.remove()
```

## レスポンシブデザインと CSS メディアクエリ

### ビューポートメタタグ：`viewport`

| 操作 | 構文 |
| --- | --- |
| レスポンシブデザインのために適切なビューポートを設定します。 | `<meta name="viewport" content="width=device-width, initial-scale=1">` |

```html
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
```

```css
/* CSS for responsive images */
img {
  max-width: 100%;
  height: auto;
}

/* Responsive container */
.container {
  width: 100%;
  max-width: 1200px;
  margin: 0 auto;
  padding: 0 20px;
}
```

### メディアクエリ：`@media`

| 操作 | 構文 |
| --- | --- |
| 画面サイズやデバイス機能に基づいて異なるスタイルを適用します。 | `@media (max-width: 40rem) { .grid { display: block; } }` |

```css
/* Mobile first approach */
.grid {
  display: grid;
  grid-template-columns: 1fr; /* Single column on mobile */
  gap: 20px;
}

/* Tablet and up */
@media (min-width: 768px) {
  .grid {
    grid-template-columns: repeat(2, 1fr); /* 2 columns */
  }
}

/* Desktop and up */
@media (min-width: 1024px) {
  .grid {
    grid-template-columns: repeat(3, 1fr); /* 3 columns */
  }
}
```

### 柔軟な単位：`rem` / `em` / `%` / `vw` / `vh`

| 操作 | 構文 |
| --- | --- |
| スケーラブルでレスポンシブなデザインのために相対的な単位を使用します。 | `main { width: min(90vw, 60rem); }` |

```css
/* Relative to root font-size */
h1 {
  font-size: 2rem;
} /* 32px if root is 16px */

/* Relative to parent font-size */
p {
  font-size: 1.2em;
} /* 1.2 times parent size */

/* Percentage based */
.sidebar {
  width: 30%;
} /* 30% of parent width */

/* Viewport units */
.hero {
  height: 100vh; /* Full viewport height */
  width: 100vw; /* Full viewport width */
}
```

### レスポンシブタイポグラフィ：`clamp()`

| 操作 | 構文 |
| --- | --- |
| 画面サイズに合わせてスケーリングする流動的なタイポグラフィを作成します。 | `h1 { font-size: clamp(2rem, 5vw, 4rem); }` |

```css
/* Fluid typography */
h1 {
  font-size: clamp(1.5rem, 4vw, 3rem);
  /* Min: 1.5rem, Preferred: 4vw, Max: 3rem */
}

/* Responsive spacing */
.section {
  padding: clamp(2rem, 5vw, 6rem) clamp(1rem, 3vw, 3rem);
}

/* Container queries (newer browsers) */
@container (min-width: 400px) {
  .card {
    display: flex;
  }
}
```

## デバッグとブラウザ開発者ツール

### コンソールメソッド：`console.log()` / `console.error()`

<!-- quick: console.table(data) -->

| 操作 | 構文 |
| --- | --- |
| コンソール出力を利用してコードをデバッグおよび監視します。 | `console.table(items)` |

```javascript
// Basic logging
console.log('Hello, world!')
console.log('User data:', userData)

// Different log levels
console.info('Information message')
console.warn('Warning message')
console.error('Error message')

// Grouping logs
console.group('User Details')
console.log('Name:', user.name)
console.log('Email:', user.email)
console.groupEnd()
```

### デバッグ技術：`debugger` / ブレークポイント

| 操作 | 構文 |
| --- | --- |
| コードの実行を一時停止して、変数やプログラムの状態を検査します。 | `debugger` |

```javascript
function calculateTotal(items) {
  let total = 0
  debugger // Code will pause here when dev tools open

  for (let item of items) {
    total += item.price
    console.log('Current total:', total)
  }
  return total
}

// Error handling
try {
  const result = riskyFunction()
} catch (error) {
  console.error('Error occurred:', error.message)
}
```

### ブラウザ DevTools: Elements / Console / Network

| 操作 | 構文 |
| --- | --- |
| HTML の検査、JavaScript のデバッグ、ネットワークリクエストの監視にブラウザツールを使用します。 | `Elements / Console / Network` |

```javascript
// Inspect elements in console
$0 // Currently selected element in Elements tab
$1 // Previously selected element

// Query elements from console
$('selector') // Same as document.querySelector
$$('selector') // Same as document.querySelectorAll

// Monitor functions
monitor(functionName) // Log when function is called

// Performance timing
console.time('operation')
// ... some code ...
console.timeEnd('operation')

// Common errors and solutions
// ReferenceError: Variable not defined
// console.log(undefinedVariable); //
```

### エラータイプ：`TypeError` / `ReferenceError`

一般的な JavaScript エラーを理解し、修正方法を学びます。

## 関連リンク

- [HTML チートシート](./html.md)
- [CSS チートシート](./css.md)
- [JavaScript チートシート](./javascript.md)
- [React チートシート](./react.md)
