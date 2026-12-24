---
reference: syntax
title: 'JavaScript チートシート | LabEx'
description: 'この包括的なチートシートで JavaScript プログラミングを学習。JS 構文、ES6+、DOM 操作、async/await、Node.js、最新 Web 開発のクイックリファレンス。'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# JavaScript チートシート

> [ハンズオンラボで JavaScript を学ぶ](https://labex.io/ja/learn/javascript)
>
> ハンズオンラボと実世界のシナリオを通じて JavaScript プログラミングを学びましょう。LabEx は、必須の構文、関数、DOM 操作、非同期プログラミング、最新の ES6+ 機能などを網羅した包括的な JavaScript コースを提供します。効率的な Web 開発とプログラミングワークフローのために JavaScript を習得しましょう。

## 変数とデータ型

### 変数宣言：`let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| 操作 | 構文 |
| --- | --- |
| ブロック スコープ、変更可能 | `let age = 25` |
| 再代入可能 | `age = 26` |
| 再代入不可 | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| オブジェクトのプロパティは変更可能 | `user.age = 30` |
| 関数 スコープ（モダン JS では非推奨） | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
`let`と `const` の主な違いは何ですか？

- [ ] let は関数スコープ、const はブロック スコープである
- [x] let は再代入を許可し、const は再代入を許可しない
- [ ] const は数値にのみ使用でき、let は任意の型に使用できる
- [ ] 違いはない

`let`も `const` もブロック スコープですが、`let`は変数の再代入を許可し、`const`は再代入を防ぎます。ただし、`const` オブジェクトのプロパティは変更可能です。
:::

### プリミティブ型

| 操作 | 構文 |
| --- | --- |
| String | `let message = 'Hello World'` |
| テンプレートリテラル | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| 小数 | `let float = 3.14` |
| 指数表記 | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| 多倍長整数 | `const large = 42n` |

### 型チェック：`typeof`, `instanceof`

<!-- quick: typeof value -->

| 結果 | 構文 |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### 型変換

| 結果 | 構文 |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (二重否定) | `!!'text'` |

## 関数

### 関数宣言

| 操作 | 構文 |
| --- | --- |
| 関数宣言（巻き上げられる） | ``function greet(name) { return `Hello, ${name}!` }`` |
| デフォルトパラメータを持つ関数 | `function multiply(a, b = 1) { return a * b }` |
| Rest パラメータ | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### 関数式とアロー関数

| 操作 | 構文 |
| --- | --- |
| 関数式 | `const add = function (a, b) { return a + b }` |
| アロー関数（簡潔） | `const subtract = (a, b) => a - b` |
| ブロック本体を持つアロー関数 | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
アロー関数の主な特徴は何ですか？

- [ ] 関数宣言のように巻き上げられる
- [ ] 独自の `this` バインディングを持つ
- [x] 囲むスコープから `this` を継承する
- [ ] 値を返すことができない

アロー関数は独自の `this`バインディングを持ちません。代わりに、レキシカル（囲む）スコープから`this` を継承するため、コンテキストを保持したいコールバックやイベントハンドラで役立ちます。
:::

### 高階関数

| 操作 | 構文 |
| --- | --- |
| 関数を返す関数 | `const multiplyBy = n => x => n * x` |
| パラメータとしての関数 | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// 関数を返す関数
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// パラメータとしての関数
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## 配列とオブジェクト

### 配列メソッド：`map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| 操作 | 構文 |
| --- | --- |
| 各要素を変換 | `[1, 2, 3].map(x => x * 2)` |
| 要素をフィルタリング | `[1, 2, 3].filter(x => x % 2 === 0)` |
| 単一の値に集約 | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| メソッドの連鎖 | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
`filter()` は何を返しますか？

- [x] テストに合格した要素を持つ新しい配列
- [ ] テストに合格した最初の要素
- [ ] 配列から集約された単一の値
- [ ] インプレースで変更された元の配列

`filter()` メソッドは、提供された関数によって実装されたテストに合格したすべての要素を含む新しい配列を作成します。元の配列は変更されません。
:::

### 配列ユーティリティ：`find()`, `includes()`, `sort()`

| 操作 | 構文 |
| --- | --- |
| 要素の検索 | `[12, 34, 50].find(x => x > 30)` |
| 配列が値を含むかどうかの確認 | `[1, 2, 3].includes(2)` |
| 配列のソート | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// 要素の検索
const user = users.find((u) => u.age > 30)

// 配列が値を含むかどうかの確認
;[1, 2, 3].includes(2) // true

// 配列のソート
const sorted = users.sort((a, b) => a.age - b.age)
```

### オブジェクトの作成と操作

| 操作 | 構文 |
| --- | --- |
| オブジェクトリテラル | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| オブジェクトの割り当て | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### 分割代入 (Destructuring Assignment)

<!-- quick: const { name } = user; -->

| 操作 | 構文 |
| --- | --- |
| 配列の分割代入 | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| オブジェクトの分割代入 | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| 関数パラメータの分割代入 | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## DOM 操作

### 要素の選択：`querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| 操作 | 構文 |
| --- | --- |
| ID による選択 | `const header = document.getElementById('main-header')` |
| CSS セレクタによる選択（最初のマッチ） | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| 複数の要素の選択 | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| NodeList を Array に変換 | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
`querySelector()`と `querySelectorAll()` の違いは何ですか？

- [ ] 違いはない
- [ ] querySelector の方が速い
- [x] querySelector は最初に一致した要素を返し、querySelectorAll は一致したすべての要素を返す
- [ ] querySelector は ID に使用され、querySelectorAll はクラスに使用される

`querySelector()`は CSS セレクタに一致する最初の要素を返し、`querySelectorAll()`は一致するすべての要素を含む NodeList を返します。1 つの要素が必要な場合は `querySelector()`を、複数の要素が必要な場合は`querySelectorAll()` を使用します。
:::

### 要素の変更

| 操作 | 構文 |
| --- | --- |
| テキストコンテンツの変更 | `element.textContent = 'New text'` |
| HTML | `element.innerHTML = 'Bold text'` |
| 属性の変更 | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| クラスの変更 | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### 要素の作成と挿入

| 操作 | 構文 |
| --- | --- |
| 新しい要素の作成 | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| 要素の挿入 | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| 最初に挿入 | `parent.prepend(div)` |
| 最後に挿入 | `parent.append(div)` |
| div の前に挿入 | `div.before(newElement)` |
| div の後に挿入 | `div.after(newElement)` |

### 要素のスタイリング

| 操作 | 構文 |
| --- | --- |
| 直接的なスタイルの変更 | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| 複数のスタイルの設定 | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| 計算されたスタイルの取得 | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## イベント処理

### イベントリスナーの追加

| 操作 | 構文 |
| --- | --- |
| 基本的なイベントリスナー | `button.addEventListener('click', handleClick)` |
| アロー関数によるイベントハンドラ | `button.addEventListener('click', e => e.preventDefault())` |
| オプション付きのイベントリスナー | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// 基本的なイベントリスナー
button.addEventListener('click', function (event) {
  console.log('Button clicked!')
})

// アロー関数によるイベントハンドラ
button.addEventListener('click', (e) => {
  e.preventDefault() // デフォルトの動作を防止
  console.log('Clicked:', e.target)
})

// オプション付きのイベントリスナー
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### イベントの種類とプロパティ

| 操作 | 構文 |
| --- | --- |
| マウスイベント | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| キーボードイベント | `input.addEventListener('keydown', e => console.log(e.key))` |
| フォームイベント | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Key pressed:', e.key)
  if (e.key === 'Enter') {
    // Enter キーの処理
  }
})
```

### イベント委任 (Event Delegation)

| 操作 | 構文 |
| --- | --- |
| 親要素でのイベント委任 | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| イベントリスナーの削除 | `button.removeEventListener('click', handleClick)` |

```javascript
// 親要素でのイベント委任
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('List item clicked:', e.target.textContent)
  }
})

// イベントリスナーの削除
function handleClick(e) {
  console.log('Clicked')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### カスタムイベント

| 操作 | 構文 |
| --- | --- |
| カスタムイベントの作成 | `const login = new CustomEvent('userLogin', { detail: user })` |
| カスタムイベントのリスニング | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| イベントのディスパッチ | `element.dispatchEvent(login)` |

```javascript
// カスタムイベントの作成
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// カスタムイベントのリスニング
element.addEventListener('userLogin', (e) => {
  console.log('User logged in:', e.detail.username)
})

// イベントのディスパッチ
element.dispatchEvent(customEvent)
```

## 非同期プログラミング

### Promise: `Promise`, `then()`, `catch()`

| 操作 | 構文 |
| --- | --- |
| Promise の作成 | `const result = Promise.resolve('Hello')` |
| Promise の使用 | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Promise の作成
const fetchData = new Promise((resolve, reject) => {
  setTimeout(() => {
    const success = true
    if (success) {
      resolve({ data: 'Hello World' })
    } else {
      reject(new Error('Failed to fetch'))
    }
  }, 1000)
})

// Promise の使用
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Done'))
```

### Async/Await: `async`, `await`

| 操作 | 構文 |
| --- | --- |
| Async 関数 | `async function load() { return fetch('/api/data') }` |
| async 関数の使用 | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Async 関数
async function getData() {
  try {
    const response = await fetch('/api/data')
    const data = await response.json()
    return data
  } catch (error) {
    console.error('Error:', error)
    throw error
  }
}

// async 関数の使用
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### Fetch API: `fetch()`

| 操作 | 構文 |
| --- | --- |
| GET リクエスト | `fetch('/api/users').then(r => r.json())` |
| POST リクエスト | `fetch('/api/users', { method: 'POST', body: formData })` |

```javascript
fetch('/api/users', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({ name: 'John', age: 30 }),
})
  .then((response) => response.json())
  .then((data) => console.log(data))
```

### Promise ユーティリティ：`Promise.all()`, `Promise.race()`

| 操作 | 構文 |
| --- | --- |
| すべての Promise が解決されるのを待つ | `Promise.all(promises)` |
| 最初に成功または失敗した Promise | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// すべての Promise が解決されるのを待つ
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Users:', users)
    console.log('Posts:', posts)
  })

// Race - 最初に解決した Promise が勝つ
Promise.race(promises).then((firstResponse) => console.log('First response'))
```

## ES6+ モダン機能

### テンプレートリテラルとスプレッド演算子

| 操作 | 構文 |
| --- | --- |
| テンプレートリテラル | `` const message = `Hello, ${user.name}!` `` |
| 複数行文字列 | `` const text = `first\nsecond` `` |
| スプレッド演算子 | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// テンプレートリテラル
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// 複数行文字列
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### クラスとモジュール

| 操作 | 構文 |
| --- | --- |
| ES6 クラス | `class Person { constructor(name) { this.name = name } }` |
| 継承 | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 クラス
class Person {
  constructor(name, age) {
    this.name = name
    this.age = age
  }

  greet() {
    return `Hi, I'm ${this.name}`
  }

  static createAnonymous() {
    return new Person('Anonymous', 0)
  }
}

// 継承
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## エラー処理

### Try/Catch/Finally

| 操作 | 構文 |
| --- | --- |
| 基本的なエラー処理 | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| 非同期エラー処理 | `getData().catch(console.error)` |

```javascript
// 基本的なエラー処理
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Error occurred:', error.message)
} finally {
  console.log('Cleanup code runs here')
}

// 非同期エラー処理
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Async error:', error)
    throw error // 必要に応じて再スロー
  }
}
```

### カスタムエラーとデバッグ

| 操作 | 構文 |
| --- | --- |
| カスタムエラークラス | `class ValidationError extends Error {}` |
| カスタムエラーのスロー | `throw new ValidationError('Invalid email')` |
| コンソールデバッグメソッド | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// カスタムエラークラス
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// カスタムエラーのスロー
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Invalid email format', 'email')
  }
}
```

## ローカルストレージと JSON

### LocalStorage API

| 操作 | 構文 |
| --- | --- |
| データの保存 | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| データの取得 | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| データの削除 | `localStorage.removeItem('username')` |
| すべてのアイテムを削除 | `localStorage.clear()` |
| キーの存在確認 | `localStorage.getItem('username') !== null` |

### JSON 操作

<!-- quick: JSON.stringify(data, null, 2) -->

| 操作 | 構文 |
| --- | --- |
| JavaScript オブジェクトから JSON 文字列へ | `const jsonString = JSON.stringify(user)` |
| JSON 文字列から JavaScript オブジェクトへ | `const userObj = JSON.parse(jsonString)` |
| カスタムの replacer/reviver を使用した JSON | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// JSON 解析エラーの処理
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Invalid JSON:', error.message)
}
```

## 正規表現

### パターンの作成とテスト

| 操作 | 構文 |
| --- | --- |
| 正規表現リテラル | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| RegExp コンストラクタ | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| test メソッド | `emailRegex.test('user@example.com')` |
| match メソッド | `'Call 123-456-7890'.match(phoneRegex)` |
| グローバル検索 | `'Call 123-456-7890'.match(/\d+/g)` |

### 正規表現を使用した文字列メソッド

| 操作 | 構文 |
| --- | --- |
| 正規表現による置換 | `'Hello World 123'.replace(/\d+/g, '')` |
| 正規表現による分割 | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| search メソッド | `'Hello World 123'.search(/\d+/)` |

```javascript
// 一般的なパターン
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## JavaScript のセットアップと環境

### ブラウザコンソール

| 操作 | 構文 |
| --- | --- |
| コンソールタブに移動 | `console.log('Hello JavaScript!')` |
| 直接コードをテスト | `console.log(5 + 10)` |
| HTML へのスクリプトの組み込み | `<script type="module" src="app.js"></script>` |

### Node.js 環境

| 操作 | 構文 |
| --- | --- |
| インストールの確認 | `node --version` |
| npm | `npm --version` |
| JavaScriptファイルの実行 | `node script.js` |
| npmプロジェクトの初期化 | `npm init -y` |
| パッケージのインストール | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### モダン開発ツール

| 操作 | 構文 |
| --- | --- |
| start | `npm start` |
| test | `npm test` |
| build | `npm run build` |
| Babel | `npm install --save-dev @babel/core @babel/preset-env` |

```json
{
  "scripts": {
    "start": "node index.js",
    "test": "jest",
    "build": "webpack"
  }
}
```

## ベストプラクティスとパフォーマンス

### パフォーマンス最適化

| 操作 | 構文 |
| --- | --- |
| デバウンスされた関数の使用 | `const debouncedSearch = debounce(searchFunction, 300)` |
| 効率的な DOM クエリ | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// 頻繁なイベントのためのデバウンス
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// デバウンスされた関数の使用
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### コードの整理と標準

| 操作 | 構文 |
| --- | --- |
| 厳格モードの使用 | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// 関数ドキュメント
/**
 * 長方形の面積を計算します
 * @param {number} width - 長方形の幅
 * @param {number} height - 長方形の高さ
 * @returns {number} 長方形の面積
 */
function calculateArea(width, height) {
  return width * height
}
```

## JavaScript コードのテスト

### Jest による単体テスト

| 操作 | 構文 |
| --- | --- |
| Jest | `npm install --save-dev jest` |
| toBe | `expect(add(1, 2)).toBe(3)` |
| test | `npm test` |

```javascript
// math.js
export function add(a, b) {
  return a + b
}

export function multiply(a, b) {
  return a * b
}
```

```javascript
// math.test.js
import { add, multiply } from './math.js'

test('adds 1 + 2 to equal 3', () => {
  expect(add(1, 2)).toBe(3)
})

test('multiplies 3 * 4 to equal 12', () => {
  expect(multiply(3, 4)).toBe(12)
})
```

### ブラウザテストとデバッグ

| 操作 | 構文 |
| --- | --- |
| ブレークポイントの設定 | `debugger` |
| デバッグのためのコンソールメソッド | `console.log('Variable value:', variable)` |
| assert | `console.assert(x > 0, 'x は正であるべき')` |
| trace | `console.trace('関数呼び出しスタック')` |
| パフォーマンス測定 | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| パフォーマンスエントリの確認 | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// パフォーマンス測定
performance.mark('start')
// ... 測定するコード
performance.mark('end')
performance.measure('operation', 'start', 'end')

// パフォーマンスエントリの確認
const measurements = performance.getEntriesByType('measure')
```

## 関連リンク

- [HTML チートシート](./html.md)
- [CSS チートシート](./css.md)
- [React チートシート](./react.md)
- [Web 開発チートシート](./web-development.md)
- [正規表現チートシート](./regex.md)
