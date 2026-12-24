---
reference: syntax
title: 'JavaScript 速查表 | LabEx'
description: '查看变量类型、转换数组、解构对象，或根据选择器查找 DOM 元素。下表中的 ids 是一个数字数组。'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# JavaScript 速查表

> [通过实践实验室学习 JavaScript](https://labex.io/zh/learn/javascript)
>
> 通过实践实验室和真实场景学习 JavaScript 编程。LabEx 提供全面的 JavaScript 课程，涵盖基本语法、函数、DOM 操作、异步编程和现代 ES6+ 特性。掌握 JavaScript，实现高效的 Web 开发和编程工作流程。

## 变量和数据类型

### 变量声明：`let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| 操作 | 语法 |
| --- | --- |
| 块级作用域，可变 | `let age = 25` |
| 可以重新赋值 | `age = 26` |
| 禁止重新赋值 | `const PI = 3.14159` |
| 创建对象 | `const user = { name: 'Alice' }` |
| 对象属性可以修改 | `user.age = 30` |
| 函数作用域（现代 JavaScript 中应避免使用） | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
`let` 和 `const` 的主要区别是什么？

- [ ] let 是函数作用域，const 是块级作用域
- [x] let 允许重新赋值，const 不允许重新赋值
- [ ] const 只能用于数字，let 可用于任何类型
- [ ] 没有区别

`let` 和 `const` 都是块级作用域，但 `let` 允许你重新给变量赋值，而 `const` 禁止重新赋值。然而，`const` 对象仍然可以修改其属性。
:::

### 原始类型 (Primitive Types)

| 操作 | 语法 |
| --- | --- |
| 字符串 (String) | `let message = 'Hello World'` |
| 模板字符串 | `` const greeting = `Welcome ${name}` `` |
| 数字 (Number) | `let integer = 42` |
| 小数 | `let float = 3.14` |
| 科学计数法 | `let scientific = 2e5` |
| 布尔值 (Boolean) | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| 大整数 | `const large = 42n` |

### 类型检查：`typeof`, `instanceof`

<!-- quick: typeof value -->

| 结果 | 语法 |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### 类型转换 (Type Conversion)

| 结果 | 语法 |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (双重否定) | `!!'text'` |

## 函数 (Functions)

### 函数声明 (Function Declarations)

| 操作 | 语法 |
| --- | --- |
| 函数声明（可提升） | ``function greet(name) { return `Hello, ${name}!` }`` |
| 带有默认参数的函数 | `function multiply(a, b = 1) { return a * b }` |
| 剩余参数 (Rest parameters) | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### 函数表达式和箭头函数 (Function Expressions & Arrow Functions)

| 操作 | 语法 |
| --- | --- |
| 函数表达式 | `const add = function (a, b) { return a + b }` |
| 箭头函数（简洁） | `const subtract = (a, b) => a - b` |
| 带有块体的箭头函数 | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
箭头函数的一个关键特性是什么？

- [ ] 它们像函数声明一样被提升
- [ ] 它们有自己的 `this` 绑定
- [x] 它们从封闭作用域继承 `this`
- [ ] 它们不能返回值

箭头函数没有自己的 `this` 绑定。相反，它们从词法（封闭）作用域继承 `this`，这使得它们在回调和事件处理程序中非常有用，因为可以保留上下文。
:::

### 高阶函数 (Higher-Order Functions)

| 操作 | 语法 |
| --- | --- |
| 返回一个函数的函数 | `const multiplyBy = n => x => n * x` |
| 作为参数的函数 | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// 返回一个函数的函数
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// 作为参数的函数
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## 数组和对象 (Arrays & Objects)

### 数组方法：`map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| 操作 | 语法 |
| --- | --- |
| 转换每个元素 | `[1, 2, 3].map(x => x * 2)` |
| 过滤元素 | `[1, 2, 3].filter(x => x % 2 === 0)` |
| 归约为单个值 | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| 方法链式调用 | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
`filter()` 返回什么？

- [x] 一个包含通过测试元素的新数组
- [ ] 通过测试的第一个元素
- [ ] 从数组中归约出的单个值
- [ ] 原地修改的原始数组

`filter()` 方法创建一个新数组，其中包含通过所提供的函数实现的测试的所有元素。它不会修改原始数组。
:::

### 数组工具：`find()`, `includes()`, `sort()`

| 操作 | 语法 |
| --- | --- |
| 查找元素 | `[12, 34, 50].find(x => x > 30)` |
| 检查数组是否包含某个值 | `[1, 2, 3].includes(2)` |
| 排序数组 | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// 查找元素
const user = users.find((u) => u.age > 30)

// 检查数组是否包含某个值
;[1, 2, 3].includes(2) // true

// 排序数组
const sorted = users.sort((a, b) => a.age - b.age)
```

### 对象创建和操作

| 操作 | 语法 |
| --- | --- |
| 对象字面量 | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| 对象赋值 | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### 解构赋值 (Destructuring Assignment)

<!-- quick: const { name } = user; -->

| 操作 | 语法 |
| --- | --- |
| 数组解构 | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| 对象解构 | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| 函数参数解构 | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## DOM 操作

### 元素选择：`querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| 操作 | 语法 |
| --- | --- |
| 按 ID 选择 | `const header = document.getElementById('main-header')` |
| 按 CSS 选择器选择（第一个匹配项） | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| 选择多个元素 | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| 将 NodeList 转换为 Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
`querySelector()` 和 `querySelectorAll()` 有什么区别？

- [ ] 没有区别
- [ ] querySelector 更快
- [x] querySelector 返回第一个匹配的元素，querySelectorAll 返回所有匹配的元素
- [ ] querySelector 用于 ID，querySelectorAll 用于类

`querySelector()` 返回匹配 CSS 选择器的第一个元素，而 `querySelectorAll()` 返回一个包含所有匹配元素的 NodeList。当你需要一个元素时使用 `querySelector()`，需要多个元素时使用 `querySelectorAll()`。
:::

### 元素修改

| 操作 | 语法 |
| --- | --- |
| 更改文本内容 | `element.textContent = '新文本'` |
| HTML | `element.innerHTML = '粗体文本'` |
| 修改属性 | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| 更改类名 | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### 创建和插入元素

| 操作 | 语法 |
| --- | --- |
| 创建新元素 | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| 插入元素 | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| 插入到开头 | `parent.prepend(div)` |
| 插入到末尾 | `parent.append(div)` |
| 插入到 div 之前 | `div.before(newElement)` |
| 插入到 div 之后 | `div.after(newElement)` |

### 样式化元素

| 操作 | 语法 |
| --- | --- |
| 直接修改样式 | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| 设置多个样式 | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| 获取计算后的样式 | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## 事件处理 (Event Handling)

### 添加事件监听器

| 操作 | 语法 |
| --- | --- |
| 基本事件监听器 | `button.addEventListener('click', handleClick)` |
| 箭头函数事件处理程序 | `button.addEventListener('click', e => e.preventDefault())` |
| 带有选项的事件监听器 | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// 基本事件监听器
button.addEventListener('click', function (event) {
  console.log('按钮被点击了！')
})

// 箭头函数事件处理程序
button.addEventListener('click', (e) => {
  e.preventDefault() // 阻止默认行为
  console.log('点击：', e.target)
})

// 带有选项的事件监听器
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### 事件类型和属性

| 操作 | 语法 |
| --- | --- |
| 鼠标事件 | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| 键盘事件 | `input.addEventListener('keydown', e => console.log(e.key))` |
| 表单事件 | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('按键：', e.key)
  if (e.key === 'Enter') {
    // 处理回车键
  }
})
```

### 事件委托 (Event Delegation)

| 操作 | 语法 |
| --- | --- |
| 在父元素上进行事件委托 | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| 移除事件监听器 | `button.removeEventListener('click', handleClick)` |

```javascript
// 在父元素上进行事件委托
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('列表项被点击：', e.target.textContent)
  }
})

// 移除事件监听器
function handleClick(e) {
  console.log('被点击')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### 自定义事件 (Custom Events)

| 操作 | 语法 |
| --- | --- |
| 创建自定义事件 | `const login = new CustomEvent('userLogin', { detail: user })` |
| 监听自定义事件 | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| 派发事件 | `element.dispatchEvent(login)` |

```javascript
// 创建自定义事件
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// 监听自定义事件
element.addEventListener('userLogin', (e) => {
  console.log('用户已登录：', e.detail.username)
})

// 派发事件
element.dispatchEvent(customEvent)
```

## 异步编程 (Asynchronous Programming)

### Promises: `Promise`, `then()`, `catch()`

| 操作 | 语法 |
| --- | --- |
| 创建一个 Promise | `const result = Promise.resolve('Hello')` |
| 使用 Promise | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// 创建一个 Promise
const fetchData = new Promise((resolve, reject) => {
  setTimeout(() => {
    const success = true
    if (success) {
      resolve({ data: 'Hello World' })
    } else {
      reject(new Error('获取失败'))
    }
  }, 1000)
})

// 使用 Promise
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('完成'))
```

### Async/Await: `async`, `await`

| 操作 | 语法 |
| --- | --- |
| Async 函数 | `async function load() { return fetch('/api/data') }` |
| 使用 async 函数 | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Async 函数
async function getData() {
  try {
    const response = await fetch('/api/data')
    const data = await response.json()
    return data
  } catch (error) {
    console.error('错误：', error)
    throw error
  }
}

// 使用 async 函数
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### Fetch API: `fetch()`

| 操作 | 语法 |
| --- | --- |
| GET 请求 | `fetch('/api/users').then(r => r.json())` |
| POST 请求 | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Promise 工具：`Promise.all()`, `Promise.race()`

| 操作 | 语法 |
| --- | --- |
| 等待所有 Promise 解析 | `Promise.all(promises)` |
| 采用最先完成或拒绝的 Promise 的结果 | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// 等待所有 Promise 解析
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('用户：', users)
    console.log('帖子：', posts)
  })

// Race - 第一个解析的 Promise 获胜
Promise.race(promises).then((firstResponse) => console.log('第一个响应'))
```

## ES6+ 现代特性

### 模板字面量和扩展运算符 (Template Literals & Spread Operator)

| 操作 | 语法 |
| --- | --- |
| 模板字面量 | `` const message = `Hello, ${user.name}!` `` |
| 多行字符串 | `` const text = `first\nsecond` `` |
| 扩展运算符 | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// 模板字面量
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// 多行字符串
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### 类和模块 (Classes & Modules)

| 操作 | 语法 |
| --- | --- |
| ES6 类 | `class Person { constructor(name) { this.name = name } }` |
| 继承 | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 类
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

// 继承
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## 错误处理 (Error Handling)

### Try/Catch/Finally

| 操作 | 语法 |
| --- | --- |
| 基本错误处理 | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| 异步错误处理 | `getData().catch(console.error)` |

```javascript
// 基本错误处理
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('发生错误：', error.message)
} finally {
  console.log('清理代码在此处运行')
}

// 异步错误处理
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('异步错误：', error)
    throw error // 如果需要，重新抛出
  }
}
```

### 自定义错误和调试

| 操作 | 语法 |
| --- | --- |
| 自定义错误类 | `class ValidationError extends Error {}` |
| 抛出自定义错误 | `throw new ValidationError('Invalid email')` |
| Console 调试方法 | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// 自定义错误类
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// 抛出自定义错误
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('无效的电子邮件格式', 'email')
  }
}
```

## 本地存储和 JSON (Local Storage & JSON)

### LocalStorage API

| 操作 | 语法 |
| --- | --- |
| 存储数据 | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| 检索数据 | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| 移除数据 | `localStorage.removeItem('username')` |
| 移除所有项 | `localStorage.clear()` |
| 检查键是否存在 | `localStorage.getItem('username') !== null` |

### JSON 操作

<!-- quick: JSON.stringify(data, null, 2) -->

| 操作 | 语法 |
| --- | --- |
| JavaScript 对象转 JSON 字符串 | `const jsonString = JSON.stringify(user)` |
| JSON 字符串转 JavaScript 对象 | `const userObj = JSON.parse(jsonString)` |
| 带有自定义 replacer/reviver 的 JSON | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// 处理 JSON 解析错误
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('无效的 JSON:', error.message)
}
```

## 正则表达式 (Regular Expressions)

### 创建和测试模式

| 操作 | 语法 |
| --- | --- |
| Regex 字面量 | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| RegExp 构造函数 | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| test 方法 | `emailRegex.test('user@example.com')` |
| match 方法 | `'Call 123-456-7890'.match(phoneRegex)` |
| 全局搜索 | `'Call 123-456-7890'.match(/\d+/g)` |

### 带正则表达式的字符串方法

| 操作 | 语法 |
| --- | --- |
| 使用正则表达式替换 | `'Hello World 123'.replace(/\d+/g, '')` |
| 使用正则表达式分割 | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| search 方法 | `'Hello World 123'.search(/\d+/)` |

```javascript
// 常见模式
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## JavaScript 设置和环境

### 浏览器控制台 (Browser Console)

| 操作 | 语法 |
| --- | --- |
| 转到 Console 标签页 | `console.log('Hello JavaScript!')` |
| 直接测试代码 | `console.log(5 + 10)` |
| 在 HTML 中包含脚本 | `<script type="module" src="app.js"></script>` |

### Node.js 环境

| 操作 | 语法 |
| --- | --- |
| 检查安装情况 | `node --version` |
| npm | `npm --version` |
| 运行 JavaScript 文件 | `node script.js` |
| 初始化 npm 项目 | `npm init -y` |
| 安装包 | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### 现代开发工具

| 操作 | 语法 |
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

## 最佳实践和性能

### 性能优化

| 操作 | 语法 |
| --- | --- |
| 使用防抖函数 | `const debouncedSearch = debounce(searchFunction, 300)` |
| 高效的 DOM 查询 | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// 防抖 (Debouncing) 频繁事件
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// 使用防抖函数
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### 代码组织和标准

| 操作 | 语法 |
| --- | --- |
| 使用严格模式 | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// 函数文档
/**
 * 计算矩形的面积
 * @param {number} width - 矩形的宽度
 * @param {number} height - 矩形的高度
 * @returns {number} 矩形的面积
 */
function calculateArea(width, height) {
  return width * height
}
```

## 测试 JavaScript 代码

### 使用 Jest 进行单元测试

| 操作 | 语法 |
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

### 浏览器测试和调试

| 操作 | 语法 |
| --- | --- |
| 设置断点 | `debugger` |
| Console 调试方法 | `console.log('变量值：', variable)` |
| assert | `console.assert(x > 0, 'x 应该是正数')` |
| trace | `console.trace('函数调用堆栈')` |
| 性能计时 | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| 检查性能条目 | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// 性能计时
performance.mark('start')
// ... 要测量的代码
performance.mark('end')
performance.measure('operation', 'start', 'end')

// 检查性能条目
const measurements = performance.getEntriesByType('measure')
```

## 相关链接

- [HTML 速查表](./html.md)
- [CSS 速查表](./css.md)
- [React 速查表](./react.md)
- [Web 开发速查表](./web-development.md)
- [正则表达式速查表](./regex.md)
