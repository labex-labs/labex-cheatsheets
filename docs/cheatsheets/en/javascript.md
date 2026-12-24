---
reference: syntax
title: 'JavaScript Cheat Sheet | LabEx'
description: 'Check a value’s type, transform arrays, read object properties and select elements in the DOM. The examples use modern JavaScript.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# JavaScript Cheat Sheet

> [Learn JavaScript with Hands-On Labs](https://labex.io/learn/javascript)
>
> Learn JavaScript programming through hands-on labs and real-world scenarios. LabEx provides comprehensive JavaScript courses covering essential syntax, functions, DOM manipulation, asynchronous programming, and modern ES6+ features. Master JavaScript for efficient web development and programming workflows.

## Variables & Data Types

### Variable Declarations: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Task | Syntax |
| --- | --- |
| Declare a block-scoped variable | `let age = 25` |
| Reassign a value | `age = 26` |
| Prevent reassignment | `const PI = 3.14159` |
| Create an object | `const user = { name: 'Alice' }` |
| Update a property | `user.age = 30` |
| Function-scoped (avoid in modern JS) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
What is the main difference between `let` and `const`?

- [ ] let is function-scoped, const is block-scoped
- [x] let allows reassignment, const does not allow reassignment
- [ ] const can only be used for numbers, let can be used for any type
- [ ] There is no difference

Both `let` and `const` are block-scoped, but `let` allows you to reassign the variable, while `const` prevents reassignment. However, `const` objects can still have their properties modified.
:::

### Primitive Types

| Task | Syntax |
| --- | --- |
| String | `let message = 'Hello World'` |
| Template literal | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Decimal | `let float = 3.14` |
| Scientific notation | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| BigInt | `const large = 42n` |

### Type Checking: `typeof`, `instanceof`

<!-- quick: typeof value -->

| Result | Syntax |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Type Conversion

| Result | Syntax |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (double negation) | `!!'text'` |

## Functions

### Function Declarations

| Task | Syntax |
| --- | --- |
| Function declaration (hoisted) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Function with default parameters | `function multiply(a, b = 1) { return a * b }` |
| Rest parameters | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Function Expressions & Arrow Functions

| Task | Syntax |
| --- | --- |
| Function expression | `const add = function (a, b) { return a + b }` |
| Arrow function (concise) | `const subtract = (a, b) => a - b` |
| Arrow function with block body | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
What is a key characteristic of arrow functions?

- [ ] They are hoisted like function declarations
- [ ] They have their own `this` binding
- [x] They inherit `this` from the enclosing scope
- [ ] They cannot return values

Arrow functions do not have their own `this` binding. Instead, they inherit `this` from the lexical (enclosing) scope, which makes them useful for callbacks and event handlers where you want to preserve the context.
:::

### Higher-Order Functions

| Task | Syntax |
| --- | --- |
| Function that returns a function | `const multiplyBy = n => x => n * x` |
| Function as parameter | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Function that returns a function
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Function as parameter
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Arrays & Objects

### Array Methods: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Task | Syntax |
| --- | --- |
| Transform each element | `[1, 2, 3].map(x => x * 2)` |
| Filter elements | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Reduce to single value | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Chain methods | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
What does `filter()` return?

- [x] A new array with elements that pass the test
- [ ] The first element that passes the test
- [ ] A single value reduced from the array
- [ ] The original array modified in place

The `filter()` method creates a new array containing all elements that pass the test implemented by the provided function. It does not modify the original array.
:::

### Array Utilities: `find()`, `includes()`, `sort()`

| Task | Syntax |
| --- | --- |
| Find element | `[12, 34, 50].find(x => x > 30)` |
| Check if array includes value | `[1, 2, 3].includes(2)` |
| Sort array | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Find element
const user = users.find((u) => u.age > 30)

// Check if array includes value
;[1, 2, 3].includes(2) // true

// Sort array
const sorted = users.sort((a, b) => a.age - b.age)
```

### Object Creation & Manipulation

| Task | Syntax |
| --- | --- |
| Object literal | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Object assignment | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Destructuring Assignment

<!-- quick: const { name } = user; -->

| Task | Syntax |
| --- | --- |
| Array destructuring | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Object destructuring | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Function parameter destructuring | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## DOM Manipulation

### Element Selection: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Task | Syntax |
| --- | --- |
| Select by ID | `const header = document.getElementById('main-header')` |
| Select by CSS selector (first match) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Select multiple elements | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| Convert NodeList to Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
What is the difference between `querySelector()` and `querySelectorAll()`?

- [ ] There is no difference
- [ ] querySelector is faster
- [x] querySelector returns the first matching element, querySelectorAll returns all matching elements
- [ ] querySelector works with IDs, querySelectorAll works with classes

`querySelector()` returns the first element that matches the CSS selector, while `querySelectorAll()` returns a NodeList containing all matching elements. Use `querySelector()` when you need one element, and `querySelectorAll()` when you need multiple.
:::

### Element Modification

| Task | Syntax |
| --- | --- |
| Change text content | `element.textContent = 'New text'` |
| HTML | `element.innerHTML = 'Bold text'` |
| Modify attributes | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Change classes | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Creating & Inserting Elements

| Task | Syntax |
| --- | --- |
| Create new element | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Insert elements | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Insert at beginning | `parent.prepend(div)` |
| Insert at end | `parent.append(div)` |
| Insert before div | `div.before(newElement)` |
| Insert after div | `div.after(newElement)` |

### Styling Elements

| Task | Syntax |
| --- | --- |
| Direct style modification | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Set multiple styles | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Get computed styles | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Event Handling

### Adding Event Listeners

| Task | Syntax |
| --- | --- |
| Basic event listener | `button.addEventListener('click', handleClick)` |
| Arrow function event handler | `button.addEventListener('click', e => e.preventDefault())` |
| Event listener with options | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Basic event listener
button.addEventListener('click', function (event) {
  console.log('Button clicked!')
})

// Arrow function event handler
button.addEventListener('click', (e) => {
  e.preventDefault() // Prevent default behavior
  console.log('Clicked:', e.target)
})

// Event listener with options
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Event Types & Properties

| Task | Syntax |
| --- | --- |
| Mouse events | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| Keyboard events | `input.addEventListener('keydown', e => console.log(e.key))` |
| Form events | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Key pressed:', e.key)
  if (e.key === 'Enter') {
    // Handle enter key
  }
})
```

### Event Delegation

| Task | Syntax |
| --- | --- |
| Event delegation on parent element | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Removing event listeners | `button.removeEventListener('click', handleClick)` |

```javascript
// Event delegation on parent element
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('List item clicked:', e.target.textContent)
  }
})

// Removing event listeners
function handleClick(e) {
  console.log('Clicked')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Custom Events

| Task | Syntax |
| --- | --- |
| Create custom event | `const login = new CustomEvent('userLogin', { detail: user })` |
| Listen for custom event | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Dispatch event | `element.dispatchEvent(login)` |

```javascript
// Create custom event
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Listen for custom event
element.addEventListener('userLogin', (e) => {
  console.log('User logged in:', e.detail.username)
})

// Dispatch event
element.dispatchEvent(customEvent)
```

## Asynchronous Programming

### Promises: `Promise`, `then()`, `catch()`

| Task | Syntax |
| --- | --- |
| Creating a promise | `const result = Promise.resolve('Hello')` |
| Using promises | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Creating a promise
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

// Using promises
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Done'))
```

### Async/Await: `async`, `await`

| Task | Syntax |
| --- | --- |
| Async function | `async function load() { return fetch('/api/data') }` |
| Using async function | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Async function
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

// Using async function
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### Fetch API: `fetch()`

| Task | Syntax |
| --- | --- |
| GET request | `fetch('/api/users').then(r => r.json())` |
| POST request | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Promise Utilities: `Promise.all()`, `Promise.race()`

| Task | Syntax |
| --- | --- |
| Wait for all promises to resolve | `Promise.all(promises)` |
| First promise to settle | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Wait for all promises to resolve
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Users:', users)
    console.log('Posts:', posts)
  })

// First promise to settle
Promise.race(promises).then((firstResponse) => console.log('First response'))
```

## ES6+ Modern Features

### Template Literals & Spread Operator

| Task | Syntax |
| --- | --- |
| Template literals | `` const message = `Hello, ${user.name}!` `` |
| Multi-line strings | `` const text = `first\nsecond` `` |
| Spread operator | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Template literals
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Multi-line strings
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Classes & Modules

| Task | Syntax |
| --- | --- |
| ES6 Classes | `class Person { constructor(name) { this.name = name } }` |
| Inheritance | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 Classes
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

// Inheritance
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Error Handling

### Try/Catch/Finally

| Task | Syntax |
| --- | --- |
| Basic error handling | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Async error handling | `getData().catch(console.error)` |

```javascript
// Basic error handling
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Error occurred:', error.message)
} finally {
  console.log('Cleanup code runs here')
}

// Async error handling
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Async error:', error)
    throw error // Re-throw if needed
  }
}
```

### Custom Errors & Debugging

| Task | Syntax |
| --- | --- |
| Custom error class | `class ValidationError extends Error {}` |
| Throw custom error | `throw new ValidationError('Invalid email')` |
| Console debugging methods | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Custom error class
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Throw custom error
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Invalid email format', 'email')
  }
}
```

## Local Storage & JSON

### LocalStorage API

| Task | Syntax |
| --- | --- |
| Store data | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Retrieve data | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Remove data | `localStorage.removeItem('username')` |
| Remove all items | `localStorage.clear()` |
| Check if key exists | `localStorage.getItem('username') !== null` |

### JSON Operations

<!-- quick: JSON.stringify(data, null, 2) -->

| Task | Syntax |
| --- | --- |
| JavaScript object to JSON string | `const jsonString = JSON.stringify(user)` |
| JSON string to JavaScript object | `const userObj = JSON.parse(jsonString)` |
| JSON with custom replacer/reviver | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// Handle JSON parsing errors
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Invalid JSON:', error.message)
}
```

## Regular Expressions

### Creating & Testing Patterns

| Task | Syntax |
| --- | --- |
| Regex literal | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| RegExp constructor | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Test method | `emailRegex.test('user@example.com')` |
| Match method | `'Call 123-456-7890'.match(phoneRegex)` |
| Global search | `'Call 123-456-7890'.match(/\d+/g)` |

### String Methods with Regex

| Task | Syntax |
| --- | --- |
| Replace with regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Split with regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Search method | `'Hello World 123'.search(/\d+/)` |

```javascript
// Common patterns
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## JavaScript Setup & Environment

### Browser Console

| Task | Syntax |
| --- | --- |
| Go to Console tab | `console.log('Hello JavaScript!')` |
| Test code directly | `console.log(5 + 10)` |
| Include scripts in HTML | `<script type="module" src="app.js"></script>` |

### Node.js Environment

| Task | Syntax |
| --- | --- |
| Check installation | `node --version` |
| npm | `npm --version` |
| Run JavaScript file | `node script.js` |
| Initialize npm project | `npm init -y` |
| Install packages | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Modern Development Tools

| Task | Syntax |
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

## Best Practices & Performance

### Performance Optimization

| Task | Syntax |
| --- | --- |
| Use debounced function | `const debouncedSearch = debounce(searchFunction, 300)` |
| Efficient DOM queries | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Debouncing for frequent events
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Use debounced function
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Code Organization & Standards

| Task | Syntax |
| --- | --- |
| Use strict mode | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Function documentation
/**
 * Calculates the area of a rectangle
 * @param {number} width - The width of the rectangle
 * @param {number} height - The height of the rectangle
 * @returns {number} The area of the rectangle
 */
function calculateArea(width, height) {
  return width * height
}
```

## Testing JavaScript Code

### Unit Testing with Jest

| Task | Syntax |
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

### Browser Testing & Debugging

| Task | Syntax |
| --- | --- |
| Set breakpoints | `debugger` |
| Console methods for debugging | `console.log('Variable value:', variable)` |
| assert | `console.assert(x > 0, 'x should be positive')` |
| trace | `console.trace('Function call stack')` |
| Performance timing | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Read measurements | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Performance timing
performance.mark('start')
// ... code to measure
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Read measurements
const measurements = performance.getEntriesByType('measure')
```

## Relevant Links

- [HTML Cheat Sheet](./html.md)
- [CSS Cheat Sheet](./css.md)
- [React Cheat Sheet](./react.md)
- [Web Development Cheat Sheet](./web-development.md)
- [Regex Cheat Sheet](./regex.md)
