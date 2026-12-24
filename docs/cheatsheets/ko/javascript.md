---
reference: syntax
title: 'JavaScript 치트 시트 | LabEx'
description: '이 포괄적인 치트 시트로 JavaScript 프로그래밍을 배우세요. JS 구문, ES6+, DOM 조작, async/await, Node.js 및 최신 웹 개발을 위한 빠른 참조.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# JavaScript 치트 시트

> [Hands-On Labs 로 JavaScript 학습하기](https://labex.io/ko/learn/javascript)
>
> 실습 랩과 실제 시나리오를 통해 JavaScript 프로그래밍을 학습하세요. LabEx 는 필수 구문, 함수, DOM 조작, 비동기 프로그래밍 및 최신 ES6+ 기능을 다루는 포괄적인 JavaScript 과정을 제공합니다. 효율적인 웹 개발 및 프로그래밍 워크플로우를 위해 JavaScript 를 마스터하세요.

## 변수 및 데이터 타입

### 변수 선언: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| 작업 | 구문 |
| --- | --- |
| 블록 범위, 변경 가능 | `let age = 25` |
| 재할당 가능 | `age = 26` |
| 재할당 불가 | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| 객체 속성은 수정 가능 | `user.age = 30` |
| 함수 범위 (최신 JS 에서는 사용 지양) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
`let` 과 `const` 의 주요 차이점은 무엇입니까?

- [ ] let 은 함수 범위이고, const 는 블록 범위입니다
- [x] let 은 재할당을 허용하고, const 는 재할당을 허용하지 않습니다
- [ ] const 는 숫자에서만 사용할 수 있고, let 은 모든 타입에 사용할 수 있습니다
- [ ] 차이점이 없습니다

`let` 과 `const` 는 모두 블록 범위이지만, `let` 은 변수 재할당을 허용하는 반면 `const` 는 재할당을 방지합니다. 하지만 `const` 객체의 속성은 여전히 수정될 수 있습니다.
:::

### 기본 타입 (Primitive Types)

| 작업 | 구문 |
| --- | --- |
| String | `let message = 'Hello World'` |
| 템플릿 리터럴 | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| 소수 | `let float = 3.14` |
| 지수 표기법 | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| 큰 정수 | `const large = 42n` |

### 타입 확인: `typeof`, `instanceof`

<!-- quick: typeof value -->

| 결과 | 구문 |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### 타입 변환 (Type Conversion)

| 결과 | 구문 |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (이중 부정) | `!!'text'` |

## 함수 (Functions)

### 함수 선언 (Function Declarations)

| 작업 | 구문 |
| --- | --- |
| 함수 선언 (호이스팅됨) | ``function greet(name) { return `Hello, ${name}!` }`` |
| 기본 매개변수가 있는 함수 | `function multiply(a, b = 1) { return a * b }` |
| 나머지 매개변수 (Rest parameters) | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### 함수 표현식 및 화살표 함수 (Function Expressions & Arrow Functions)

| 작업 | 구문 |
| --- | --- |
| 함수 표현식 | `const add = function (a, b) { return a + b }` |
| 화살표 함수 (간결함) | `const subtract = (a, b) => a - b` |
| 블록 본문을 가진 화살표 함수 | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
화살표 함수의 주요 특징은 무엇입니까?

- [ ] 함수 선언처럼 호이스팅됩니다
- [ ] 자체적인 `this` 바인딩을 가집니다
- [x] 자신을 둘러싼 범위로부터 `this` 를 상속받습니다
- [ ] 값을 반환할 수 없습니다

화살표 함수는 자체적인 `this` 바인딩을 가지지 않습니다. 대신, 렉시컬 (둘러싼) 범위로부터 `this` 를 상속받으므로 콜백 및 이벤트 핸들러에서 컨텍스트를 유지하고 싶을 때 유용합니다.
:::

### 고차 함수 (Higher-Order Functions)

| 작업 | 구문 |
| --- | --- |
| 함수를 반환하는 함수 | `const multiplyBy = n => x => n * x` |
| 매개변수로 함수 사용 | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// 함수를 반환하는 함수
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// 매개변수로 함수 사용
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## 배열 및 객체 (Arrays & Objects)

### 배열 메서드: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| 작업 | 구문 |
| --- | --- |
| 각 요소 변환 | `[1, 2, 3].map(x => x * 2)` |
| 요소 필터링 | `[1, 2, 3].filter(x => x % 2 === 0)` |
| 단일 값으로 축소 | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| 메서드 체이닝 | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
`filter()` 는 무엇을 반환합니까?

- [x] 테스트를 통과하는 요소들로 이루어진 새 배열
- [ ] 테스트를 통과하는 첫 번째 요소
- [ ] 배열에서 축소된 단일 값
- [ ] 제자리에서 수정된 원본 배열

`filter()` 메서드는 제공된 함수로 구현된 테스트를 통과하는 모든 요소를 포함하는 새 배열을 생성합니다. 원본 배열은 수정하지 않습니다.
:::

### 배열 유틸리티: `find()`, `includes()`, `sort()`

| 작업 | 구문 |
| --- | --- |
| 요소 찾기 | `[12, 34, 50].find(x => x > 30)` |
| 배열에 값이 포함되어 있는지 확인 | `[1, 2, 3].includes(2)` |
| 배열 정렬 | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// 요소 찾기
const user = users.find((u) => u.age > 30)

// 배열에 값이 포함되어 있는지 확인
;[1, 2, 3].includes(2) // true

// 배열 정렬
const sorted = users.sort((a, b) => a.age - b.age)
```

### 객체 생성 및 조작

| 작업 | 구문 |
| --- | --- |
| 객체 리터럴 | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| 객체 할당 | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### 구조 분해 할당 (Destructuring Assignment)

<!-- quick: const { name } = user; -->

| 작업 | 구문 |
| --- | --- |
| 배열 구조 분해 | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| 객체 구조 분해 | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| 함수 매개변수 구조 분해 | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## DOM 조작 (DOM Manipulation)

### 요소 선택: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| 작업 | 구문 |
| --- | --- |
| ID 로 선택 | `const header = document.getElementById('main-header')` |
| CSS 선택자로 선택 (첫 번째 일치 항목) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| 여러 요소 선택 | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| NodeList 를 배열로 변환 | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
`querySelector()` 와 `querySelectorAll()` 의 차이점은 무엇입니까?

- [ ] 차이점이 없습니다
- [ ] querySelector 가 더 빠릅니다
- [x] querySelector 는 일치하는 첫 번째 요소를 반환하고, querySelectorAll 은 일치하는 모든 요소를 반환합니다
- [ ] querySelector 는 ID 에 사용되고, querySelectorAll 은 클래스에 사용됩니다

`querySelector()` 는 CSS 선택자와 일치하는 첫 번째 요소를 반환하는 반면, `querySelectorAll()` 는 일치하는 모든 요소를 포함하는 NodeList 를 반환합니다. 하나의 요소가 필요할 때는 `querySelector()` 를, 여러 요소가 필요할 때는 `querySelectorAll()` 를 사용합니다.
:::

### 요소 수정 (Element Modification)

| 작업 | 구문 |
| --- | --- |
| 텍스트 콘텐츠 변경 | `element.textContent = '새 텍스트'` |
| HTML | `element.innerHTML = '굵은 텍스트'` |
| 속성 수정 | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| 클래스 변경 | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### 요소 생성 및 삽입

| 작업 | 구문 |
| --- | --- |
| 새 요소 생성 | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| 요소 삽입 | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| 시작 부분에 삽입 | `parent.prepend(div)` |
| 끝 부분에 삽입 | `parent.append(div)` |
| div 앞에 삽입 | `div.before(newElement)` |
| div 뒤에 삽입 | `div.after(newElement)` |

### 요소 스타일링

| 작업 | 구문 |
| --- | --- |
| 직접 스타일 수정 | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| 여러 스타일 설정 | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| 계산된 스타일 가져오기 | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## 이벤트 처리 (Event Handling)

### 이벤트 리스너 추가

| 작업 | 구문 |
| --- | --- |
| 기본 이벤트 리스너 | `button.addEventListener('click', handleClick)` |
| 화살표 함수 이벤트 핸들러 | `button.addEventListener('click', e => e.preventDefault())` |
| 옵션이 있는 이벤트 리스너 | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// 기본 이벤트 리스너
button.addEventListener('click', function (event) {
  console.log('버튼 클릭됨!')
})

// 화살표 함수 이벤트 핸들러
button.addEventListener('click', (e) => {
  e.preventDefault() // 기본 동작 방지
  console.log('클릭 대상:', e.target)
})

// 옵션이 있는 이벤트 리스너
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### 이벤트 유형 및 속성

| 작업 | 구문 |
| --- | --- |
| 마우스 이벤트 | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| 키보드 이벤트 | `input.addEventListener('keydown', e => console.log(e.key))` |
| 폼 이벤트 | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('눌린 키:', e.key)
  if (e.key === 'Enter') {
    // Enter 키 처리
  }
})
```

### 이벤트 위임 (Event Delegation)

| 작업 | 구문 |
| --- | --- |
| 부모 요소에 대한 이벤트 위임 | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| 이벤트 리스너 제거 | `button.removeEventListener('click', handleClick)` |

```javascript
// 부모 요소에 대한 이벤트 위임
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('목록 항목 클릭됨:', e.target.textContent)
  }
})

// 이벤트 리스너 제거
function handleClick(e) {
  console.log('클릭됨')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### 사용자 정의 이벤트 (Custom Events)

| 작업 | 구문 |
| --- | --- |
| 사용자 정의 이벤트 생성 | `const login = new CustomEvent('userLogin', { detail: user })` |
| 사용자 정의 이벤트 수신 | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| 이벤트 디스패치 | `element.dispatchEvent(login)` |

```javascript
// 사용자 정의 이벤트 생성
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// 사용자 정의 이벤트 수신
element.addEventListener('userLogin', (e) => {
  console.log('사용자 로그인:', e.detail.username)
})

// 이벤트 디스패치
element.dispatchEvent(customEvent)
```

## 비동기 프로그래밍 (Asynchronous Programming)

### Promise: `Promise`, `then()`, `catch()`

| 작업 | 구문 |
| --- | --- |
| Promise 생성 | `const result = Promise.resolve('Hello')` |
| Promise 사용 | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Promise 생성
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

// Promise 사용
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('완료'))
```

### Async/Await: `async`, `await`

| 작업 | 구문 |
| --- | --- |
| Async 함수 | `async function load() { return fetch('/api/data') }` |
| async 함수 사용 | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Async 함수
async function getData() {
  try {
    const response = await fetch('/api/data')
    const data = await response.json()
    return data
  } catch (error) {
    console.error('오류:', error)
    throw error
  }
}

// async 함수 사용
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### Fetch API: `fetch()`

| 작업 | 구문 |
| --- | --- |
| GET 요청 | `fetch('/api/users').then(r => r.json())` |
| POST 요청 | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Promise 유틸리티: `Promise.all()`, `Promise.race()`

| 작업 | 구문 |
| --- | --- |
| 모든 Promise 가 해결될 때까지 대기 | `Promise.all(promises)` |
| 가장 먼저 이행되거나 거부된 Promise | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// 모든 Promise 가 해결될 때까지 대기
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('사용자:', users)
    console.log('게시물:', posts)
  })

// Race - 가장 먼저 해결되는 Promise 가 승리
Promise.race(promises).then((firstResponse) => console.log('첫 번째 응답'))
```

## ES6+ 최신 기능 (ES6+ Modern Features)

### 템플릿 리터럴 및 스프레드 연산자 (Template Literals & Spread Operator)

| 작업 | 구문 |
| --- | --- |
| 템플릿 리터럴 | `` const message = `Hello, ${user.name}!` `` |
| 여러 줄 문자열 | `` const text = `first\nsecond` `` |
| 스프레드 연산자 | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// 템플릿 리터럴
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// 여러 줄 문자열
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### 클래스 및 모듈 (Classes & Modules)

| 작업 | 구문 |
| --- | --- |
| ES6 클래스 | `class Person { constructor(name) { this.name = name } }` |
| 상속 | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 클래스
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

// 상속
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## 오류 처리 (Error Handling)

### Try/Catch/Finally

| 작업 | 구문 |
| --- | --- |
| 기본 오류 처리 | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| 비동기 오류 처리 | `getData().catch(console.error)` |

```javascript
// 기본 오류 처리
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('오류 발생:', error.message)
} finally {
  console.log('정리 코드가 여기에 실행됩니다')
}

// 비동기 오류 처리
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('비동기 오류:', error)
    throw error // 필요한 경우 다시 throw
  }
}
```

### 사용자 정의 오류 및 디버깅

| 작업 | 구문 |
| --- | --- |
| 사용자 정의 오류 클래스 | `class ValidationError extends Error {}` |
| 사용자 정의 오류 throw | `throw new ValidationError('Invalid email')` |
| 콘솔 디버깅 메서드 | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// 사용자 정의 오류 클래스
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// 사용자 정의 오류 throw
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('유효하지 않은 이메일 형식', 'email')
  }
}
```

## 로컬 스토리지 및 JSON (Local Storage & JSON)

### LocalStorage API

| 작업 | 구문 |
| --- | --- |
| 데이터 저장 | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| 데이터 검색 | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| 데이터 제거 | `localStorage.removeItem('username')` |
| 모든 항목 제거 | `localStorage.clear()` |
| 키 존재 여부 확인 | `localStorage.getItem('username') !== null` |

### JSON 작업

<!-- quick: JSON.stringify(data, null, 2) -->

| 작업 | 구문 |
| --- | --- |
| JavaScript 객체를 JSON 문자열로 | `const jsonString = JSON.stringify(user)` |
| JSON 문자열을 JavaScript 객체로 | `const userObj = JSON.parse(jsonString)` |
| 사용자 정의 replacer/reviver를 사용한 JSON | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// JSON 구문 분석 오류 처리
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('유효하지 않은 JSON:', error.message)
}
```

## 정규 표현식 (Regular Expressions)

### 패턴 생성 및 테스트

| 작업 | 구문 |
| --- | --- |
| 정규식 리터럴 | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| RegExp 생성자 | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| test 메서드 | `emailRegex.test('user@example.com')` |
| match 메서드 | `'Call 123-456-7890'.match(phoneRegex)` |
| 전역 검색 | `'Call 123-456-7890'.match(/\d+/g)` |

### 정규식을 사용한 문자열 메서드

| 작업 | 구문 |
| --- | --- |
| 정규식으로 대체 | `'Hello World 123'.replace(/\d+/g, '')` |
| 정규식으로 분할 | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| search 메서드 | `'Hello World 123'.search(/\d+/)` |

```javascript
// 일반적인 패턴
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## JavaScript 설정 및 환경 (JavaScript Setup & Environment)

### 브라우저 콘솔 (Browser Console)

| 작업 | 구문 |
| --- | --- |
| Console 탭으로 이동 | `console.log('Hello JavaScript!')` |
| 코드를 직접 테스트 | `console.log(5 + 10)` |
| HTML 에 스크립트 포함 | `<script type="module" src="app.js"></script>` |

### Node.js 환경

| 작업 | 구문 |
| --- | --- |
| 설치 확인 | `node --version` |
| npm | `npm --version` |
| JavaScript 파일 실행 | `node script.js` |
| npm 프로젝트 초기화 | `npm init -y` |
| 패키지 설치 | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### 최신 개발 도구

| 작업 | 구문 |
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

## 모범 사례 및 성능 (Best Practices & Performance)

### 성능 최적화

| 작업 | 구문 |
| --- | --- |
| 디바운스된 함수 사용 | `const debouncedSearch = debounce(searchFunction, 300)` |
| 효율적인 DOM 쿼리 | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// 빈번한 이벤트에 대한 디바운싱 (Debouncing)
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// 디바운스된 함수 사용
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### 코드 구성 및 표준

| 작업 | 구문 |
| --- | --- |
| 엄격 모드 사용 | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// 함수 문서화
/**
 * 직사각형의 넓이를 계산합니다
 * @param {number} width - 직사각형의 너비
 * @param {number} height - 직사각형의 높이
 * @returns {number} 직사각형의 넓이
 */
function calculateArea(width, height) {
  return width * height
}
```

## JavaScript 코드 테스트 (Testing JavaScript Code)

### Jest 를 사용한 단위 테스트

| 작업 | 구문 |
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

### 브라우저 테스트 및 디버깅

| 작업 | 구문 |
| --- | --- |
| 중단점 설정 | `debugger` |
| 디버깅을 위한 콘솔 메서드 | `console.log('변수 값:', variable)` |
| assert | `console.assert(x > 0, 'x 는 양수여야 합니다')` |
| trace | `console.trace('함수 호출 스택')` |
| 성능 타이밍 | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| 성능 항목 확인 | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// 성능 타이밍
performance.mark('start')
// ... 측정할 코드
performance.mark('end')
performance.measure('operation', 'start', 'end')

// 성능 항목 확인
const measurements = performance.getEntriesByType('measure')
```

## 관련 링크 (Relevant Links)

- [HTML 치트 시트](./html.md)
- [CSS 치트 시트](./css.md)
- [React 치트 시트](./react.md)
- [웹 개발 치트 시트](./web-development.md)
- [정규 표현식 치트 시트](./regex.md)
