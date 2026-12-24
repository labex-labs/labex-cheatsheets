---
reference: syntax
title: 'Шпаргалка по JavaScript | LabEx'
description: 'Изучите программирование на JavaScript с помощью этой исчерпывающей шпаргалки. Быстрый справочник по синтаксису JS, ES6+, манипуляциям с DOM, async/await, Node.js и современной веб-разработке.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# Шпаргалка по JavaScript

> [Изучайте JavaScript с практическими лабораториями](https://labex.io/ru/learn/javascript)
>
> Изучайте программирование на JavaScript с помощью практических лабораторий и реальных сценариев. LabEx предлагает комплексные курсы по JavaScript, охватывающие основные синтаксис, функции, манипуляции с DOM, асинхронное программирование и современные функции ES6+. Освойте JavaScript для эффективной веб-разработки и рабочих процессов программирования.

## Переменные и Типы Данных

### Объявления Переменных: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Действие | Синтаксис |
| --- | --- |
| Ограниченная блоком, изменяемая | `let age = 25` |
| Можно переназначать | `age = 26` |
| Без переприсваивания | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| Свойства объекта можно изменять | `user.age = 30` |
| Ограниченная функцией (избегать в современном JS) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
Какова основная разница между `let` и `const`?

- [ ] let имеет область видимости функции, const имеет область видимости блока
- [x] let разрешает переназначение, const не разрешает переназначение
- [ ] const можно использовать только для чисел, let можно использовать для любого типа
- [ ] Разницы нет

И `let`, и `const` имеют блочную область видимости, но `let` позволяет вам переназначать переменную, в то время как `const` предотвращает переназначение. Однако свойства объектов `const` все еще могут быть изменены.
:::

### Примитивные Типы

| Действие | Синтаксис |
| --- | --- |
| String | `let message = 'Hello World'` |
| Шаблонная строка | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Дробное число | `let float = 3.14` |
| Экспоненциальная запись | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| Большое целое | `const large = 42n` |

### Проверка Типов: `typeof`, `instanceof`

<!-- quick: typeof value -->

| Результат | Синтаксис |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Преобразование Типов

| Результат | Синтаксис |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (двойное отрицание) | `!!'text'` |

## Функции

### Объявления Функций

| Действие | Синтаксис |
| --- | --- |
| Объявление функции (hoisted) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Функция с параметрами по умолчанию | `function multiply(a, b = 1) { return a * b }` |
| Остаточные параметры (Rest parameters) | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Функциональные Выражения и Стрелочные Функции

| Действие | Синтаксис |
| --- | --- |
| Функциональное выражение | `const add = function (a, b) { return a + b }` |
| Стрелочная функция (краткая) | `const subtract = (a, b) => a - b` |
| Стрелочная функция с блочным телом | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
Какая ключевая характеристика стрелочных функций?

- [ ] Они поднимаются (hoisted) как объявления функций
- [ ] У них есть собственное связывание `this`
- [x] Они наследуют `this` из окружающей области видимости
- [ ] Они не могут возвращать значения

Стрелочные функции не имеют собственного связывания `this`. Вместо этого они наследуют `this` из лексической (окружающей) области видимости, что делает их полезными для колбэков и обработчиков событий, когда вы хотите сохранить контекст.
:::

### Функции Высшего Порядка

| Действие | Синтаксис |
| --- | --- |
| Функция, возвращающая функцию | `const multiplyBy = n => x => n * x` |
| Функция как параметр | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Функция, возвращающая функцию
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Функция как параметр
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Массивы и Объекты

### Методы Массивов: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Действие | Синтаксис |
| --- | --- |
| Преобразование каждого элемента | `[1, 2, 3].map(x => x * 2)` |
| Фильтрация элементов | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Свертка до одного значения | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Цепочка методов | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
Что возвращает `filter()`?

- [x] Новый массив с элементами, прошедшими тест
- [ ] Первый элемент, прошедший тест
- [ ] Единственное значение, полученное путем свертки массива
- [ ] Исходный массив, измененный на месте

Метод `filter()` создает новый массив, содержащий все элементы, прошедшие тест, реализованный предоставленной функцией. Он не изменяет исходный массив.
:::

### Утилиты Массивов: `find()`, `includes()`, `sort()`

| Действие | Синтаксис |
| --- | --- |
| Поиск элемента | `[12, 34, 50].find(x => x > 30)` |
| Проверка, содержит ли массив значение | `[1, 2, 3].includes(2)` |
| Сортировка массива | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Поиск элемента
const user = users.find((u) => u.age > 30)

// Проверка, содержит ли массив значение
;[1, 2, 3].includes(2) // true

// Сортировка массива
const sorted = users.sort((a, b) => a.age - b.age)
```

### Создание и Манипуляции с Объектами

| Действие | Синтаксис |
| --- | --- |
| Литерал объекта | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Присвоение объекта | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Деструктурирующее Присваивание

<!-- quick: const { name } = user; -->

| Действие | Синтаксис |
| --- | --- |
| Деструктуризация массива | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Деструктуризация объекта | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Деструктуризация параметров функции | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## Манипуляции с DOM

### Выбор Элементов: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Действие | Синтаксис |
| --- | --- |
| Выбор по ID | `const header = document.getElementById('main-header')` |
| Выбор по CSS-селектору (первое совпадение) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Выбор нескольких элементов | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| Преобразование NodeList в Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
Какова разница между `querySelector()` и `querySelectorAll()`?

- [ ] Разницы нет
- [ ] querySelector быстрее
- [x] querySelector возвращает первый совпадающий элемент, querySelectorAll возвращает все совпадающие элементы
- [ ] querySelector работает с ID, querySelectorAll работает с классами

`querySelector()` возвращает первый элемент, соответствующий CSS-селектору, в то время как `querySelectorAll()` возвращает NodeList, содержащий все совпадающие элементы. Используйте `querySelector()`, когда нужен один элемент, и `querySelectorAll()`, когда нужно несколько.
:::

### Модификация Элементов

| Действие | Синтаксис |
| --- | --- |
| Изменение текстового содержимого | `element.textContent = 'New text'` |
| HTML | `element.innerHTML = 'Bold text'` |
| Модификация атрибутов | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Изменение классов | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Создание и Вставка Элементов

| Действие | Синтаксис |
| --- | --- |
| Создание нового элемента | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Вставка элементов | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Вставить в начало | `parent.prepend(div)` |
| Вставить в конец | `parent.append(div)` |
| Вставить перед div | `div.before(newElement)` |
| Вставить после div | `div.after(newElement)` |

### Стилизация Элементов

| Действие | Синтаксис |
| --- | --- |
| Прямая модификация стиля | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Установка нескольких стилей | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Получение вычисленных стилей | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Обработка Событий

### Добавление Обработчиков Событий

| Действие | Синтаксис |
| --- | --- |
| Базовый обработчик событий | `button.addEventListener('click', handleClick)` |
| Обработчик событий со стрелочной функцией | `button.addEventListener('click', e => e.preventDefault())` |
| Обработчик событий с опциями | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Базовый обработчик событий
button.addEventListener('click', function (event) {
  console.log('Button clicked!')
})

// Обработчик событий со стрелочной функцией
button.addEventListener('click', (e) => {
  e.preventDefault() // Предотвратить поведение по умолчанию
  console.log('Clicked:', e.target)
})

// Обработчик событий с опциями
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Типы Событий и Свойства

| Действие | Синтаксис |
| --- | --- |
| События мыши | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| События клавиатуры | `input.addEventListener('keydown', e => console.log(e.key))` |
| События формы | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Key pressed:', e.key)
  if (e.key === 'Enter') {
    // Обработать клавишу Enter
  }
})
```

### Делегирование Событий

| Действие | Синтаксис |
| --- | --- |
| Делегирование событий на родительском элементе | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Удаление обработчиков событий | `button.removeEventListener('click', handleClick)` |

```javascript
// Делегирование событий на родительском элементе
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('List item clicked:', e.target.textContent)
  }
})

// Удаление обработчиков событий
function handleClick(e) {
  console.log('Clicked')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Пользовательские События

| Действие | Синтаксис |
| --- | --- |
| Создание пользовательского события | `const login = new CustomEvent('userLogin', { detail: user })` |
| Прослушивание пользовательского события | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Отправка события | `element.dispatchEvent(login)` |

```javascript
// Создание пользовательского события
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Прослушивание пользовательского события
element.addEventListener('userLogin', (e) => {
  console.log('User logged in:', e.detail.username)
})

// Отправка события
element.dispatchEvent(customEvent)
```

## Асинхронное Программирование

### Промисы: `Promise`, `then()`, `catch()`

| Действие | Синтаксис |
| --- | --- |
| Создание промиса | `const result = Promise.resolve('Hello')` |
| Использование промисов | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Создание промиса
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

// Использование промисов
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Done'))
```

### Async/Await: `async`, `await`

| Действие | Синтаксис |
| --- | --- |
| Асинхронная функция | `async function load() { return fetch('/api/data') }` |
| Использование асинхронной функции | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Асинхронная функция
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

// Использование асинхронной функции
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### API Fetch: `fetch()`

| Действие | Синтаксис |
| --- | --- |
| GET запрос | `fetch('/api/users').then(r => r.json())` |
| POST запрос | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Утилиты Промисов: `Promise.all()`, `Promise.race()`

| Действие | Синтаксис |
| --- | --- |
| Ожидание разрешения всех промисов | `Promise.all(promises)` |
| Первый завершившийся или отклонённый промис | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Ожидание разрешения всех промисов
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Users:', users)
    console.log('Posts:', posts)
  })

// Race - побеждает первый разрешившийся промис
Promise.race(promises).then((firstResponse) => console.log('First response'))
```

## Современные Функции ES6+

### Шаблонные Литералы и Оператор Распространения (Spread Operator)

| Действие | Синтаксис |
| --- | --- |
| Шаблонные литералы | `` const message = `Hello, ${user.name}!` `` |
| Многострочные строки | `` const text = `first\nsecond` `` |
| Оператор распространения | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Шаблонные литералы
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Многострочные строки
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Классы и Модули

| Действие | Синтаксис |
| --- | --- |
| ES6 Классы | `class Person { constructor(name) { this.name = name } }` |
| Наследование | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 Классы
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

// Наследование
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Обработка Ошибок

### Try/Catch/Finally

| Действие | Синтаксис |
| --- | --- |
| Базовая обработка ошибок | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Асинхронная обработка ошибок | `getData().catch(console.error)` |

```javascript
// Базовая обработка ошибок
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Error occurred:', error.message)
} finally {
  console.log('Cleanup code runs here')
}

// Асинхронная обработка ошибок
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Async error:', error)
    throw error // Повторный выброс, если необходимо
  }
}
```

### Пользовательские Ошибки и Отладка

| Действие | Синтаксис |
| --- | --- |
| Пользовательский класс ошибки | `class ValidationError extends Error {}` |
| Выброс пользовательской ошибки | `throw new ValidationError('Invalid email')` |
| Методы отладки в консоли | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Пользовательский класс ошибки
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Выброс пользовательской ошибки
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Invalid email format', 'email')
  }
}
```

## Локальное Хранилище и JSON

### API LocalStorage

| Действие | Синтаксис |
| --- | --- |
| Сохранение данных | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Получение данных | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Удаление данных | `localStorage.removeItem('username')` |
| Удалить все элементы | `localStorage.clear()` |
| Проверка существования ключа | `localStorage.getItem('username') !== null` |

### Операции с JSON

<!-- quick: JSON.stringify(data, null, 2) -->

| Действие | Синтаксис |
| --- | --- |
| JavaScript объект в строку JSON | `const jsonString = JSON.stringify(user)` |
| Строка JSON в объект JavaScript | `const userObj = JSON.parse(jsonString)` |
| JSON с пользовательским replacer/reviver | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// Обработка ошибок разбора JSON
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Invalid JSON:', error.message)
}
```

## Регулярные Выражения

### Создание и Тестирование Шаблонов

| Действие | Синтаксис |
| --- | --- |
| Литерал Regex | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| Конструктор RegExp | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Метод test | `emailRegex.test('user@example.com')` |
| Метод match | `'Call 123-456-7890'.match(phoneRegex)` |
| Глобальный поиск | `'Call 123-456-7890'.match(/\d+/g)` |

### Методы Строк с Regex

| Действие | Синтаксис |
| --- | --- |
| Замена с помощью regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Разделение с помощью regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Метод search | `'Hello World 123'.search(/\d+/)` |

```javascript
// Общие шаблоны
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## Настройка JavaScript и Среда

### Консоль Браузера

| Действие | Синтаксис |
| --- | --- |
| Перейти на вкладку Console | `console.log('Hello JavaScript!')` |
| Проверить код напрямую | `console.log(5 + 10)` |
| Включить скрипты в HTML | `<script type="module" src="app.js"></script>` |

### Среда Node.js

| Действие | Синтаксис |
| --- | --- |
| Проверить установку | `node --version` |
| npm | `npm --version` |
| Запустить JavaScript файл | `node script.js` |
| Инициализировать npm проект | `npm init -y` |
| Установить пакеты | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Современные Инструменты Разработки

| Действие | Синтаксис |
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

## Лучшие Практики и Производительность

### Оптимизация Производительности

| Действие | Синтаксис |
| --- | --- |
| Использование дебаунсированной функции | `const debouncedSearch = debounce(searchFunction, 300)` |
| Эффективные запросы к DOM | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Дебаунсинг (Debouncing) для частых событий
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Использование дебаунсированной функции
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Организация Кода и Стандарты

| Действие | Синтаксис |
| --- | --- |
| Использовать строгий режим | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Документация функций
/**
 * Вычисляет площадь прямоугольника
 * @param {number} width - Ширина прямоугольника
 * @param {number} height - Высота прямоугольника
 * @returns {number} Площадь прямоугольника
 */
function calculateArea(width, height) {
  return width * height
}
```

## Тестирование JavaScript Кода

### Модульное Тестирование с Jest

| Действие | Синтаксис |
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

### Тестирование в Браузере и Отладка

| Действие | Синтаксис |
| --- | --- |
| Установка точек останова | `debugger` |
| Методы консоли для отладки | `console.log('Variable value:', variable)` |
| assert | `console.assert(x > 0, 'x should be positive')` |
| trace | `console.trace('Function call stack')` |
| Измерение производительности | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Просмотр записей производительности | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Измерение производительности
performance.mark('start')
// ... код для измерения
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Просмотр записей производительности
const measurements = performance.getEntriesByType('measure')
```

## Соответствующие Ссылки

- [Шпаргалка по HTML](./html.md)
- [Шпаргалка по CSS](./css.md)
- [Шпаргалка по React](./react.md)
- [Шпаргалка по Веб-Разработке](./web-development.md)
- [Шпаргалка по регулярным выражениям](./regex.md)
