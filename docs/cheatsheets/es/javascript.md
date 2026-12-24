---
reference: syntax
title: 'Hoja de trucos de JavaScript | LabEx'
description: 'Aprenda programación JavaScript con esta hoja de trucos completa. Referencia rápida para sintaxis JS, ES6+, manipulación DOM, async/await, Node.js y desarrollo web moderno.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# Hoja de Trucos de JavaScript

> [Aprende JavaScript con Laboratorios Prácticos](https://labex.io/es/learn/javascript)
>
> Aprende programación JavaScript a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de JavaScript que cubren sintaxis esencial, funciones, manipulación del DOM, programación asíncrona y características modernas de ES6+. Domina JavaScript para flujos de trabajo eficientes de desarrollo web y programación.

## Variables y Tipos de Datos

### Declaraciones de Variables: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Acción | Sintaxis |
| --- | --- |
| Con alcance de bloque, mutable | `let age = 25` |
| Se puede reasignar | `age = 26` |
| Referencia fija | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| Las propiedades del objeto se pueden modificar | `user.age = 30` |
| Con alcance de función (evitar en JS moderno) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
¿Cuál es la diferencia principal entre `let` y `const`?

- [ ] let tiene alcance de función, const tiene alcance de bloque
- [x] let permite la reasignación, const no permite la reasignación
- [ ] const solo se puede usar para números, let se puede usar para cualquier tipo
- [ ] No hay diferencia

Tanto `let` como `const` tienen alcance de bloque, pero `let` te permite reasignar la variable, mientras que `const` previene la reasignación. Sin embargo, las propiedades de los objetos `const` aún pueden modificarse.
:::

### Tipos Primitivos

| Acción | Sintaxis |
| --- | --- |
| String | `let message = 'Hello World'` |
| Plantilla literal | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Decimal | `let float = 3.14` |
| Notación científica | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| Entero grande | `const large = 42n` |

### Verificación de Tipo: `typeof`, `instanceof`

<!-- quick: typeof value -->

| Resultado | Sintaxis |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Conversión de Tipo

| Resultado | Sintaxis |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (doble negación) | `!!'text'` |

## Funciones

### Declaraciones de Funciones

| Acción | Sintaxis |
| --- | --- |
| Declaración de función (con hoisting) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Función con parámetros por defecto | `function multiply(a, b = 1) { return a * b }` |
| Parámetros restantes (Rest parameters) | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Expresiones de Función y Funciones de Flecha

| Acción | Sintaxis |
| --- | --- |
| Expresión de función | `const add = function (a, b) { return a + b }` |
| Función de flecha (concisa) | `const subtract = (a, b) => a - b` |
| Función de flecha con cuerpo de bloque | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
¿Cuál es una característica clave de las funciones de flecha?

- [ ] Se elevan (hoisted) como declaraciones de función
- [ ] Tienen su propia vinculación de `this`
- [x] Heredan `this` del ámbito circundante
- [ ] No pueden devolver valores

Las funciones de flecha no tienen su propia vinculación de `this`. En su lugar, heredan `this` del ámbito léxico (circundante), lo que las hace útiles para callbacks y manejadores de eventos donde se desea preservar el contexto.
:::

### Funciones de Orden Superior

| Acción | Sintaxis |
| --- | --- |
| Función que devuelve una función | `const multiplyBy = n => x => n * x` |
| Función como parámetro | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Función que devuelve una función
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Función como parámetro
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Arrays y Objetos

### Métodos de Array: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Acción | Sintaxis |
| --- | --- |
| Transformar cada elemento | `[1, 2, 3].map(x => x * 2)` |
| Filtrar elementos | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Reducir a un solo valor | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Encadenar métodos | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
¿Qué devuelve `filter()`?

- [x] Un nuevo array con los elementos que pasan la prueba
- [ ] El primer elemento que pasa la prueba
- [ ] Un único valor reducido del array
- [ ] El array original modificado en su lugar

El método `filter()` crea un nuevo array que contiene todos los elementos que pasan la prueba implementada por la función proporcionada. No modifica el array original.
:::

### Utilidades de Array: `find()`, `includes()`, `sort()`

| Acción | Sintaxis |
| --- | --- |
| Encontrar elemento | `[12, 34, 50].find(x => x > 30)` |
| Verificar si el array incluye un valor | `[1, 2, 3].includes(2)` |
| Ordenar array | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Encontrar elemento
const user = users.find((u) => u.age > 30)

// Verificar si el array incluye un valor
;[1, 2, 3].includes(2) // true

// Ordenar array
const sorted = users.sort((a, b) => a.age - b.age)
```

### Creación y Manipulación de Objetos

| Acción | Sintaxis |
| --- | --- |
| Literal de objeto | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Asignación de objeto | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Asignación por Desestructuración

<!-- quick: const { name } = user; -->

| Acción | Sintaxis |
| --- | --- |
| Desestructuración de array | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Desestructuración de objeto | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Desestructuración de parámetros de función | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## Manipulación del DOM

### Selección de Elementos: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Acción | Sintaxis |
| --- | --- |
| Seleccionar por ID | `const header = document.getElementById('main-header')` |
| Seleccionar por selector CSS (primera coincidencia) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Seleccionar múltiples elementos | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| Convertir NodeList a Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
¿Cuál es la diferencia entre `querySelector()` y `querySelectorAll()`?

- [ ] No hay diferencia
- [ ] querySelector es más rápido
- [x] querySelector devuelve el primer elemento coincidente, querySelectorAll devuelve todos los elementos coincidentes
- [ ] querySelector funciona con IDs, querySelectorAll funciona con clases

`querySelector()` devuelve el primer elemento que coincide con el selector CSS, mientras que `querySelectorAll()` devuelve una NodeList que contiene todos los elementos coincidentes. Usa `querySelector()` cuando necesites un elemento, y `querySelectorAll()` cuando necesites varios.
:::

### Modificación de Elementos

| Acción | Sintaxis |
| --- | --- |
| Cambiar contenido de texto | `element.textContent = 'New text'` |
| HTML | `element.innerHTML = 'Bold text'` |
| Modificar atributos | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Cambiar clases | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Creación e Inserción de Elementos

| Acción | Sintaxis |
| --- | --- |
| Crear nuevo elemento | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Insertar elementos | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Insertar al principio | `parent.prepend(div)` |
| Insertar al final | `parent.append(div)` |
| Insertar antes de div | `div.before(newElement)` |
| Insertar después de div | `div.after(newElement)` |

### Estilización de Elementos

| Acción | Sintaxis |
| --- | --- |
| Modificación directa de estilo | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Establecer múltiples estilos | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Obtener estilos computados | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Manejo de Eventos

### Añadir Escuchadores de Eventos

| Acción | Sintaxis |
| --- | --- |
| Escuchador de eventos básico | `button.addEventListener('click', handleClick)` |
| Manejador de eventos con función de flecha | `button.addEventListener('click', e => e.preventDefault())` |
| Escuchador de eventos con opciones | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Escuchador de eventos básico
button.addEventListener('click', function (event) {
  console.log('Button clicked!')
})

// Manejador de eventos con función de flecha
button.addEventListener('click', (e) => {
  e.preventDefault() // Prevenir comportamiento por defecto
  console.log('Clicked:', e.target)
})

// Escuchador de eventos con opciones
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Tipos de Eventos y Propiedades

| Acción | Sintaxis |
| --- | --- |
| Eventos del ratón | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| Eventos del teclado | `input.addEventListener('keydown', e => console.log(e.key))` |
| Eventos de formulario | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Key pressed:', e.key)
  if (e.key === 'Enter') {
    // Manejar tecla Enter
  }
})
```

### Delegación de Eventos

| Acción | Sintaxis |
| --- | --- |
| Delegación de eventos en el elemento padre | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Eliminar escuchadores de eventos | `button.removeEventListener('click', handleClick)` |

```javascript
// Delegación de eventos en el elemento padre
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('List item clicked:', e.target.textContent)
  }
})

// Eliminar escuchadores de eventos
function handleClick(e) {
  console.log('Clicked')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Eventos Personalizados

| Acción | Sintaxis |
| --- | --- |
| Crear evento personalizado | `const login = new CustomEvent('userLogin', { detail: user })` |
| Escuchar evento personalizado | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Despachar evento | `element.dispatchEvent(login)` |

```javascript
// Crear evento personalizado
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Escuchar evento personalizado
element.addEventListener('userLogin', (e) => {
  console.log('User logged in:', e.detail.username)
})

// Despachar evento
element.dispatchEvent(customEvent)
```

## Programación Asíncrona

### Promesas: `Promise`, `then()`, `catch()`

| Acción | Sintaxis |
| --- | --- |
| Creando una promesa | `const result = Promise.resolve('Hello')` |
| Usando promesas | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Creando una promesa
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

// Usando promesas
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Done'))
```

### Async/Await: `async`, `await`

| Acción | Sintaxis |
| --- | --- |
| Función Async | `async function load() { return fetch('/api/data') }` |
| Usando función async | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Función Async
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

// Usando función async
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### API Fetch: `fetch()`

| Acción | Sintaxis |
| --- | --- |
| Petición GET | `fetch('/api/users').then(r => r.json())` |
| Petición POST | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Utilidades de Promesas: `Promise.all()`, `Promise.race()`

| Acción | Sintaxis |
| --- | --- |
| Esperar a que todas las promesas se resuelvan | `Promise.all(promises)` |
| Primera promesa que se cumple o se rechaza | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Esperar a que todas las promesas se resuelvan
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Users:', users)
    console.log('Posts:', posts)
  })

// Race - gana la primera promesa que se resuelva
Promise.race(promises).then((firstResponse) => console.log('First response'))
```

## Características Modernas ES6+

### Template Literals y Spread Operator

| Acción | Sintaxis |
| --- | --- |
| Template literals | `` const message = `Hello, ${user.name}!` `` |
| Cadenas multilínea | `` const text = `first\nsecond` `` |
| Spread operator | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Template literals
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Cadenas multilínea
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Clases y Módulos

| Acción | Sintaxis |
| --- | --- |
| Clases ES6 | `class Person { constructor(name) { this.name = name } }` |
| Herencia | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// Clases ES6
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

// Herencia
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Manejo de Errores

### Try/Catch/Finally

| Acción | Sintaxis |
| --- | --- |
| Manejo básico de errores | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Manejo de errores asíncronos | `getData().catch(console.error)` |

```javascript
// Manejo básico de errores
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Error occurred:', error.message)
} finally {
  console.log('Cleanup code runs here')
}

// Manejo de errores asíncronos
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Async error:', error)
    throw error // Re-lanzar si es necesario
  }
}
```

### Errores Personalizados y Depuración

| Acción | Sintaxis |
| --- | --- |
| Clase de error personalizada | `class ValidationError extends Error {}` |
| Lanzar error personalizado | `throw new ValidationError('Invalid email')` |
| Métodos de depuración de consola | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Clase de error personalizada
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Lanzar error personalizado
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Invalid email format', 'email')
  }
}
```

## Almacenamiento Local y JSON

### API LocalStorage

| Acción | Sintaxis |
| --- | --- |
| Almacenar datos | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Recuperar datos | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Eliminar datos | `localStorage.removeItem('username')` |
| Eliminar todos los elementos | `localStorage.clear()` |
| Verificar si la clave existe | `localStorage.getItem('username') !== null` |

### Operaciones JSON

<!-- quick: JSON.stringify(data, null, 2) -->

| Acción | Sintaxis |
| --- | --- |
| Objeto JavaScript a cadena JSON | `const jsonString = JSON.stringify(user)` |
| Cadena JSON a objeto JavaScript | `const userObj = JSON.parse(jsonString)` |
| JSON con reemplazador/reviver personalizado | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// Manejar errores de análisis JSON
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Invalid JSON:', error.message)
}
```

## Expresiones Regulares

### Creación y Prueba de Patrones

| Acción | Sintaxis |
| --- | --- |
| Literal de Regex | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| Constructor RegExp | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Método test | `emailRegex.test('user@example.com')` |
| Método match | `'Call 123-456-7890'.match(phoneRegex)` |
| Búsqueda global | `'Call 123-456-7890'.match(/\d+/g)` |

### Métodos de Cadena con Regex

| Acción | Sintaxis |
| --- | --- |
| Reemplazar con regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Dividir con regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Método search | `'Hello World 123'.search(/\d+/)` |

```javascript
// Patrones comunes
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## Configuración y Entorno de JavaScript

### Consola del Navegador

| Acción | Sintaxis |
| --- | --- |
| Ir a la pestaña Console | `console.log('Hello JavaScript!')` |
| Probar código directamente | `console.log(5 + 10)` |
| Incluir scripts en HTML | `<script type="module" src="app.js"></script>` |

### Entorno Node.js

| Acción | Sintaxis |
| --- | --- |
| Verificar instalación | `node --version` |
| npm | `npm --version` |
| Ejecutar archivo JavaScript | `node script.js` |
| Inicializar proyecto npm | `npm init -y` |
| Instalar paquetes | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Herramientas de Desarrollo Modernas

| Acción | Sintaxis |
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

## Mejores Prácticas y Rendimiento

### Optimización del Rendimiento

| Acción | Sintaxis |
| --- | --- |
| Usar función con debounce | `const debouncedSearch = debounce(searchFunction, 300)` |
| Consultas DOM eficientes | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Debouncing para eventos frecuentes
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Usar función con debounce
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Organización y Estándares del Código

| Acción | Sintaxis |
| --- | --- |
| Usar modo estricto | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Documentación de funciones
/**
 * Calcula el área de un rectángulo
 * @param {number} width - El ancho del rectángulo
 * @param {number} height - La altura del rectángulo
 * @returns {number} El área del rectángulo
 */
function calculateArea(width, height) {
  return width * height
}
```

## Pruebas de JavaScript

### Pruebas Unitarias con Jest

| Acción | Sintaxis |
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

### Pruebas y Depuración en el Navegador

| Acción | Sintaxis |
| --- | --- |
| Establecer puntos de interrupción (breakpoints) | `debugger` |
| Métodos de consola para depuración | `console.log('Variable value:', variable)` |
| assert | `console.assert(x > 0, 'x should be positive')` |
| trace | `console.trace('Function call stack')` |
| Medición de rendimiento | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Revisar entradas de rendimiento | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Medición de rendimiento
performance.mark('start')
// ... código a medir
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Revisar entradas de rendimiento
const measurements = performance.getEntriesByType('measure')
```

## Enlaces Relevantes

- [Hoja de Trucos de HTML](./html.md)
- [Hoja de Trucos de CSS](./css.md)
- [Hoja de Trucos de React](./react.md)
- [Hoja de Trucos de Desarrollo Web](./web-development.md)
- [Guía rápida de expresiones regulares](./regex.md)
