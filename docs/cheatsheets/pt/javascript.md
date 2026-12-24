---
reference: syntax
title: 'Folha de Cola JavaScript | LabEx'
description: 'Aprenda programação JavaScript com esta folha de cola abrangente. Referência rápida para sintaxe JS, ES6+, manipulação DOM, async/await, Node.js e desenvolvimento web moderno.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# Folha de Dicas de JavaScript

> [Aprenda JavaScript com Laboratórios Práticos](https://labex.io/pt/learn/javascript)
>
> Aprenda programação JavaScript através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de JavaScript que cobrem sintaxe essencial, funções, manipulação de DOM, programação assíncrona e recursos modernos do ES6+. Domine JavaScript para fluxos de trabalho eficientes de desenvolvimento web e programação.

## Variáveis e Tipos de Dados

### Declarações de Variáveis: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Ação | Sintaxe |
| --- | --- |
| Escopo de bloco, mutável | `let age = 25` |
| Pode ser reatribuído | `age = 26` |
| Vínculo fixo | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| Propriedades de objeto podem ser modificadas | `user.age = 30` |
| Escopo de função (evitar em JS moderno) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
Qual é a principal diferença entre `let` e `const`?

- [ ] let tem escopo de função, const tem escopo de bloco
- [x] let permite reatribuição, const não permite reatribuição
- [ ] const só pode ser usado para números, let pode ser usado para qualquer tipo
- [ ] Não há diferença

Tanto `let` quanto `const` têm escopo de bloco, mas `let` permite que você reatribua a variável, enquanto `const` impede a reatribuição. No entanto, as propriedades de objetos `const` ainda podem ser modificadas.
:::

### Tipos Primitivos

| Ação | Sintaxe |
| --- | --- |
| String | `let message = 'Hello World'` |
| Template literal | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Decimal | `let float = 3.14` |
| Notação científica | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| Inteiro grande | `const large = 42n` |

### Verificação de Tipo: `typeof`, `instanceof`

<!-- quick: typeof value -->

| Resultado | Sintaxe |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Conversão de Tipo

| Resultado | Sintaxe |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (negação dupla) | `!!'text'` |

## Funções

### Declarações de Função

| Ação | Sintaxe |
| --- | --- |
| Declaração de função (hoisted) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Função com parâmetros padrão | `function multiply(a, b = 1) { return a * b }` |
| Parâmetros restantes (rest parameters) | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Expressões de Função e Funções de Seta (Arrow Functions)

| Ação | Sintaxe |
| --- | --- |
| Expressão de função | `const add = function (a, b) { return a + b }` |
| Função de seta (concisa) | `const subtract = (a, b) => a - b` |
| Função de seta com corpo de bloco | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
Qual é uma característica chave das funções de seta (arrow functions)?

- [ ] Elas são içadas (hoisted) como declarações de função
- [ ] Elas têm sua própria ligação `this`
- [x] Elas herdam `this` do escopo envolvente
- [ ] Elas não podem retornar valores

As funções de seta não têm sua própria ligação `this`. Em vez disso, elas herdam `this` do escopo léxico (envolvente), o que as torna úteis para callbacks e manipuladores de eventos onde você deseja preservar o contexto.
:::

### Funções de Ordem Superior (Higher-Order Functions)

| Ação | Sintaxe |
| --- | --- |
| Função que retorna uma função | `const multiplyBy = n => x => n * x` |
| Função como parâmetro | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Função que retorna uma função
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Função como parâmetro
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Arrays e Objetos

### Métodos de Array: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Ação | Sintaxe |
| --- | --- |
| Transformar cada elemento | `[1, 2, 3].map(x => x * 2)` |
| Filtrar elementos | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Reduzir para um único valor | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Encadear métodos | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
O que `filter()` retorna?

- [x] Um novo array com os elementos que passam no teste
- [ ] O primeiro elemento que passa no teste
- [ ] Um único valor reduzido do array
- [ ] O array original modificado no local

O método `filter()` cria um novo array contendo todos os elementos que passam no teste implementado pela função fornecida. Ele não modifica o array original.
:::

### Utilitários de Array: `find()`, `includes()`, `sort()`

| Ação | Sintaxe |
| --- | --- |
| Encontrar elemento | `[12, 34, 50].find(x => x > 30)` |
| Verificar se o array inclui valor | `[1, 2, 3].includes(2)` |
| Ordenar array | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Encontrar elemento
const user = users.find((u) => u.age > 30)

// Verificar se o array inclui valor
;[1, 2, 3].includes(2) // true

// Ordenar array
const sorted = users.sort((a, b) => a.age - b.age)
```

### Criação e Manipulação de Objetos

| Ação | Sintaxe |
| --- | --- |
| Literal de objeto | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Atribuição de objeto | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Atribuição por Desestruturação (Destructuring Assignment)

<!-- quick: const { name } = user; -->

| Ação | Sintaxe |
| --- | --- |
| Desestruturação de Array | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Desestruturação de Objeto | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Desestruturação de parâmetro de função | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## Manipulação do DOM

### Seleção de Elementos: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Ação | Sintaxe |
| --- | --- |
| Selecionar por ID | `const header = document.getElementById('main-header')` |
| Selecionar por seletor CSS (primeira correspondência) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Selecionar múltiplos elementos | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| Converter NodeList para Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
Qual é a diferença entre `querySelector()` e `querySelectorAll()`?

- [ ] Não há diferença
- [ ] querySelector é mais rápido
- [x] querySelector retorna o primeiro elemento correspondente, querySelectorAll retorna todos os elementos correspondentes
- [ ] querySelector funciona com IDs, querySelectorAll funciona com classes

`querySelector()` retorna o primeiro elemento que corresponde ao seletor CSS, enquanto `querySelectorAll()` retorna uma NodeList contendo todos os elementos correspondentes. Use `querySelector()` quando precisar de um elemento, e `querySelectorAll()` quando precisar de vários.
:::

### Modificação de Elementos

| Ação | Sintaxe |
| --- | --- |
| Alterar conteúdo de texto | `element.textContent = 'New text'` |
| HTML | `element.innerHTML = 'Bold text'` |
| Modificar atributos | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Alterar classes | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Criação e Inserção de Elementos

| Ação | Sintaxe |
| --- | --- |
| Criar novo elemento | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Inserir elementos | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Inserir no início | `parent.prepend(div)` |
| Inserir no final | `parent.append(div)` |
| Inserir antes de div | `div.before(newElement)` |
| Inserir depois de div | `div.after(newElement)` |

### Estilização de Elementos

| Ação | Sintaxe |
| --- | --- |
| Modificação direta de estilo | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Definir múltiplos estilos | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Obter estilos computados | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Manipulação de Eventos

### Adicionar Ouvintes de Eventos (Event Listeners)

| Ação | Sintaxe |
| --- | --- |
| Ouvinte de evento básico | `button.addEventListener('click', handleClick)` |
| Manipulador de evento de função de seta | `button.addEventListener('click', e => e.preventDefault())` |
| Ouvinte de evento com opções | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Ouvinte de evento básico
button.addEventListener('click', function (event) {
  console.log('Button clicked!')
})

// Manipulador de evento de função de seta
button.addEventListener('click', (e) => {
  e.preventDefault() // Prevenir comportamento padrão
  console.log('Clicked:', e.target)
})

// Ouvinte de evento com opções
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Tipos de Eventos e Propriedades

| Ação | Sintaxe |
| --- | --- |
| Eventos do mouse | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| Eventos de teclado | `input.addEventListener('keydown', e => console.log(e.key))` |
| Eventos de formulário | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Key pressed:', e.key)
  if (e.key === 'Enter') {
    // Lidar com a tecla Enter
  }
})
```

### Delegação de Eventos

| Ação | Sintaxe |
| --- | --- |
| Delegação de eventos no elemento pai | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Removendo ouvintes de eventos | `button.removeEventListener('click', handleClick)` |

```javascript
// Delegação de eventos no elemento pai
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('List item clicked:', e.target.textContent)
  }
})

// Removendo ouvintes de eventos
function handleClick(e) {
  console.log('Clicked')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Eventos Personalizados

| Ação | Sintaxe |
| --- | --- |
| Criar evento personalizado | `const login = new CustomEvent('userLogin', { detail: user })` |
| Ouvir evento personalizado | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Disparar evento | `element.dispatchEvent(login)` |

```javascript
// Criar evento personalizado
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Ouvir evento personalizado
element.addEventListener('userLogin', (e) => {
  console.log('User logged in:', e.detail.username)
})

// Disparar evento
element.dispatchEvent(customEvent)
```

## Programação Assíncrona

### Promises: `Promise`, `then()`, `catch()`

| Ação | Sintaxe |
| --- | --- |
| Criando uma promise | `const result = Promise.resolve('Hello')` |
| Usando promises | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Criando uma promise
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

// Usando promises
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Done'))
```

### Async/Await: `async`, `await`

| Ação | Sintaxe |
| --- | --- |
| Função Async | `async function load() { return fetch('/api/data') }` |
| Usando função async | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Função Async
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

// Usando função async
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### API Fetch: `fetch()`

| Ação | Sintaxe |
| --- | --- |
| Requisição GET | `fetch('/api/users').then(r => r.json())` |
| Requisição POST | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Utilitários de Promise: `Promise.all()`, `Promise.race()`

| Ação | Sintaxe |
| --- | --- |
| Esperar todas as promises resolverem | `Promise.all(promises)` |
| Primeira promessa cumprida ou rejeitada | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Esperar todas as promises resolverem
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Users:', users)
    console.log('Posts:', posts)
  })

// Race - a primeira promise a resolver vence
Promise.race(promises).then((firstResponse) => console.log('First response'))
```

## Recursos Modernos ES6+

### Template Literals e Spread Operator

| Ação | Sintaxe |
| --- | --- |
| Template literals | `` const message = `Hello, ${user.name}!` `` |
| Strings de múltiplas linhas | `` const text = `first\nsecond` `` |
| Spread operator | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Template literals
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Strings de múltiplas linhas
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Classes e Módulos

| Ação | Sintaxe |
| --- | --- |
| Classes ES6 | `class Person { constructor(name) { this.name = name } }` |
| Herança | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// Classes ES6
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

// Herança
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Tratamento de Erros

### Try/Catch/Finally

| Ação | Sintaxe |
| --- | --- |
| Tratamento básico de erro | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Tratamento de erro assíncrono | `getData().catch(console.error)` |

```javascript
// Tratamento básico de erro
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Error occurred:', error.message)
} finally {
  console.log('Cleanup code runs here')
}

// Tratamento de erro assíncrono
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Async error:', error)
    throw error // Re-lançar se necessário
  }
}
```

### Erros Personalizados e Depuração

| Ação | Sintaxe |
| --- | --- |
| Classe de erro personalizada | `class ValidationError extends Error {}` |
| Lançar erro personalizado | `throw new ValidationError('Invalid email')` |
| Métodos de depuração do console | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Classe de erro personalizada
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Lançar erro personalizado
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Invalid email format', 'email')
  }
}
```

## Local Storage e JSON

### API LocalStorage

| Ação | Sintaxe |
| --- | --- |
| Armazenar dados | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Recuperar dados | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Remover dados | `localStorage.removeItem('username')` |
| Remover todos os itens | `localStorage.clear()` |
| Verificar se a chave existe | `localStorage.getItem('username') !== null` |

### Operações JSON

<!-- quick: JSON.stringify(data, null, 2) -->

| Ação | Sintaxe |
| --- | --- |
| Objeto JavaScript para string JSON | `const jsonString = JSON.stringify(user)` |
| String JSON para objeto JavaScript | `const userObj = JSON.parse(jsonString)` |
| JSON com replacer/reviver personalizado | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// Lidar com erros de análise JSON
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Invalid JSON:', error.message)
}
```

## Expressões Regulares

### Criação e Teste de Padrões

| Ação | Sintaxe |
| --- | --- |
| Literal de Regex | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| Construtor RegExp | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Método test | `emailRegex.test('user@example.com')` |
| Método match | `'Call 123-456-7890'.match(phoneRegex)` |
| Busca global | `'Call 123-456-7890'.match(/\d+/g)` |

### Métodos de String com Regex

| Ação | Sintaxe |
| --- | --- |
| Substituir com regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Dividir com regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Método search | `'Hello World 123'.search(/\d+/)` |

```javascript
// Padrões comuns
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## Configuração e Ambiente JavaScript

### Console do Navegador

| Ação | Sintaxe |
| --- | --- |
| Ir para a aba Console | `console.log('Hello JavaScript!')` |
| Testar código diretamente | `console.log(5 + 10)` |
| Incluir scripts no HTML | `<script type="module" src="app.js"></script>` |

### Ambiente Node.js

| Ação | Sintaxe |
| --- | --- |
| Verificar instalação | `node --version` |
| npm | `npm --version` |
| Executar arquivo JavaScript | `node script.js` |
| Inicializar projeto npm | `npm init -y` |
| Instalar pacotes | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Ferramentas de Desenvolvimento Modernas

| Ação | Sintaxe |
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

## Melhores Práticas e Desempenho

### Otimização de Desempenho

| Ação | Sintaxe |
| --- | --- |
| Usar função debounced | `const debouncedSearch = debounce(searchFunction, 300)` |
| Consultas DOM eficientes | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Debouncing para eventos frequentes
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Usar função debounced
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Organização de Código e Padrões

| Ação | Sintaxe |
| --- | --- |
| Usar modo estrito | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Documentação de função
/**
 * Calcula a área de um retângulo
 * @param {number} width - A largura do retângulo
 * @param {number} height - A altura do retângulo
 * @returns {number} A área do retângulo
 */
function calculateArea(width, height) {
  return width * height
}
```

## Testando Código JavaScript

### Teste Unitário com Jest

| Ação | Sintaxe |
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

### Teste e Depuração no Navegador

| Ação | Sintaxe |
| --- | --- |
| Definir breakpoints | `debugger` |
| Métodos de console para depuração | `console.log('Variable value:', variable)` |
| assert | `console.assert(x > 0, 'x should be positive')` |
| trace | `console.trace('Function call stack')` |
| Cronometragem de desempenho | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Verificar entradas de desempenho | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Cronometragem de desempenho
performance.mark('start')
// ... código para medir
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Verificar entradas de desempenho
const measurements = performance.getEntriesByType('measure')
```

## Links Relevantes

- [Folha de Dicas de HTML](./html.md)
- [Folha de Dicas de CSS](./css.md)
- [Folha de Dicas de React](./react.md)
- [Folha de Dicas de Desenvolvimento Web](./web-development.md)
- [Guia rápido de expressões regulares](./regex.md)
