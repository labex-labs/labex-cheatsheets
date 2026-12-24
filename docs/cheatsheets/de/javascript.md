---
reference: syntax
title: 'JavaScript Spickzettel | LabEx'
description: 'Lernen Sie JavaScript-Programmierung mit diesem umfassenden Spickzettel. Schnelle Referenz für JS-Syntax, ES6+, DOM-Manipulation, Async/Await, Node.js und moderne Webentwicklung.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# JavaScript Spickzettel

> [Lernen Sie JavaScript mit praktischen Labs](https://labex.io/de/learn/javascript)
>
> Lernen Sie die JavaScript-Programmierung durch praktische Labs und reale Szenarien. LabEx bietet umfassende JavaScript-Kurse, die wesentliche Syntax, Funktionen, DOM-Manipulation, asynchrone Programmierung und moderne ES6+-Funktionen abdecken. Meistern Sie JavaScript für effiziente Webentwicklung und Programmier-Workflows.

## Variablen & Datentypen

### Variablendeklarationen: `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Aufgabe | Syntax |
| --- | --- |
| Block-scoped, veränderbar | `let age = 25` |
| Kann neu zugewiesen werden | `age = 26` |
| Feste Bindung | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| Objekteigenschaften können geändert werden | `user.age = 30` |
| Funktions-scoped (in modernem JS vermeiden) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
Was ist der Hauptunterschied zwischen `let` und `const`?

- [ ] let ist funktions-scoped, const ist block-scoped
- [x] let erlaubt Neuzuweisung, const erlaubt keine Neuzuweisung
- [ ] const kann nur für Zahlen verwendet werden, let kann für jeden Typ verwendet werden
- [ ] Es gibt keinen Unterschied

Sowohl `let` als auch `const` sind block-scoped, aber `let` erlaubt es Ihnen, die Variable neu zuzuweisen, während `const` die Neuzuweisung verhindert. Objekte, die mit `const` deklariert wurden, können jedoch immer noch ihre Eigenschaften ändern.
:::

### Primitive Typen

| Aufgabe | Syntax |
| --- | --- |
| String | `let message = 'Hello World'` |
| Template-Literal | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Dezimalzahl | `let float = 3.14` |
| Exponentialschreibweise | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| Große Ganzzahl | `const large = 42n` |

### Typüberprüfung: `typeof`, `instanceof`

<!-- quick: typeof value -->

| Ergebnis | Syntax |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Typkonvertierung

| Ergebnis | Syntax |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (doppelte Negation) | `!!'text'` |

## Funktionen

### Funktionsdeklarationen

| Aufgabe | Syntax |
| --- | --- |
| Funktionsdeklaration (gehoisted) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Funktion mit Standardparametern | `function multiply(a, b = 1) { return a * b }` |
| Rest-Parameter | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Funktionsausdrücke & Pfeilfunktionen

| Aufgabe | Syntax |
| --- | --- |
| Funktionsausdruck | `const add = function (a, b) { return a + b }` |
| Pfeilfunktion (prägnant) | `const subtract = (a, b) => a - b` |
| Pfeilfunktion mit Block-Body | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
Was ist ein Schlüsselmerkmal von Pfeilfunktionen?

- [ ] Sie werden wie Funktionsdeklarationen gehoisted
- [ ] Sie haben ihre eigene `this`-Bindung
- [x] Sie erben `this` aus dem umgebenden Gültigkeitsbereich
- [ ] Sie können keine Werte zurückgeben

Pfeilfunktionen haben keine eigene `this`-Bindung. Stattdessen erben sie `this` aus dem lexikalischen (umgebenden) Gültigkeitsbereich, was sie nützlich für Callbacks und Event-Handler macht, bei denen der Kontext beibehalten werden soll.
:::

### Funktionen höherer Ordnung

| Aufgabe | Syntax |
| --- | --- |
| Funktion, die eine Funktion zurückgibt | `const multiplyBy = n => x => n * x` |
| Funktion als Parameter | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Funktion, die eine Funktion zurückgibt
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Funktion als Parameter
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Arrays & Objekte

### Array-Methoden: `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Aufgabe | Syntax |
| --- | --- |
| Jedes Element transformieren | `[1, 2, 3].map(x => x * 2)` |
| Elemente filtern | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Zu einem einzelnen Wert reduzieren | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Methoden verketten | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
Was gibt `filter()` zurück?

- [x] Ein neues Array mit Elementen, die den Test bestehen
- [ ] Das erste Element, das den Test besteht
- [ ] Ein einzelner Wert, der aus dem Array reduziert wurde
- [ ] Das ursprüngliche Array, das an Ort und Stelle geändert wurde

Die Methode `filter()` erstellt ein neues Array, das alle Elemente enthält, die den durch die bereitgestellte Funktion implementierten Test bestehen. Sie modifiziert nicht das ursprüngliche Array.
:::

### Array-Dienstprogramme: `find()`, `includes()`, `sort()`

| Aufgabe | Syntax |
| --- | --- |
| Element finden | `[12, 34, 50].find(x => x > 30)` |
| Prüfen, ob Array Wert enthält | `[1, 2, 3].includes(2)` |
| Array sortieren | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Element finden
const user = users.find((u) => u.age > 30)

// Prüfen, ob Array Wert enthält
;[1, 2, 3].includes(2) // true

// Array sortieren
const sorted = users.sort((a, b) => a.age - b.age)
```

### Objekterstellung & -manipulation

| Aufgabe | Syntax |
| --- | --- |
| Objektliteral | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Objektzuweisung | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Destrukturierungszuweisung

<!-- quick: const { name } = user; -->

| Aufgabe | Syntax |
| --- | --- |
| Array-Destrukturierung | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Objekt-Destrukturierung | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Funktionsparameter-Destrukturierung | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## DOM-Manipulation

### Elementauswahl: `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Aufgabe | Syntax |
| --- | --- |
| Nach ID auswählen | `const header = document.getElementById('main-header')` |
| Nach CSS-Selektor auswählen (erste Übereinstimmung) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Mehrere Elemente auswählen | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| NodeList in Array umwandeln | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
Was ist der Unterschied zwischen `querySelector()` und `querySelectorAll()`?

- [ ] Es gibt keinen Unterschied
- [ ] querySelector ist schneller
- [x] querySelector gibt das erste passende Element zurück, querySelectorAll gibt alle passenden Elemente zurück
- [ ] querySelector funktioniert mit IDs, querySelectorAll funktioniert mit Klassen

`querySelector()` gibt das erste Element zurück, das mit dem CSS-Selektor übereinstimmt, während `querySelectorAll()` eine NodeList zurückgibt, die alle übereinstimmenden Elemente enthält. Verwenden Sie `querySelector()`, wenn Sie ein Element benötigen, und `querySelectorAll()`, wenn Sie mehrere benötigen.
:::

### Elementmodifikation

| Aufgabe | Syntax |
| --- | --- |
| Textinhalt ändern | `element.textContent = 'Neuer Text'` |
| HTML | `element.innerHTML = 'Fetter Text'` |
| Attribute ändern | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Klassen ändern | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Elemente erstellen & einfügen

| Aufgabe | Syntax |
| --- | --- |
| Neues Element erstellen | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Elemente einfügen | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Am Anfang einfügen | `parent.prepend(div)` |
| Am Ende einfügen | `parent.append(div)` |
| Vor div einfügen | `div.before(newElement)` |
| Nach div einfügen | `div.after(newElement)` |

### Elemente stylen

| Aufgabe | Syntax |
| --- | --- |
| Direkte Stiländerung | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Mehrere Stile festlegen | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Berechnete Stile abrufen | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Ereignisbehandlung

### Hinzufügen von Event-Listenern

| Aufgabe | Syntax |
| --- | --- |
| Basis-Event-Listener | `button.addEventListener('click', handleClick)` |
| Event-Handler als Pfeilfunktion | `button.addEventListener('click', e => e.preventDefault())` |
| Event-Listener mit Optionen | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Basis-Event-Listener
button.addEventListener('click', function (event) {
  console.log('Button geklickt!')
})

// Event-Handler als Pfeilfunktion
button.addEventListener('click', (e) => {
  e.preventDefault() // Standardverhalten verhindern
  console.log('Geklickt:', e.target)
})

// Event-Listener mit Optionen
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Ereignistypen & -eigenschaften

| Aufgabe | Syntax |
| --- | --- |
| Mausereignisse | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| Tastaturereignisse | `input.addEventListener('keydown', e => console.log(e.key))` |
| Formularereignisse | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Taste gedrückt:', e.key)
  if (e.key === 'Enter') {
    // Enter-Taste behandeln
  }
})
```

### Ereignisdelegation

| Aufgabe | Syntax |
| --- | --- |
| Ereignisdelegation am Elternelement | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Event-Listener entfernen | `button.removeEventListener('click', handleClick)` |

```javascript
// Ereignisdelegation am Elternelement
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('Listenpunkt geklickt:', e.target.textContent)
  }
})

// Event-Listener entfernen
function handleClick(e) {
  console.log('Geklickt')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Benutzerdefinierte Ereignisse

| Aufgabe | Syntax |
| --- | --- |
| Benutzerdefiniertes Ereignis erstellen | `const login = new CustomEvent('userLogin', { detail: user })` |
| Auf benutzerdefiniertes Ereignis hören | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Ereignis auslösen | `element.dispatchEvent(login)` |

```javascript
// Benutzerdefiniertes Ereignis erstellen
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Auf benutzerdefiniertes Ereignis hören
element.addEventListener('userLogin', (e) => {
  console.log('Benutzer angemeldet:', e.detail.username)
})

// Ereignis auslösen
element.dispatchEvent(customEvent)
```

## Asynchrone Programmierung

### Promises: `Promise`, `then()`, `catch()`

| Aufgabe | Syntax |
| --- | --- |
| Ein Promise erstellen | `const result = Promise.resolve('Hello')` |
| Promises verwenden | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Ein Promise erstellen
const fetchData = new Promise((resolve, reject) => {
  setTimeout(() => {
    const success = true
    if (success) {
      resolve({ data: 'Hello World' })
    } else {
      reject(new Error('Fehler beim Abrufen'))
    }
  }, 1000)
})

// Promises verwenden
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Fertig'))
```

### Async/Await: `async`, `await`

| Aufgabe | Syntax |
| --- | --- |
| Async-Funktion | `async function load() { return fetch('/api/data') }` |
| Async-Funktion verwenden | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Async-Funktion
async function getData() {
  try {
    const response = await fetch('/api/data')
    const data = await response.json()
    return data
  } catch (error) {
    console.error('Fehler:', error)
    throw error
  }
}

// Async-Funktion verwenden
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### Fetch API: `fetch()`

| Aufgabe | Syntax |
| --- | --- |
| GET-Anfrage | `fetch('/api/users').then(r => r.json())` |
| POST-Anfrage | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Promise-Dienstprogramme: `Promise.all()`, `Promise.race()`

| Aufgabe | Syntax |
| --- | --- |
| Warten, bis alle Promises aufgelöst sind | `Promise.all(promises)` |
| Erstes erfülltes oder abgelehntes Promise | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Warten, bis alle Promises aufgelöst sind
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Benutzer:', users)
    console.log('Beiträge:', posts)
  })

// Race - das erste Promise, das aufgelöst wird, gewinnt
Promise.race(promises).then((firstResponse) => console.log('Erste Antwort'))
```

## ES6+ Moderne Funktionen

### Template-Literale & Spread-Operator

| Aufgabe | Syntax |
| --- | --- |
| Template-Literale | `` const message = `Hello, ${user.name}!` `` |
| Mehrzeilige Strings | `` const text = `first\nsecond` `` |
| Spread-Operator | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Template-Literale
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Mehrzeilige Strings
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Klassen & Module

| Aufgabe | Syntax |
| --- | --- |
| ES6 Klassen | `class Person { constructor(name) { this.name = name } }` |
| Vererbung | `class Student extends Person {}` |
| export | `export const helper = () => 42` |
| default | `export default Person` |
| import | `import Person, { helper } from './person.js'` |

```javascript
// ES6 Klassen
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

// Vererbung
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Fehlerbehandlung

### Try/Catch/Finally

| Aufgabe | Syntax |
| --- | --- |
| Grundlegende Fehlerbehandlung | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Asynchrone Fehlerbehandlung | `getData().catch(console.error)` |

```javascript
// Grundlegende Fehlerbehandlung
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Fehler aufgetreten:', error.message)
} finally {
  console.log('Aufräumcode läuft hier')
}

// Asynchrone Fehlerbehandlung
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Asynchroner Fehler:', error)
    throw error // Erneut werfen, falls nötig
  }
}
```

### Benutzerdefinierte Fehler & Debugging

| Aufgabe | Syntax |
| --- | --- |
| Benutzerdefinierte Fehlerklasse | `class ValidationError extends Error {}` |
| Benutzerdefinierten Fehler auslösen | `throw new ValidationError('Invalid email')` |
| Konsolen-Debugging-Methoden | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Benutzerdefinierte Fehlerklasse
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Benutzerdefinierten Fehler auslösen
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError('Ungültiges E-Mail-Format', 'email')
  }
}
```

## Local Storage & JSON

### LocalStorage API

| Aufgabe | Syntax |
| --- | --- |
| Daten speichern | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Daten abrufen | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Daten entfernen | `localStorage.removeItem('username')` |
| Alle Elemente entfernen | `localStorage.clear()` |
| Prüfen, ob Schlüssel existiert | `localStorage.getItem('username') !== null` |

### JSON-Operationen

<!-- quick: JSON.stringify(data, null, 2) -->

| Aufgabe | Syntax |
| --- | --- |
| JavaScript-Objekt zu JSON-String | `const jsonString = JSON.stringify(user)` |
| JSON-String zu JavaScript-Objekt | `const userObj = JSON.parse(jsonString)` |
| JSON mit benutzerdefiniertem Replacer/Reviver | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// JSON-Parsing-Fehler behandeln
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('Ungültiges JSON:', error.message)
}
```

## Reguläre Ausdrücke

### Muster erstellen & testen

| Aufgabe | Syntax |
| --- | --- |
| Regex-Literal | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| RegExp-Konstruktor | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Test-Methode | `emailRegex.test('user@example.com')` |
| Match-Methode | `'Call 123-456-7890'.match(phoneRegex)` |
| Globale Suche | `'Call 123-456-7890'.match(/\d+/g)` |

### String-Methoden mit Regex

| Aufgabe | Syntax |
| --- | --- |
| Ersetzen mit Regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Aufteilen mit Regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Search-Methode | `'Hello World 123'.search(/\d+/)` |

```javascript
// Häufige Muster
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## JavaScript-Setup & Umgebung

### Browser-Konsole

| Aufgabe | Syntax |
| --- | --- |
| Zum Konsolen-Tab wechseln | `console.log('Hello JavaScript!')` |
| Code direkt testen | `console.log(5 + 10)` |
| Skripte in HTML einbinden | `<script type="module" src="app.js"></script>` |

### Node.js-Umgebung

| Aufgabe | Syntax |
| --- | --- |
| Installation prüfen | `node --version` |
| npm | `npm --version` |
| JavaScript-Datei ausführen | `node script.js` |
| npm-Projekt initialisieren | `npm init -y` |
| Pakete installieren | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Moderne Entwicklungswerkzeuge

| Aufgabe | Syntax |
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

### Performance-Optimierung

| Aufgabe | Syntax |
| --- | --- |
| Debounced Funktion verwenden | `const debouncedSearch = debounce(searchFunction, 300)` |
| Effiziente DOM-Abfragen | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Debouncing für häufige Ereignisse
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Debounced Funktion verwenden
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Code-Organisation & Standards

| Aufgabe | Syntax |
| --- | --- |
| Strikten Modus verwenden | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Funktionsdokumentation
/**
 * Berechnet die Fläche eines Rechtecks
 * @param {number} width - Die Breite des Rechtecks
 * @param {number} height - Die Höhe des Rechtecks
 * @returns {number} Die Fläche des Rechtecks
 */
function calculateArea(width, height) {
  return width * height
}
```

## Testen von JavaScript-Code

### Unit-Tests mit Jest

| Aufgabe | Syntax |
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

test('addiert 1 + 2 zu 3', () => {
  expect(add(1, 2)).toBe(3)
})

test('multipliziert 3 * 4 zu 12', () => {
  expect(multiply(3, 4)).toBe(12)
})
```

### Browser-Tests & Debugging

| Aufgabe | Syntax |
| --- | --- |
| Breakpoints setzen | `debugger` |
| Konsolenmethoden zum Debuggen | `console.log('Wert der Variablen:', variable)` |
| assert | `console.assert(x > 0, 'x sollte positiv sein')` |
| trace | `console.trace('Funktionsaufrufstapel')` |
| Performance-Messung | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Performance-Einträge prüfen | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Performance-Messung
performance.mark('start')
// ... zu messender Code
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Performance-Einträge prüfen
const measurements = performance.getEntriesByType('measure')
```

## Relevante Links

- [HTML Spickzettel](./html.md)
- [CSS Spickzettel](./css.md)
- [React Spickzettel](./react.md)
- [Webentwicklung Spickzettel](./web-development.md)
- [Regex Spickzettel](./regex.md)
