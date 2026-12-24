---
reference: syntax
title: 'Webentwicklung Spickzettel | LabEx'
description: 'Webentwicklung lernen mit diesem umfassenden Spickzettel. Schnelle Referenz für HTML, CSS, JavaScript, APIs, responsives Design, Leistungsoptimierung und Full-Stack-Essentials.'
pdfUrl: '/cheatsheets/pdf/web-development-cheatsheet.pdf'
---

# Webentwicklung Spickzettel

> [Webentwicklung mit Hands-On Labs lernen](https://labex.io/de/learn/web-development)
>
> Lernen Sie Webentwicklung durch praktische Labs und reale Szenarien. LabEx bietet umfassende Webentwicklungskurse, die wesentliche HTML-, CSS-, JavaScript-, DOM-Manipulation und responsives Design abdecken. Meistern Sie das Erstellen interaktiver und responsiver Websites für moderne Webentwicklungs-Workflows.

## HTML Grundlagen & Dokumentstruktur

### Grundlegende HTML-Struktur: `<!DOCTYPE html>`

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie die Grundlage jeder Webseite. | `<!doctype html>` |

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

### Semantische Elemente: `<header>` / `<main>` / `<footer>`

<!-- quick: <main>Content</main> -->

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie aussagekräftige HTML5-Semantikelemente für eine bessere Struktur. | `<main><article>Text</article></main>` |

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
Was ist der Hauptvorteil der Verwendung semantischer HTML-Elemente wie `header`, `main` und `footer`?

- [ ] Sie lassen die Seite schneller laden
- [x] Sie verbessern die Barrierefreiheit und SEO, indem sie der Struktur Bedeutung verleihen
- [ ] Sie stylen die Seite automatisch
- [ ] Sie sind für die Funktion von JavaScript erforderlich

Semantische HTML-Elemente verleihen der Dokumentstruktur Bedeutung und erleichtern es Screenreadern, Suchmaschinen und Entwicklern, die Inhaltsorganisation zu verstehen. Dies verbessert die Barrierefreiheit und SEO.
:::

### Textelemente: `<h1>` bis `<h6>` / `<p>`

| Aufgabe | Syntax |
| --- | --- |
| Strukturieren Sie Inhalte mit korrekter Überschriftenhierarchie und Absätzen. | `<h1>Title</h1><p>Body</p>` |

```html
<h1>Main Title</h1>
<h2>Section Heading</h2>
<h3>Subsection</h3>
<p>
  This is a paragraph with <strong>bold text</strong> and <em>italic text</em>.
</p>
<p>Another paragraph with a <a href="https://example.com">link</a>.</p>
```

### Listen: `<ul>` / `<ol>` / `<li>`

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie organisierte Listen mit Informationen. | `<ul><li>Item</li></ul>` |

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

### Bilder & Medien: `<img>` / `<video>` / `<audio>`

| Aufgabe | Syntax |
| --- | --- |
| Betten Sie Multimedia-Inhalte mit den richtigen Attributen ein. | `<img src="logo.svg" alt="LabEx">` |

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

### Tabellen: `<table>` / `<tr>` / `<td>`

| Aufgabe | Syntax |
| --- | --- |
| Zeigen Sie tabellarische Daten mit der richtigen Struktur an. | `<table><tr><td>Value</td></tr></table>` |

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

## Formulare & Benutzereingaben

### Formularstruktur: `<form>`

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie den Container für Benutzereingaben und Steuerelemente. | `<form method="post"><button>Submit</button></form>` |

```html
<form action="/submit" method="POST">
  <label for="name">Name:</label>
  <input type="text" id="name" name="name" required />

  <label for="email">Email:</label>
  <input type="email" id="email" name="email" required />

  <button type="submit">Submit</button>
</form>
```

### Eingabetypen: `type="text"` / `type="email"`

<!-- quick: <input type="email" required> -->

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie geeignete Eingabetypen für verschiedene Daten. | `<input type="email" required>` |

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

### Formularsteuerelemente: `<select>` / `<textarea>`

| Aufgabe | Syntax |
| --- | --- |
| Stellen Sie verschiedene Möglichkeiten für Benutzer zur Eingabe von Informationen bereit. | `<select><option>First</option></select>` |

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

## CSS Grundlagen & Styling

### CSS-Selektoren: `element` / `.class` / `#id`

| Aufgabe | Syntax |
| --- | --- |
| Zielen Sie auf HTML-Elemente zur Formatierung mit verschiedenen Selektortypen ab. | `.item { color: teal; }` |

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

### Box Model: `margin` / `padding` / `border`

| Aufgabe | Syntax |
| --- | --- |
| Steuern Sie Abstände und Layout mit dem CSS-Box-Modell. | `.box { box-sizing: border-box; padding: 1rem; }` |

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
Was ist der Unterschied zwischen `margin` und `padding` in CSS?

- [ ] Es gibt keinen Unterschied
- [x] Margin ist der Abstand außerhalb des Elements, Padding ist der Abstand innerhalb des Elements
- [ ] Margin ist für den horizontalen Abstand, Padding für den vertikalen Abstand
- [ ] Margin ist für Ränder, Padding für Inhalt

Margin erzeugt Platz außerhalb des Elementrandes (zwischen Elementen), während Padding Platz innerhalb des Elements zwischen Inhalt und Rand erzeugt. Beide beeinflussen den Abstand, jedoch in unterschiedlichen Bereichen.
:::

### Flexbox: `display: flex`

<!-- quick: display: flex; gap: 1rem; -->

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie einfach flexible und reaktionsschnelle Layouts. | `.row { display: flex; gap: 1rem; }` |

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
Was bewirkt `justify-content: center` in Flexbox?

- [x] Zentriert Flex-Elemente entlang der Hauptachse (standardmäßig horizontal)
- [ ] Zentriert Elemente vertikal
- [ ] Verteilt Elemente gleichmäßig
- [ ] Dehnt Elemente aus, um Platz auszufüllen

`justify-content` steuert die Ausrichtung entlang der Hauptachse (standardmäßig horizontal). `center` zentriert alle Flex-Elemente im Container. Verwenden Sie `align-items`, um die Ausrichtung der Querachse (vertikal) zu steuern.
:::

### Grid Layout: `display: grid`

<!-- quick: display: grid; place-items: center; -->

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie komplexe zweidimensionale Layouts. | `.grid { display: grid; grid-template-columns: repeat(2, 1fr); }` |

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

## JavaScript Grundlagen & Programmiergrundlagen

### Variablen: `let` / `const` / `var`

| Aufgabe | Syntax |
| --- | --- |
| Speichern und manipulieren Sie Daten mit verschiedenen Variablendeklarationen. | `const count = 3` |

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

### Funktionen: `function` / Arrow Functions

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie wiederverwendbare Codeblöcke mit unterschiedlicher Funktionssyntax. | `const double = x => x * 2` |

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

### Bedingte Logik: `if` / `else` / `switch`

| Aufgabe | Syntax |
| --- | --- |
| Steuern Sie den Programmfluss mit bedingten Anweisungen. | `const label = active ? 'On' : 'Off'` |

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

### Schleifen: `for` / `while` / Array Methods

| Aufgabe | Syntax |
| --- | --- |
| Iterieren Sie durch Daten und wiederholen Sie Operationen. | `for (const item of items) console.log(item)` |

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

## DOM-Manipulation & Ereignisse

### Elemente auswählen: `querySelector` / `getElementById`

<!-- quick: document.querySelector('main') -->

| Aufgabe | Syntax |
| --- | --- |
| Finden und greifen Sie in JavaScript auf HTML-Elemente zu. | `document.querySelector('main')` |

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

### Inhalt modifizieren: `innerHTML` / `textContent`

| Aufgabe | Syntax |
| --- | --- |
| Ändern Sie den Inhalt und die Attribute von HTML-Elementen. | `element.textContent = 'Ready'` |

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

### Ereignisbehandlung: `addEventListener`

| Aufgabe | Syntax |
| --- | --- |
| Reagieren Sie auf Benutzerinteraktionen und Browserereignisse. | `button.addEventListener('click', handleClick)` |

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

### Elemente erstellen: `createElement` / `appendChild`

| Aufgabe | Syntax |
| --- | --- |
| Dynamisch neue HTML-Elemente erstellen und hinzufügen. | `list.appendChild(document.createElement('li'))` |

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

## Responsives Design & CSS Media Queries

### Viewport Meta-Tag: `viewport`

| Aufgabe | Syntax |
| --- | --- |
| Richten Sie den Viewport für responsives Design ein. | `<meta name="viewport" content="width=device-width, initial-scale=1">` |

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

### Media Queries: `@media`

| Aufgabe | Syntax |
| --- | --- |
| Wenden Sie unterschiedliche Stile basierend auf Bildschirmgröße und Gerätefunktionen an. | `@media (max-width: 40rem) { .grid { display: block; } }` |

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

### Flexible Einheiten: `rem` / `em` / `%` / `vw` / `vh`

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie relative Einheiten für skalierbare und reaktionsschnelle Designs. | `main { width: min(90vw, 60rem); }` |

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

### Responsive Typografie: `clamp()`

| Aufgabe | Syntax |
| --- | --- |
| Erstellen Sie fließende Typografie, die mit der Bildschirmgröße skaliert. | `h1 { font-size: clamp(2rem, 5vw, 4rem); }` |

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

## Debugging & Browser Entwicklertools

### Konsolenmethoden: `console.log()` / `console.error()`

<!-- quick: console.table(data) -->

| Aufgabe | Syntax |
| --- | --- |
| Debuggen und überwachen Sie Ihren Code mit Konsolenausgaben. | `console.table(items)` |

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

### Debugging-Techniken: `debugger` / Breakpoints

| Aufgabe | Syntax |
| --- | --- |
| Halten Sie die Codeausführung an, um Variablen und den Programmzustand zu überprüfen. | `debugger` |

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

### Browser DevTools: Elements / Console / Network

| Aufgabe | Syntax |
| --- | --- |
| Verwenden Sie Browser-Tools, um HTML zu inspizieren, JavaScript zu debuggen und Netzwerkanfragen zu überwachen. | `Elements / Console / Network` |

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

### Fehlertypen: `TypeError` / `ReferenceError`

Verstehen Sie häufige JavaScript-Fehler und wie man sie behebt.

## Relevante Links

- [HTML Spickzettel](./html.md)
- [CSS Spickzettel](./css.md)
- [JavaScript Spickzettel](./javascript.md)
- [React Spickzettel](./react.md)
