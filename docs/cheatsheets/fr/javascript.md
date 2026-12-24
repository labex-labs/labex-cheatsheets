---
reference: syntax
title: 'Fiche de Référence JavaScript | LabEx'
description: 'Apprenez la programmation JavaScript avec cette fiche complète. Référence rapide pour la syntaxe JS, ES6+, la manipulation du DOM, async/await, Node.js et le développement web moderne.'
pdfUrl: '/cheatsheets/pdf/javascript-cheatsheet.pdf'
---

# Feuille de triche JavaScript

> [Apprenez JavaScript avec des Labs Pratiques](https://labex.io/fr/learn/javascript)
>
> Apprenez la programmation JavaScript grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours complets sur JavaScript couvrant la syntaxe essentielle, les fonctions, la manipulation du DOM, la programmation asynchrone et les fonctionnalités modernes ES6+. Maîtrisez JavaScript pour un développement web et des flux de travail de programmation efficaces.

## Variables et Types de Données

### Déclarations de Variables : `let`, `const`, `var`

<!-- quick: const ids = [1, 2, 3]; -->

| Action | Syntaxe |
| --- | --- |
| Portée de bloc, mutable | `let age = 25` |
| Peut être réassigné | `age = 26` |
| Liaison fixe | `const PI = 3.14159` |
| Object | `const user = { name: 'Alice' }` |
| Les propriétés d'objet peuvent être modifiées | `user.age = 30` |
| Portée de fonction (à éviter dans le JS moderne) | `var oldVariable = 'legacy'` |

:::quiz javascript-let-const-1
Quelle est la principale différence entre `let` et `const` ?

- [ ] let a une portée de fonction, const a une portée de bloc
- [x] let permet la réassignation, const n'autorise pas la réassignation
- [ ] const ne peut être utilisé que pour les nombres, let peut être utilisé pour n'importe quel type
- [ ] Il n'y a aucune différence

`let` et `const` ont tous deux une portée de bloc, mais `let` vous permet de réassigner la variable, tandis que `const` empêche la réassignation. Cependant, les propriétés des objets `const` peuvent toujours être modifiées.
:::

### Types Primitifs

| Action | Syntaxe |
| --- | --- |
| String | `let message = 'Hello World'` |
| Littéral de gabarit | `` const greeting = `Welcome ${name}` `` |
| Number | `let integer = 42` |
| Décimal | `let float = 3.14` |
| Notation scientifique | `let scientific = 2e5` |
| Boolean | `let isActive = true` |
| Boolean | `let isComplete = false` |
| null | `let nothing = null` |
| undefined | `let notDefined = undefined` |
| Symbol | `let unique = Symbol('id')` |
| Grand entier | `const large = 42n` |

### Vérification de Type : `typeof`, `instanceof`

<!-- quick: typeof value -->

| Résultat | Syntaxe |
| --- | --- |
| 'number' | `typeof 42` |
| 'string' | `typeof 'hello'` |
| 'boolean' | `typeof true` |
| 'undefined' | `typeof undefined` |
| 'object' | `typeof [1, 2, 3]` |
| true | `[1, 2, 3] instanceof Array` |
| true | `new Date() instanceof Date` |

### Conversion de Type

| Résultat | Syntaxe |
| --- | --- |
| '42' | `String(42)` |
| '42' | `(42).toString()` |
| 42 | `Number('42')` |
| 42 | `parseInt('42px')` |
| 3.14 | `parseFloat('3.14')` |
| false | `Boolean(0)` |
| true | `Boolean('hello')` |
| true (double négation) | `!!'text'` |

## Fonctions

### Déclarations de Fonction

| Action | Syntaxe |
| --- | --- |
| Déclaration de fonction (hoistée) | ``function greet(name) { return `Hello, ${name}!` }`` |
| Fonction avec paramètres par défaut | `function multiply(a, b = 1) { return a * b }` |
| Paramètres rest | `function sum(...ns) { return ns.reduce((a, b) => a + b, 0) }` |

### Expressions de Fonction et Fonctions Fléchées

| Action | Syntaxe |
| --- | --- |
| Expression de fonction | `const add = function (a, b) { return a + b }` |
| Fonction fléchée (concise) | `const subtract = (a, b) => a - b` |
| Fonction fléchée avec corps de bloc | `const square = x => { return x * x }` |

```javascript
const processData = (data) => {
  const processed = data.filter((x) => x > 0)
  return processed.map((x) => x * 2)
}
```

:::quiz javascript-arrow-1
Quelle est une caractéristique clé des fonctions fléchées ?

- [ ] Elles sont hoistées comme les déclarations de fonction
- [ ] Elles ont leur propre liaison `this`
- [x] Elles héritent de `this` de la portée englobante
- [ ] Elles ne peuvent pas retourner de valeurs

Les fonctions fléchées n'ont pas leur propre liaison `this`. Au lieu de cela, elles héritent de `this` de la portée lexicale (englobante), ce qui les rend utiles pour les rappels (callbacks) et les gestionnaires d'événements où vous souhaitez préserver le contexte.
:::

### Fonctions d'Ordre Supérieur

| Action | Syntaxe |
| --- | --- |
| Fonction qui retourne une fonction | `const multiplyBy = n => x => n * x` |
| Fonction comme paramètre | `[1, 2, 3].map(multiplyBy(2))` |

```javascript
// Fonction qui retourne une fonction
function createMultiplier(factor) {
  return function (number) {
    return number * factor
  }
}
const double = createMultiplier(2)

// Fonction comme paramètre
function applyOperation(arr, operation) {
  return arr.map(operation)
}
```

## Tableaux et Objets

### Méthodes de Tableau : `map()`, `filter()`, `reduce()`

<!-- quick: ids.map(id => id * 2) -->

| Action | Syntaxe |
| --- | --- |
| Transformer chaque élément | `[1, 2, 3].map(x => x * 2)` |
| Filtrer les éléments | `[1, 2, 3].filter(x => x % 2 === 0)` |
| Réduire à une seule valeur | `[1, 2, 3].reduce((a, b) => a + b, 0)` |
| Chaîner les méthodes | `[1, 2, 3].filter(x => x > 1).map(x => x * 3)` |

```javascript
const numbers = [1, 2, 3, 4, 5]
const result = numbers
  .filter((x) => x > 2)
  .map((x) => x * 3)
  .reduce((a, b) => a + b, 0)
```

:::quiz javascript-array-1
Que retourne `filter()` ?

- [x] Un nouveau tableau avec les éléments qui passent le test
- [ ] Le premier élément qui passe le test
- [ ] Une seule valeur réduite à partir du tableau
- [ ] Le tableau original modifié sur place

La méthode `filter()` crée un nouveau tableau contenant tous les éléments qui passent le test implémenté par la fonction fournie. Elle ne modifie pas le tableau original.
:::

### Utilitaires de Tableau : `find()`, `includes()`, `sort()`

| Action | Syntaxe |
| --- | --- |
| Trouver un élément | `[12, 34, 50].find(x => x > 30)` |
| Vérifier si le tableau inclut une valeur | `[1, 2, 3].includes(2)` |
| Trier le tableau | `[10, 2, 1].sort((a, b) => a - b)` |

```javascript
const users = [
  { name: 'Alice', age: 25 },
  { name: 'Bob', age: 30 },
  { name: 'Charlie', age: 35 },
]

// Trouver un élément
const user = users.find((u) => u.age > 30)

// Vérifier si le tableau inclut une valeur
;[1, 2, 3].includes(2) // true

// Trier le tableau
const sorted = users.sort((a, b) => a.age - b.age)
```

### Création et Manipulation d'Objets

| Action | Syntaxe |
| --- | --- |
| Littéral d'objet | `const person = { name: 'John', age: 30 }` |
| ['name', 'age'] | `Object.keys(person)` |
| ['John', 30] | `Object.values(person)` |
| [['name', 'John'], ['age', 30]] | `Object.entries(person)` |
| Assignation d'objet | `Object.assign({}, person, { age: 31 })` |

```javascript
const person = {
  name: 'John',
  age: 30,
  greet() {
    return `Hi, I'm ${this.name}`
  },
}
```

### Affectation par Décomposition (Destructuring)

<!-- quick: const { name } = user; -->

| Action | Syntaxe |
| --- | --- |
| Décomposition de tableau | `const [first, second, ...rest] = [1, 2, 3, 4, 5]` |
| Décomposition d'objet | `const { name, age } = person` |
| userName / userAge | `const { name: userName, age: userAge = 18 } = person` |
| Décomposition de paramètre de fonction | ``function displayUser({ name, age }) { return `${name}: ${age}` }`` |

## Manipulation du DOM

### Sélection d'Éléments : `querySelector()`, `getElementById()`

<!-- quick: document.querySelector('main') -->

| Action | Syntaxe |
| --- | --- |
| Sélectionner par ID | `const header = document.getElementById('main-header')` |
| Sélectionner par sélecteur CSS (première correspondance) | `const button = document.querySelector('.btn-primary')` |
| input | `const input = document.querySelector('input[type="email"]')` |
| Sélectionner plusieurs éléments | `const allButtons = document.querySelectorAll('.btn')` |
| li | `const listItems = document.querySelectorAll('li')` |
| Convertir NodeList en Array | `const buttonsArray = Array.from(allButtons)` |

:::quiz javascript-dom-1
Quelle est la différence entre `querySelector()` et `querySelectorAll()` ?

- [ ] Il n'y a pas de différence
- [ ] querySelector est plus rapide
- [x] querySelector retourne le premier élément correspondant, querySelectorAll retourne tous les éléments correspondants
- [ ] querySelector fonctionne avec les IDs, querySelectorAll fonctionne avec les classes

`querySelector()` retourne le premier élément qui correspond au sélecteur CSS, tandis que `querySelectorAll()` retourne une `NodeList` contenant tous les éléments correspondants. Utilisez `querySelector()` lorsque vous avez besoin d'un seul élément, et `querySelectorAll()` lorsque vous en avez besoin de plusieurs.
:::

### Modification d'Éléments

| Action | Syntaxe |
| --- | --- |
| Changer le contenu texte | `element.textContent = 'Nouveau texte'` |
| HTML | `element.innerHTML = 'Texte en gras'` |
| Modifier les attributs | `element.setAttribute('data-id', '123')` |
| removeAttribute | `element.removeAttribute('disabled')` |
| getAttribute | `const value = element.getAttribute('data-id')` |
| Changer les classes | `element.classList.add('active')` |
| remove | `element.classList.remove('hidden')` |
| toggle | `element.classList.toggle('highlight')` |

### Création et Insertion d'Éléments

| Action | Syntaxe |
| --- | --- |
| Créer un nouvel élément | `const div = document.createElement('div')` |
| textContent | `div.textContent = 'Hello World'` |
| className | `div.className = 'container'` |
| parent | `const parent = document.querySelector('#container')` |
| Insérer des éléments | `parent.appendChild(div)` |
| insertBefore | `parent.insertBefore(div, parent.firstChild)` |
| Insérer au début | `parent.prepend(div)` |
| Insérer à la fin | `parent.append(div)` |
| Insérer avant div | `div.before(newElement)` |
| Insérer après div | `div.after(newElement)` |

### Stylisation des Éléments

| Action | Syntaxe |
| --- | --- |
| Modification directe du style | `element.style.color = 'red'` |
| backgroundColor | `element.style.backgroundColor = 'blue'` |
| fontSize | `element.style.fontSize = '16px'` |
| Définir plusieurs styles | `Object.assign(element.style, { width: '100px', height: '50px' })` |
| Obtenir les styles calculés | `getComputedStyle(element).getPropertyValue('color')` |

```javascript
Object.assign(element.style, {
  width: '100px',
  height: '50px',
  border: '1px solid black',
})
```

## Gestion des Événements

### Ajout d'Écouteurs d'Événements

| Action | Syntaxe |
| --- | --- |
| Écouteur d'événement de base | `button.addEventListener('click', handleClick)` |
| Gestionnaire d'événement de fonction fléchée | `button.addEventListener('click', e => e.preventDefault())` |
| Écouteur d'événement avec options | `element.addEventListener('scroll', handler, { once: true })` |

```javascript
// Écouteur d'événement de base
button.addEventListener('click', function (event) {
  console.log('Bouton cliqué !')
})

// Gestionnaire d'événement de fonction fléchée
button.addEventListener('click', (e) => {
  e.preventDefault() // Empêcher le comportement par défaut
  console.log('Clicqué :', e.target)
})

// Écouteur d'événement avec options
element.addEventListener('scroll', handler, {
  passive: true,
  once: true,
})
```

### Types d'Événements et Propriétés

| Action | Syntaxe |
| --- | --- |
| Événements de souris | `element.addEventListener('click', handleClick)` |
| mouseover | `element.addEventListener('mouseover', handleMouseOver)` |
| mouseout | `element.addEventListener('mouseout', handleMouseOut)` |
| Événements de clavier | `input.addEventListener('keydown', e => console.log(e.key))` |
| Événements de formulaire | `form.addEventListener('submit', handleSubmit)` |

```javascript
input.addEventListener('keydown', (e) => {
  console.log('Touche pressée :', e.key)
  if (e.key === 'Enter') {
    // Gérer la touche Entrée
  }
})
```

### Délégation d'Événements

| Action | Syntaxe |
| --- | --- |
| Délégation d'événement sur l'élément parent | `event.target.matches('.list-item')` |
| addEventListener | `button.addEventListener('click', handleClick)` |
| Suppression des écouteurs d'événements | `button.removeEventListener('click', handleClick)` |

```javascript
// Délégation d'événement sur l'élément parent
document.querySelector('#list').addEventListener('click', (e) => {
  if (e.target.matches('.list-item')) {
    console.log('Élément de liste cliqué :', e.target.textContent)
  }
})

// Suppression des écouteurs d'événements
function handleClick(e) {
  console.log('Clicqué')
}
button.addEventListener('click', handleClick)
button.removeEventListener('click', handleClick)
```

### Événements Personnalisés

| Action | Syntaxe |
| --- | --- |
| Créer un événement personnalisé | `const login = new CustomEvent('userLogin', { detail: user })` |
| Écouter l'événement personnalisé | `element.addEventListener('userLogin', e => console.log(e.detail))` |
| Déclencher l'événement | `element.dispatchEvent(login)` |

```javascript
// Créer un événement personnalisé
const customEvent = new CustomEvent('userLogin', {
  detail: { username: 'john', timestamp: Date.now() },
})

// Écouter l'événement personnalisé
element.addEventListener('userLogin', (e) => {
  console.log('Utilisateur connecté :', e.detail.username)
})

// Déclencher l'événement
element.dispatchEvent(customEvent)
```

## Programmation Asynchrone

### Promesses : `Promise`, `then()`, `catch()`

| Action | Syntaxe |
| --- | --- |
| Création d'une promesse | `const result = Promise.resolve('Hello')` |
| Utilisation des promesses | `result.then(console.log).catch(console.error)` |
| finally | `result.finally(() => console.log('Done'))` |

```javascript
// Création d'une promesse
const fetchData = new Promise((resolve, reject) => {
  setTimeout(() => {
    const success = true
    if (success) {
      resolve({ data: 'Hello World' })
    } else {
      reject(new Error('Échec de la récupération'))
    }
  }, 1000)
})

// Utilisation des promesses
fetchData
  .then((result) => console.log(result.data))
  .catch((error) => console.error(error))
  .finally(() => console.log('Terminé'))
```

### Async/Await : `async`, `await`

| Action | Syntaxe |
| --- | --- |
| Fonction Async | `async function load() { return fetch('/api/data') }` |
| Utilisation de la fonction async | `load().then(r => r.json()).catch(console.error)` |

```javascript
// Fonction Async
async function getData() {
  try {
    const response = await fetch('/api/data')
    const data = await response.json()
    return data
  } catch (error) {
    console.error('Erreur :', error)
    throw error
  }
}

// Utilisation de la fonction async
getData()
  .then((data) => console.log(data))
  .catch((error) => console.error(error))
```

### API Fetch : `fetch()`

| Action | Syntaxe |
| --- | --- |
| Requête GET | `fetch('/api/users').then(r => r.json())` |
| Requête POST | `fetch('/api/users', { method: 'POST', body: formData })` |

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

### Utilitaires de Promesse : `Promise.all()`, `Promise.race()`

| Action | Syntaxe |
| --- | --- |
| Attendre que toutes les promesses soient résolues | `Promise.all(promises)` |
| Première promesse tenue ou rejetée | `Promise.race(promises)` |
| allSettled | `Promise.allSettled(promises)` |
| any | `Promise.any(promises)` |

```javascript
// Attendre que toutes les promesses soient résolues
const promises = [fetch('/api/users'), fetch('/api/posts')]
Promise.all(promises)
  .then((responses) => Promise.all(responses.map((r) => r.json())))
  .then(([users, posts]) => {
    console.log('Utilisateurs :', users)
    console.log('Publications :', posts)
  })

// Race - la première promesse à se résoudre gagne
Promise.race(promises).then((firstResponse) => console.log('Première réponse'))
```

## Fonctionnalités Modernes ES6+

### Littéraux de Modèle et Opérateur de Propagation (Spread Operator)

| Action | Syntaxe |
| --- | --- |
| Littéraux de modèle | `` const message = `Hello, ${user.name}!` `` |
| Chaînes multilignes | `` const text = `first\nsecond` `` |
| Opérateur de propagation | `const combined = [...arr1, ...arr2]` |
| Object | `const obj2 = { ...obj1, c: 3 }` |

```javascript
// Littéraux de modèle
const name = 'Alice'
const age = 25
const message = `Hello, ${name}! You are ${age} years old.`

// Chaînes multilignes
const html = `
    <div>
        ${name}
        Age: ${age}
    </div>
`
```

### Classes et Modules

| Action | Syntaxe |
| --- | --- |
| Classes ES6 | `class Person { constructor(name) { this.name = name } }` |
| Héritage | `class Student extends Person {}` |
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

// Héritage
class Student extends Person {
  constructor(name, age, grade) {
    super(name, age)
    this.grade = grade
  }
}
```

## Gestion des Erreurs

### Try/Catch/Finally

| Action | Syntaxe |
| --- | --- |
| Gestion d'erreur de base | `try { run() } catch (err) { console.error(err) }` |
| finally | `try { run() } finally { cleanup() }` |
| Gestion des erreurs asynchrones | `getData().catch(console.error)` |

```javascript
// Gestion d'erreur de base
try {
  const result = riskyOperation()
  console.log(result)
} catch (error) {
  console.error('Erreur survenue :', error.message)
} finally {
  console.log("Le code de nettoyage s'exécute ici")
}

// Gestion des erreurs asynchrones
async function asyncOperation() {
  try {
    const data = await fetch('/api/data')
    const json = await data.json()
    return json
  } catch (error) {
    console.error('Erreur asynchrone :', error)
    throw error // Relancer si nécessaire
  }
}
```

### Erreurs Personnalisées et Débogage

| Action | Syntaxe |
| --- | --- |
| Classe d'erreur personnalisée | `class ValidationError extends Error {}` |
| Lancer une erreur personnalisée | `throw new ValidationError('Invalid email')` |
| Méthodes de débogage de console | `console.table([{ age: 30 }])` |
| console.time | `console.time('operation')` |
| console.timeEnd | `console.timeEnd('operation')` |

```javascript
// Classe d'erreur personnalisée
class ValidationError extends Error {
  constructor(message, field) {
    super(message)
    this.name = 'ValidationError'
    this.field = field
  }
}

// Lancer une erreur personnalisée
function validateEmail(email) {
  if (!email.includes('@')) {
    throw new ValidationError("Format d'email invalide", 'email')
  }
}
```

## Stockage Local et JSON

### API LocalStorage

| Action | Syntaxe |
| --- | --- |
| Stocker des données | `localStorage.setItem('username', 'john_doe')` |
| JSON | `localStorage.setItem('settings', JSON.stringify({ theme: 'dark' }))` |
| Récupérer des données | `const username = localStorage.getItem('username')` |
| JSON.parse | `const settings = JSON.parse(localStorage.getItem('settings'))` |
| Supprimer des données | `localStorage.removeItem('username')` |
| Supprimer tous les éléments | `localStorage.clear()` |
| Vérifier si la clé existe | `localStorage.getItem('username') !== null` |

### Opérations JSON

<!-- quick: JSON.stringify(data, null, 2) -->

| Action | Syntaxe |
| --- | --- |
| Objet JavaScript vers chaîne JSON | `const jsonString = JSON.stringify(user)` |
| Chaîne JSON vers objet JavaScript | `const userObj = JSON.parse(jsonString)` |
| JSON avec replacer/reviver personnalisé | `const filtered = JSON.stringify(user, ['name', 'age'])` |
| reviver | `JSON.parse(jsonString, (k, v) => k === 'age' ? v + 1 : v)` |

```javascript
// Gérer les erreurs d'analyse JSON
try {
  const data = JSON.parse(invalidJson)
} catch (error) {
  console.error('JSON invalide :', error.message)
}
```

## Expressions Régulières

### Création et Test de Motifs

| Action | Syntaxe |
| --- | --- |
| Littéral Regex | `const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/` |
| Constructeur RegExp | `const phoneRegex = new RegExp('\\d{3}-\\d{3}-\\d{4}')` |
| Méthode test | `emailRegex.test('user@example.com')` |
| Méthode match | `'Call 123-456-7890'.match(phoneRegex)` |
| Recherche globale | `'Call 123-456-7890'.match(/\d+/g)` |

### Méthodes de Chaîne avec Regex

| Action | Syntaxe |
| --- | --- |
| Remplacer avec regex | `'Hello World 123'.replace(/\d+/g, '')` |
| Diviser avec regex | `'apple,banana;orange:grape'.split(/[,:;]/)` |
| Méthode search | `'Hello World 123'.search(/\d+/)` |

```javascript
// Motifs courants
const patterns = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  phone: /^\d{3}-\d{3}-\d{4}$/,
  url: /^https?:\/\/.+/,
  digits: /\d+/g,
  whitespace: /\s+/g,
}
```

## Configuration et Environnement JavaScript

### Console du Navigateur

| Action | Syntaxe |
| --- | --- |
| Aller à l'onglet Console | `console.log('Hello JavaScript!')` |
| Tester le code directement | `console.log(5 + 10)` |
| Inclure des scripts dans HTML | `<script type="module" src="app.js"></script>` |

### Environnement Node.js

| Action | Syntaxe |
| --- | --- |
| Vérifier l'installation | `node --version` |
| npm | `npm --version` |
| Exécuter un fichier JavaScript | `node script.js` |
| Initialiser un projet npm | `npm init -y` |
| Installer des paquets | `npm install lodash` |
| devDependencies | `npm install --save-dev jest` |

### Outils de Développement Modernes

| Action | Syntaxe |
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

## Bonnes Pratiques et Performance

### Optimisation des Performances

| Action | Syntaxe |
| --- | --- |
| Utiliser la fonction debounced | `const debouncedSearch = debounce(searchFunction, 300)` |
| Requêtes DOM efficaces | `const elements = document.querySelectorAll('.item')` |
| for…of | `for (const item of elements) { processItem(item) }` |

```javascript
// Debouncing pour les événements fréquents
function debounce(func, delay) {
  let timeoutId
  return function (...args) {
    clearTimeout(timeoutId)
    timeoutId = setTimeout(() => func.apply(this, args), delay)
  }
}

// Utiliser la fonction debounced
const debouncedSearch = debounce(searchFunction, 300)
input.addEventListener('input', debouncedSearch)
```

### Organisation du Code et Normes

| Action | Syntaxe |
| --- | --- |
| Utiliser le mode strict | `'use strict'` |
| camelCase | `const userName = 'john'` |
| UPPER_CASE | `const API_URL = 'https://api.example.com'` |
| const | `const config = { theme: 'dark' }` |
| let | `let counter = 0` |

```javascript
// Documentation de fonction
/**
 * Calcule l'aire d'un rectangle
 * @param {number} width - La largeur du rectangle
 * @param {number} height - La hauteur du rectangle
 * @returns {number} L'aire du rectangle
 */
function calculateArea(width, height) {
  return width * height
}
```

## Tester le Code JavaScript

### Tests Unitaires avec Jest

| Action | Syntaxe |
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

### Tests et Débogage dans le Navigateur

| Action | Syntaxe |
| --- | --- |
| Définir des points d'arrêt | `debugger` |
| Méthodes de console pour le débogage | `console.log('Valeur de la variable :', variable)` |
| assert | `console.assert(x > 0, 'x devrait être positif')` |
| trace | `console.trace("Pile d'appels de fonction")` |
| Chronométrage des performances | `performance.mark('start')` |
| measure | `performance.measure('operation', 'start', 'end')` |
| Consulter les entrées de performance | `const measurements = performance.getEntriesByType('measure')` |

```javascript
// Chronométrage des performances
performance.mark('start')
// ... code à mesurer
performance.mark('end')
performance.measure('operation', 'start', 'end')

// Consulter les entrées de performance
const measurements = performance.getEntriesByType('measure')
```

## Liens Pertinents

- [Feuille de triche HTML](./html.md)
- [Feuille de triche CSS](./css.md)
- [Feuille de triche React](./react.md)
- [Feuille de triche Développement Web](./web-development.md)
- [Aide-mémoire des expressions régulières](./regex.md)
