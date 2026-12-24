---
reference: syntax
title: 'Anti-sèche React | LabEx'
description: "Apprenez le développement React avec cette anti-sèche complète. Référence rapide pour les hooks React, les composants, JSX, la gestion d'état, les props et les modèles de développement frontend modernes."
pdfUrl: '/cheatsheets/pdf/react-cheatsheet.pdf'
---

# Feuille de triche React

> [Apprenez React avec des Labs Pratiques](https://labex.io/fr/learn/react)
>
> Apprenez le développement frontend React grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours React complets couvrant la création de composants essentiels, la gestion d'état, les hooks, la gestion des événements et l'optimisation des performances. Maîtrisez la construction d'interfaces utilisateur efficaces et maintenables pour les applications web modernes.

## Création de Composants & JSX

### Composants Fonctionnels : `function` / `=>`

| Action | Syntaxe |
| --- | --- |
| Créez des composants en utilisant la syntaxe de fonction. | `const Welcome = ({ name }) => <h1>Hello, {name}!</h1>` |

```javascript
import React from 'react'

// Déclaration de fonction
function Welcome(props) {
  return <h1>Bonjour, {props.name} !</h1>
}

// Fonction fléchée
const Welcome = (props) => {
  return <h1>Bonjour, {props.name} !</h1>
}

// Retour implicite pour les composants simples
const Greeting = ({ name }) => <h1>Bonjour, {name} !</h1>
```

### Composants de Classe : `class extends React.Component`

| Action | Syntaxe |
| --- | --- |
| Créez des composants en utilisant la syntaxe de classe ES6. | `class App extends React.Component { render() { return <Home /> } }` |

```javascript
import React, { Component } from 'react'

class Welcome extends Component {
  render() {
    return <h1>Bonjour, {this.props.name} !</h1>
  }
}

// Avec constructeur
class Counter extends Component {
  constructor(props) {
    super(props)
    this.state = { count: 0 }
  }
  render() {
    return <div>Compteur : {this.state.count}</div>
  }
}
```

### Éléments JSX : `<element>`

<!-- quick: <h1>{title}</h1> -->

| Action | Syntaxe |
| --- | --- |
| Écrivez une syntaxe de type HTML dans JavaScript. | `const title = <h1>{message}</h1>` |

```javascript
// Élément JSX
const element = <h1>Bonjour, le monde !</h1>

// JSX avec expressions
const name = 'John'
const greeting = <h1>Bonjour, {name} !</h1>

// JSX multiligne
const element = (
  <div>
    <h1>Bienvenue !</h1>
    <p>Ravi de vous voir ici.</p>
  </div>
)
```

### Export de Composant : `export default` / `export`

| Action | Syntaxe |
| --- | --- |
| Exportez des composants pour les utiliser dans d'autres fichiers. | `export default App` |

```javascript
// Export par défaut
export default function App() {
  return <div>Mon App</div>
}

// Export nommé
export const Button = () => <button>Cliquez-moi</button>
```

### Import de Composant : `import`

| Action | Syntaxe |
| --- | --- |
| Import du composant par défaut | `import App from './App'` |
| Import du composant nommé | `import { Button } from './Button'` |
| Import de multiples composants | `import React, { useState, useEffect } from 'react'` |
| Import avec alias | `import { Button as MyButton } from './Button'` |

### Fragment : `<React.Fragment>` / `<>`

| Action | Syntaxe |
| --- | --- |
| Regroupez des éléments sans ajouter de nœuds DOM supplémentaires. | `<><Header /><Main /></>` |

```javascript
// Utilisation de React.Fragment
return (
  <React.Fragment>
    <h1>Titre</h1>
    <p>Description</p>
  </React.Fragment>
)

// Utilisation de la syntaxe courte
return (
  <>
    <h1>Titre</h1>
    <p>Description</p>
  </>
)
```

## Props & Structure des Composants

### Props : `props.name`

| Action | Syntaxe |
| --- | --- |
| Passez des données du composant parent au composant enfant. | `function User({ name }) { return <span>{name}</span> }` |

```javascript
// Réception des props
function Welcome(props) {
  return <h1>Bonjour, {props.name} !</h1>
}

// Déstructuration des props
function Welcome({ name, age }) {
  return (
    <h1>
      Bonjour, {name} ! Vous avez {age} ans.
    </h1>
  )
}

// Props par défaut
function Welcome({ name = 'Invité' }) {
  return <h1>Bonjour, {name} !</h1>
}
```

:::quiz react-props-1
Comment passez-vous des données d'un composant parent à un composant enfant dans React ?

- [ ] En utilisant des variables d'état
- [x] En utilisant des props
- [ ] En utilisant des refs
- [ ] En utilisant l'API context

Les props (abréviation de propriétés) sont le moyen principal de passer des données des composants parents aux composants enfants dans React. Vous passez les props comme attributs lors du rendu du composant enfant.
:::

### PropTypes : `Component.propTypes`

| Action | Syntaxe |
| --- | --- |
| Validez les props passées aux composants (nécessite le package prop-types). | `User.propTypes = { name: PropTypes.string.isRequired }` |

```javascript
import PropTypes from 'prop-types'

function Welcome({ name, age }) {
  return (
    <h1>
      Bonjour, {name} ! Âge : {age}
    </h1>
  )
}

Welcome.propTypes = {
  name: PropTypes.string.isRequired,
  age: PropTypes.number,
}

Welcome.defaultProps = {
  age: 18,
}
```

### Children : `props.children`

| Action | Syntaxe |
| --- | --- |
| Accédez au contenu passé entre les balises d'ouverture/fermeture du composant. | `const Box = ({ children }) => <div>{children}</div>` |

```javascript
// Composant qui utilise children
function Card({ children }) {
  return <div className="card">{children}</div>
}

// Utilisation
;<Card>
  <h2>Titre</h2>
  <p>Contenu ici</p>
</Card>
```

## Gestion d'État & Hooks

### Hook useState : `useState()`

<!-- quick: const [open, setOpen] = useState(false) -->

| Action | Syntaxe |
| --- | --- |
| Ajoutez un état aux composants fonctionnels. | `const [count, setCount] = useState(0)` |

```javascript
import React, { useState } from 'react'

function Counter() {
  const [count, setCount] = useState(0)
  return (
    <div>
      <p>Compteur : {count}</p>
      <button onClick={() => setCount(count + 1)}>Incrémenter</button>
    </div>
  )
}

// Variables d'état multiples
function Form() {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
}
```

:::quiz react-usestate-1
Que retourne `useState(0)` ?

- [x] Un tableau avec la valeur d'état et une fonction pour la mettre à jour
- [ ] Seulement la valeur d'état
- [ ] Une fonction pour mettre à jour l'état
- [ ] Rien, cela définit juste l'état

`useState` retourne un tableau contenant deux éléments : la valeur d'état actuelle et une fonction pour la mettre à jour. La valeur initiale (0) est passée comme argument.
:::

### Hook useEffect : `useEffect()`

| Action | Syntaxe |
| --- | --- |
| Effectuez des effets secondaires dans les composants fonctionnels. | `useEffect(() => { document.title = title }, [title])` |

```javascript
import React, { useState, useEffect } from 'react'

function Timer() {
  const [count, setCount] = useState(0)

  // L'effet s'exécute après chaque rendu
  useEffect(() => {
    document.title = `Compteur : ${count}`
  })

  // Effet avec nettoyage
  useEffect(() => {
    const timer = setInterval(() => setCount((c) => c + 1), 1000)
    return () => clearInterval(timer)
  }, [])
}
```

:::quiz react-useeffect-1
Que signifie le tableau de dépendances vide `[]` dans `useEffect(() => {...}, [])` ?

- [ ] L'effet s'exécute à chaque rendu
- [ ] L'effet ne s'exécute jamais
- [ ] L'effet s'exécute deux fois
- [x] L'effet ne s'exécute qu'une seule fois après le rendu initial

Un tableau de dépendances vide signifie que l'effet n'a pas de dépendances, il ne s'exécutera donc qu'une seule fois après le montage du composant. Ceci est utile pour le code de configuration qui ne doit s'exécuter qu'une seule fois.
:::

### État de Classe : `this.state` / `setState()`

| Action | Syntaxe |
| --- | --- |
| Gérez l'état dans les composants de classe. | `this.setState(({ count }) => ({ count: count + 1 }))` |

```javascript
class Counter extends React.Component {
  constructor(props) {
    super(props)
    this.state = { count: 0 }
  }
  increment = () => {
    this.setState({ count: this.state.count + 1 })
  }
  render() {
    return (
      <div>
        <p>Compteur : {this.state.count}</p>
        <button onClick={this.increment}>Incrémenter</button>
      </div>
    )
  }
}
```

### Hooks Personnalisés : `use...`

| Action | Syntaxe |
| --- | --- |
| Créez une logique d'état réutilisable. | `function useToggle() { return useState(false) }` |

```javascript
// Hook personnalisé
function useCounter(initialValue = 0) {
  const [count, setCount] = useState(initialValue)
  const increment = () => setCount(count + 1)
  const decrement = () => setCount(count - 1)
  const reset = () => setCount(initialValue)
  return { count, increment, decrement, reset }
}

// Utilisation
function Counter() {
  const { count, increment, decrement, reset } = useCounter(0)
  return (
    <div>
      <p>Compteur : {count}</p>
      <button onClick={increment}>+</button>
      <button onClick={decrement}>-</button>
      <button onClick={reset}>Réinitialiser</button>
    </div>
  )
}
```

## Gestion des Événements

:::quiz react-props-2
Quel est le but de PropTypes dans React ?

- [x] Valider les types de props passées aux composants
- [ ] Améliorer les performances des composants
- [ ] Styliser automatiquement les composants
- [ ] Rendre les composants plus rapides

PropTypes aide à détecter les erreurs en validant que les composants reçoivent des props du bon type. Ils fournissent une vérification de type à l'exécution et sont particulièrement utiles pendant le développement.
:::

### Événements Clic : `onClick`

<!-- quick: onClick={() => setOpen(true)} -->

| Action | Syntaxe |
| --- | --- |
| Gérez les clics de bouton et les interactions d'éléments. | `<button onClick={handleClick}>Save</button>` |

```javascript
function Button() {
  const handleClick = () => {
    alert('Bouton cliqué !')
  }
  return <button onClick={handleClick}>Cliquez-moi</button>
}

// Gestionnaire d'événement en ligne
function Button() {
  return <button onClick={() => alert('Clic !')}>Cliquez-moi</button>
}

// Passage de paramètres
function Button() {
  const handleClick = (message) => {
    alert(message)
  }
  return <button onClick={() => handleClick('Bonjour !')}>Cliquez-moi</button>
}
```

### Événements de Formulaire : `onChange` / `onSubmit`

| Action | Syntaxe |
| --- | --- |
| Gérez les entrées de formulaire et les soumissions. | `<input value={name} onChange={e => setName(e.target.value)} />` |

```javascript
function Form() {
  const [value, setValue] = useState('')
  const handleChange = (e) => {
    setValue(e.target.value)
  }
  const handleSubmit = (e) => {
    e.preventDefault()
    console.log('Soumis :', value)
  }
  return (
    <form onSubmit={handleSubmit}>
      <input
        type="text"
        value={value}
        onChange={handleChange}
        placeholder="Entrez du texte"
      />
      <button type="submit">Soumettre</button>
    </form>
  )
}
```

### Objet d'Événement : `event.target` / `event.preventDefault()`

| Action | Syntaxe |
| --- | --- |
| Accédez aux propriétés de l'événement et contrôlez le comportement par défaut. | `const handleSubmit = e => e.preventDefault()` |

```javascript
function handleInput(event) {
  console.log("Valeur de l'entrée :", event.target.value)
  console.log("Nom de l'entrée :", event.target.name)
}

function handleFormSubmit(event) {
  event.preventDefault() // Empêche la soumission du formulaire
  console.log('Formulaire soumis')
}

// Délégation d'événement
function List() {
  const handleClick = (event) => {
    if (event.target.tagName === 'BUTTON') {
      console.log('Bouton cliqué :', event.target.textContent)
    }
  }
  return (
    <div onClick={handleClick}>
      <button>Bouton 1</button>
      <button>Bouton 2</button>
    </div>
  )
}
```

### Événements Clavier : `onKeyDown` / `onKeyUp`

| Action | Syntaxe |
| --- | --- |
| Répondez aux interactions du clavier. | `<input onKeyDown={e => e.key === 'Enter' && save()} />` |

```javascript
function KeyboardHandler() {
  const handleKeyDown = (event) => {
    if (event.key === 'Enter') {
      console.log('Touche Entrée pressée')
    }
    if (event.ctrlKey && event.key === 's') {
      event.preventDefault()
      console.log('Ctrl+S pressé')
    }
  }
  return <input onKeyDown={handleKeyDown} placeholder="Tapez ici..." />
}
```

## Rendu Conditionnel

### Opérateurs Conditionnels : `&&` / `?:`

<!-- quick: {open ? <Panel /> : null} -->

| Action | Syntaxe |
| --- | --- |
| Afficher/masquer des éléments en fonction de conditions. | `{isReady ? <Content /> : <Spinner />}` |

```javascript
function Greeting({ user }) {
  return (
    <div>
      {user && <h1>Bienvenue, {user.name} !</h1>}
      {!user && <h1>Veuillez vous connecter</h1>}
    </div>
  )
}

// Opérateur ternaire
function Status({ isOnline }) {
  return <div>L'utilisateur est {isOnline ? 'en ligne' : 'hors ligne'}</div>
}
```

### Logique If/Else : Instructions `if`

| Action | Syntaxe |
| --- | --- |
| Utilisez la logique JavaScript traditionnelle pour les conditions complexes. | `if (!user) return <Login />` |

```javascript
function UserProfile({ user, isAdmin }) {
  if (!user) {
    return <div>Chargement...</div>
  }
  if (isAdmin) {
    return <AdminPanel user={user} />
  }
  return <UserPanel user={user} />
}

// Modèle de retour anticipé
function Component({ data }) {
  if (!data) return null
  if (data.error) return <ErrorMessage />
  return <DataDisplay data={data} />
}
```

### Instructions Switch : `switch`

| Action | Syntaxe |
| --- | --- |
| Gérez plusieurs conditions efficacement. | `switch (status) { case 'loading': return <Spinner /> }` |

```javascript
function StatusIcon({ status }) {
  switch (status) {
    case 'loading':
      return <Spinner />
    case 'success':
      return <CheckIcon />
    case 'error':
      return <ErrorIcon />
    default:
      return null
  }
}
```

### Styles Dynamiques : CSS Conditionnel

| Action | Syntaxe |
| --- | --- |
| Appliquez des styles basés sur l'état ou les props du composant. | `<p className={active ? 'active' : ''}>{name}</p>` |

```javascript
function Button({ variant, disabled }) {
  const className = `btn ${variant} ${disabled ? 'disabled' : ''}`
  return (
    <button
      className={className}
      style={{
        backgroundColor: variant === 'primary' ? 'blue' : 'gray',
        opacity: disabled ? 0.5 : 1,
      }}
      disabled={disabled}
    >
      Cliquez-moi
    </button>
  )
}
```

## Rendu de Listes & Clés

### Fonction Map : `array.map()`

<!-- quick: {ids.map(id => <li key={id}>{id}</li>)} -->

| Action | Syntaxe |
| --- | --- |
| Rendez des listes de composants à partir de données de tableau. | `{items.map(item => <li key={item.id}>{item.name}</li>)}` |

```javascript
function TodoList({ todos }) {
  return (
    <ul>
      {todos.map((todo) => (
        <li key={todo.id}>{todo.text}</li>
      ))}
    </ul>
  )
}

// Avec index (à éviter si possible)
function ItemList({ items }) {
  return (
    <ul>
      {items.map((item, index) => (
        <li key={index}>{item}</li>
      ))}
    </ul>
  )
}
```

### Clés : prop `key`

| Action | Syntaxe |
| --- | --- |
| Fournissez des identifiants uniques pour les éléments de liste afin d'optimiser le rendu. | `<Row key={item.id} item={item} />` |

```javascript
// Bon : utilisation d'un ID unique
function UserList({ users }) {
  return (
    <ul>
      {users.map((user) => (
        <li key={user.id}>
          <UserCard user={user} />
        </li>
      ))}
    </ul>
  )
}

// Création de clés composées
function CommentList({ comments }) {
  return (
    <div>
      {comments.map((comment) => (
        <Comment key={`${comment.postId}-${comment.id}`} comment={comment} />
      ))}
    </div>
  )
}
```

### Filtrer & Mapper : Méthodes de tableau

| Action | Syntaxe |
| --- | --- |
| Traitez les tableaux avant de les rendre. | `{items.filter(x => x.active).map(x => <Row key={x.id} item={x} />)}` |

```javascript
function TaskList({ tasks, showCompleted }) {
  const filteredTasks = showCompleted
    ? tasks
    : tasks.filter((task) => !task.completed)
  return (
    <ul>
      {filteredTasks.map((task) => (
        <li key={task.id} className={task.completed ? 'completed' : ''}>
          {task.title}
        </li>
      ))}
    </ul>
  )
}
```

### États Vides : Gestion des tableaux vides

| Action | Syntaxe |
| --- | --- |
| Affichez le contenu approprié lorsque les listes sont vides. | `if (!items.length) return <p>No items</p>` |

```javascript
function ProductList({ products }) {
  if (products.length === 0) {
    return <div>Aucun produit trouvé.</div>
  }
  return (
    <div>
      {products.map((product) => (
        <ProductCard key={product.id} product={product} />
      ))}
    </div>
  )
}
```

## Optimisation des Performances

### React.memo : `React.memo()`

| Action | Syntaxe |
| --- | --- |
| Empêchez les rendus inutiles des composants fonctionnels. | `const Row = React.memo(ItemRow)` |

```javascript
const ExpensiveComponent = React.memo(function ExpensiveComponent({ data }) {
  return <div>{/* Logique de rendu complexe */}</div>
})

// Avec comparaison personnalisée
const MyComponent = React.memo(
  function MyComponent({ user }) {
    return <div>{user.name}</div>
  },
  (prevProps, nextProps) => {
    return prevProps.user.id === nextProps.user.id
  },
)
```

### Hook useMemo : `useMemo()`

| Action | Syntaxe |
| --- | --- |
| Mémorisez les calculs coûteux. | `const total = useMemo(() => sum(items), [items])` |

```javascript
function ExpensiveList({ items, searchTerm }) {
  const filteredItems = useMemo(() => {
    return items.filter((item) =>
      item.name.toLowerCase().includes(searchTerm.toLowerCase()),
    )
  }, [items, searchTerm])
  return (
    <ul>
      {filteredItems.map((item) => (
        <li key={item.id}>{item.name}</li>
      ))}
    </ul>
  )
}
```

### Hook useCallback : `useCallback()`

| Action | Syntaxe |
| --- | --- |
| Mémorisez les références de fonction pour éviter les rendus inutiles. | `const onSave = useCallback(() => save(id), [id])` |

```javascript
function Parent({ items }) {
  const [count, setCount] = useState(0)
  const handleItemClick = useCallback((itemId) => {
    console.log('Élément cliqué :', itemId)
  }, []) // Tableau de dépendances vide
  return (
    <div>
      <button onClick={() => setCount(count + 1)}>Compteur : {count}</button>
      <ItemList items={items} onItemClick={handleItemClick} />
    </div>
  )
}
```

### Chargement Paresseux : `React.lazy()` / `Suspense`

| Action | Syntaxe |
| --- | --- |
| Chargez les composants uniquement lorsque nécessaire pour réduire la taille du bundle. | `const Panel = React.lazy(() => import('./Panel'))` |

```javascript
const LazyComponent = React.lazy(() => import('./LazyComponent'))

function App() {
  return (
    <div>
      <Suspense fallback={<div>Chargement...</div>}>
        <LazyComponent />
      </Suspense>
    </div>
  )
}
```

## Communication entre Composants

### Props Down : Parent vers Enfant

| Action | Syntaxe |
| --- | --- |
| Passez des données des composants parents aux composants enfants. | `<Profile user={user} />` |

```javascript
function Parent() {
  const [user, setUser] = useState({ name: 'John', age: 30 })
  return (
    <div>
      <ChildComponent user={user} />
      <AnotherChild userName={user.name} />
    </div>
  )
}

function ChildComponent({ user }) {
  return <div>Bonjour, {user.name} !</div>
}
```

### Callbacks Up : Enfant vers Parent

| Action | Syntaxe |
| --- | --- |
| Envoyez des données des composants enfants aux composants parents. | `<Editor onSave={setDocument} />` |

```javascript
function Parent() {
  const [message, setMessage] = useState('')
  const handleChildMessage = (msg) => {
    setMessage(msg)
  }
  return (
    <div>
      <p>Message : {message}</p>
      <Child onMessage={handleChildMessage} />
    </div>
  )
}

function Child({ onMessage }) {
  return (
    <button onClick={() => onMessage("Bonjour depuis l'enfant !")}>
      Envoyer Message
    </button>
  )
}
```

### API Context : `createContext` / `useContext`

| Action | Syntaxe |
| --- | --- |
| Partagez l'état entre plusieurs composants sans "prop drilling". | `const theme = useContext(ThemeContext)` |

```javascript
const UserContext = React.createContext()

function App() {
  const [user, setUser] = useState({ name: 'John' })
  return (
    <UserContext.Provider value={{ user, setUser }}>
      <Header />
      <Main />
    </UserContext.Provider>
  )
}

function Header() {
  const { user } = useContext(UserContext)
  return <h1>Bienvenue, {user.name} !</h1>
}
```

### Refs : `useRef` / `forwardRef`

<!-- quick: const input = useRef(null) -->

| Action | Syntaxe |
| --- | --- |
| Accédez aux éléments DOM ou stockez des valeurs mutables. | `const inputRef = useRef(null)` |

```javascript
function TextInput() {
  const inputRef = useRef(null)
  const focusInput = () => {
    inputRef.current.focus()
  }
  return (
    <div>
      <input ref={inputRef} type="text" />
      <button onClick={focusInput}>Mettre le focus sur l'entrée</button>
    </div>
  )
}

// Refs transmises
const FancyInput = forwardRef((props, ref) => (
  <input className="fancy" ref={ref} {...props} />
))
```

## Outils de Développement & Débogage

### React DevTools : Extension de Navigateur

| Action | Syntaxe |
| --- | --- |
| Déboguez les composants React et inspectez l'arborescence des composants. | `Components / Profiler` |

```javascript
// Installez l'extension de navigateur React DevTools
// Onglet Components : Inspectez la hiérarchie des composants
// Onglet Profiler : Mesurez les performances

// Débogage dans la console
function MyComponent(props) {
  console.log('Props de MyComponent :', props)
  console.log('MyComponent rendu')
  return <div>{props.children}</div>
}
```

### Limites d'Erreur : `componentDidCatch`

| Action | Syntaxe |
| --- | --- |
| Capturez les erreurs JavaScript dans l'arborescence des composants et affichez une UI de secours. | `componentDidCatch(error, info) { logError(error, info) }` |

```javascript
class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false }
  }
  static getDerivedStateFromError(error) {
    return { hasError: true }
  }
  componentDidCatch(error, errorInfo) {
    console.log('Erreur capturée :', error, errorInfo)
  }
  render() {
    if (this.state.hasError) {
      return <h1>Quelque chose s'est mal passé.</h1>
    }
    return this.props.children
  }
}
```

### Mode Strict : `React.StrictMode`

| Action | Syntaxe |
| --- | --- |
| Activez des vérifications et des avertissements supplémentaires pour le développement. | `<React.StrictMode><App /></React.StrictMode>` |

```javascript
import React from 'react'
import ReactDOM from 'react-dom'

ReactDOM.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
  document.getElementById('root'),
)
```

### Profilage : Mesure des performances

| Action | Syntaxe |
| --- | --- |
| Mesurez les performances des composants et identifiez les goulots d'étranglement. | `<Profiler id="App" onRender={onRender}><App /></Profiler>` |

```javascript
// Utilisation du profileur React DevTools
// Encapsulez les composants à profiler
import { Profiler } from 'react'

function onRenderCallback(id, phase, actualDuration) {
  console.log('Le composant', id, 'a pris', actualDuration, 'ms')
}

;<Profiler id="App" onRender={onRenderCallback}>
  <App />
</Profiler>
```

## Installation & Configuration de React

### Create React App : `npx create-react-app`

| Action | Syntaxe |
| --- | --- |
| Initialisez rapidement un nouveau projet React. | `npx create-react-app my-app` |

```bash
# Créez une nouvelle application React
npx create-react-app mon-app
cd mon-app

# Démarrez le serveur de développement
npm start

# Construisez pour la production
npm run build

# Exécutez les tests
npm test
```

### Vite : `npm create vite@latest`

| Action | Syntaxe |
| --- | --- |
| Outil de construction rapide et serveur de développement pour les projets React. | `npm create vite@latest my-app -- --template react` |

```bash
# Créez une nouvelle application Vite React
npm create vite@latest mon-app-react -- --template react
cd mon-app-react
npm install

# Démarrez le serveur de développement
npm run dev

# Construisez pour la production
npm run build
```

### Configuration Manuelle / Importation

| Action | Syntaxe |
| --- | --- |
| Installez React et ReactDOM | `npm install react react-dom` |
| Pour le développement | `npm install --save-dev @vitejs/plugin-react` |

```bash
# Installez React et ReactDOM
npm install react react-dom

# Pour le développement
npm install --save-dev @vitejs/plugin-react
```

```javascript
// Importation de base de React
import React from 'react'
import ReactDOM from 'react-dom/client'

// Rendu dans le DOM
const root = ReactDOM.createRoot(document.getElementById('root'))
root.render(<App /> />)
```

## Modèles Avancés & Fonctionnalités

### Composants d'Ordre Supérieur (HOC)

| Action | Syntaxe |
| --- | --- |
| Réutilisez la logique de composant en enveloppant des composants. | `const Enhanced = withAuth(Profile)` |

```javascript
function withLoading(WrappedComponent) {
  return function WithLoadingComponent(props) {
    if (props.isLoading) {
      return <div>Chargement...</div>
    }
    return <WrappedComponent {...props} />
  }
}

// Utilisation
const UserListWithLoading = withLoading(UserList)
;<UserListWithLoading users={users} isLoading={loading} />
```

### Modèle Render Props

| Action | Syntaxe |
| --- | --- |
| Partagez du code entre les composants en utilisant une prop dont la valeur est une fonction. | `<Data render={data => <List items={data} />} />` |

```javascript
function DataFetcher({ render, url }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    fetch(url)
      .then((res) => res.json())
      .then((data) => {
        setData(data)
        setLoading(false)
      })
  }, [url])
  return render({ data, loading })
}

// Utilisation
;<DataFetcher
  url="/api/users"
  render={({ data, loading }) =>
    loading ? <Spinner /> : <UserList users={data} />
  }
/>
```

### Composants Composés

| Action | Syntaxe |
| --- | --- |
| Créez des composants qui fonctionnent ensemble comme une unité cohérente. | `<Tabs><Tabs.Panel>Overview</Tabs.Panel></Tabs>` |

```javascript
function Tabs({ children, activeTab }) {
  return (
    <div className="tabs">
      {React.Children.map(children, (child, index) =>
        React.cloneElement(child, { isActive: index === activeTab }),
      )}
    </div>
  )
}

function Tab({ children, isActive }) {
  return <div className={`tab ${isActive ? 'active' : ''}`}>{children}</div>
}

// Utilisation
;<Tabs activeTab={0}>
  <Tab>Contenu Onglet 1</Tab>
  <Tab>Contenu Onglet 2</Tab>
</Tabs>
```

### Portail : `ReactDOM.createPortal()`

| Action | Syntaxe |
| --- | --- |
| Rendez les enfants dans un nœud DOM situé en dehors de la hiérarchie du composant parent. | `createPortal(<Dialog />, document.body)` |

```javascript
import ReactDOM from 'react-dom'

function Modal({ children, isOpen }) {
  if (!isOpen) return null
  return ReactDOM.createPortal(
    <div className="modal-overlay">
      <div className="modal">{children}</div>
    </div>,
    document.getElementById('modal-root'),
  )
}
```

### Composition plutôt qu'Héritage

| Action | Syntaxe |
| --- | --- |
| Utilisez des modèles de composition au lieu d'étendre des classes. | `<Card><Profile /></Card>` |

```javascript
// Bon : Composition
function Button({ variant, children, ...props }) {
  return (
    <button className={`btn btn-${variant}`} {...props}>
      {children}
    </button>
  )
}

function IconButton({ icon, children, ...props }) {
  return (
    <Button {...props}>
      <Icon name={icon} />
      {children}
    </Button>
  )
}
```

### Modèles de Composants : APIs Flexibles

| Action | Syntaxe |
| --- | --- |
| Concevez des APIs de composants flexibles et faciles à utiliser. | `<Button variant="primary" onClick={save}>Save</Button>` |

```javascript
// Composant Card flexible
function Card({ header, children, footer, variant = 'default' }) {
  return (
    <div className={`card card-${variant}`}>
      {header && <div className="card-header">{header}</div>}
      <div className="card-body">{children}</div>
      {footer && <div className="card-footer">{footer}</div>}
    </div>
  )
}

// Utilisation
;<Card header={<h3>Titre</h3>} footer={<Button>Action</Button>}>
  Contenu de la carte ici
</Card>
```

## Liens Pertinents

- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche HTML](./html.md)
- [Feuille de triche CSS](./css.md)
- [Feuille de triche Développement Web](./web-development.md)
