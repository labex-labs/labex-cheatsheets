---
reference: syntax
title: 'Hoja de Trucos de React | LabEx'
description: 'Aprenda desarrollo React con esta hoja de trucos completa. Referencia rápida para hooks de React, componentes, JSX, gestión de estado, props y patrones modernos de desarrollo frontend.'
pdfUrl: '/cheatsheets/pdf/react-cheatsheet.pdf'
---

# Hoja de Trucos de React

> [Aprende Desarrollo Frontend con React y Laboratorios Prácticos](https://labex.io/es/learn/react)
>
> Aprende desarrollo frontend con React a través de laboratorios prácticos y escenarios del mundo real. LabEx ofrece cursos completos de React que cubren la creación esencial de componentes, gestión de estado, hooks, manejo de eventos y optimización del rendimiento. Domina la construcción de interfaces de usuario eficientes y mantenibles para aplicaciones web modernas.

## Creación de Componentes y JSX

### Componentes Funcionales: `function` / `=>`

| Acción | Sintaxis |
| --- | --- |
| Crea componentes usando sintaxis de función. | `const Welcome = ({ name }) => <h1>Hello, {name}!</h1>` |

```javascript
import React from 'react'

// Declaración de función
function Welcome(props) {
  return <h1>Hola, {props.name}!</h1>
}

// Función de flecha
const Welcome = (props) => {
  return <h1>Hola, {props.name}!</h1>
}

// Retorno implícito para componentes simples
const Greeting = ({ name }) => <h1>Hola, {name}!</h1>
```

### Componentes de Clase: `class extends React.Component`

| Acción | Sintaxis |
| --- | --- |
| Crea componentes usando sintaxis de clase ES6. | `class App extends React.Component { render() { return <Home /> } }` |

```javascript
import React, { Component } from 'react'

class Welcome extends Component {
  render() {
    return <h1>Hola, {this.props.name}!</h1>
  }
}

// Con constructor
class Counter extends Component {
  constructor(props) {
    super(props)
    this.state = { count: 0 }
  }
  render() {
    return <div>Contador: {this.state.count}</div>
  }
}
```

### Elementos JSX: `<element>`

<!-- quick: <h1>{title}</h1> -->

| Acción | Sintaxis |
| --- | --- |
| Escribe sintaxis similar a HTML dentro de JavaScript. | `const title = <h1>{message}</h1>` |

```javascript
// Elemento JSX
const element = <h1>Hola, mundo!</h1>

// JSX con expresiones
const name = 'John'
const greeting = <h1>Hola, {name}!</h1>

// JSX de varias líneas
const element = (
  <div>
    <h1>¡Bienvenido!</h1>
    <p>Es bueno verte por aquí.</p>
  </div>
)
```

### Exportación de Componentes: `export default` / `export`

| Acción | Sintaxis |
| --- | --- |
| Exporta componentes para su uso en otros archivos. | `export default App` |

```javascript
// Exportación por defecto
export default function App() {
  return <div>Mi App</div>
}

// Exportación nombrada
export const Button = () => <button>Haz clic</button>
```

### Importación de Componentes: `import`

| Acción | Sintaxis |
| --- | --- |
| Importar componente por defecto | `import App from './App'` |
| Importar componente nombrado | `import { Button } from './Button'` |
| Importar múltiples componentes | `import React, { useState, useEffect } from 'react'` |
| Importar con alias | `import { Button as MyButton } from './Button'` |

### Fragmento: `<React.Fragment>` / `<>`

| Acción | Sintaxis |
| --- | --- |
| Agrupa elementos sin añadir nodos DOM extra. | `<><Header /><Main /></>` |

```javascript
// Usando React.Fragment
return (
  <React.Fragment>
    <h1>Título</h1>
    <p>Descripción</p>
  </React.Fragment>
)

// Usando sintaxis corta
return (
  <>
    <h1>Título</h1>
    <p>Descripción</p>
  </>
)
```

## Props y Estructura de Componentes

### Props: `props.name`

| Acción | Sintaxis |
| --- | --- |
| Pasa datos de componentes padre a hijo. | `function User({ name }) { return <span>{name}</span> }` |

```javascript
// Recibiendo props
function Welcome(props) {
  return <h1>Hola, {props.name}!</h1>
}

// Desestructuración de props
function Welcome({ name, age }) {
  return (
    <h1>
      Hola, {name}! Tienes {age} años.
    </h1>
  )
}

// Props por defecto
function Welcome({ name = 'Invitado' }) {
  return <h1>Hola, {name}!</h1>
}
```

:::quiz react-props-1
¿Cómo pasas datos de un componente padre a un componente hijo en React?

- [ ] Usando variables de estado
- [x] Usando props
- [ ] Usando refs
- [ ] Usando la API de contexto

Las props (abreviatura de propiedades) son la forma principal de pasar datos de componentes padre a hijo en React. Pasas las props como atributos al renderizar el componente hijo.
:::

### PropTypes: `Component.propTypes`

| Acción | Sintaxis |
| --- | --- |
| Valida las props pasadas a los componentes (requiere el paquete prop-types). | `User.propTypes = { name: PropTypes.string.isRequired }` |

```javascript
import PropTypes from 'prop-types'

function Welcome({ name, age }) {
  return (
    <h1>
      Hola, {name}! Edad: {age}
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

### Children: `props.children`

| Acción | Sintaxis |
| --- | --- |
| Accede al contenido pasado entre las etiquetas de apertura/cierre del componente. | `const Box = ({ children }) => <div>{children}</div>` |

```javascript
// Componente que usa children
function Card({ children }) {
  return <div className="card">{children}</div>
}

// Uso
;<Card>
  <h2>Título</h2>
  <p>Contenido aquí</p>
</Card>
```

## Gestión de Estado y Hooks

### Hook useState: `useState()`

<!-- quick: const [open, setOpen] = useState(false) -->

| Acción | Sintaxis |
| --- | --- |
| Añade estado a componentes funcionales. | `const [count, setCount] = useState(0)` |

```javascript
import React, { useState } from 'react'

function Counter() {
  const [count, setCount] = useState(0)
  return (
    <div>
      <p>Contador: {count}</p>
      <button onClick={() => setCount(count + 1)}>Incrementar</button>
    </div>
  )
}

// Múltiples variables de estado
function Form() {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
}
```

:::quiz react-usestate-1
¿Qué devuelve `useState(0)`?

- [x] Un array con el valor del estado y una función para actualizarlo
- [ ] Solo el valor del estado
- [ ] Una función para actualizar el estado
- [ ] Nada, solo establece el estado

`useState` devuelve un array con dos elementos: el valor de estado actual y una función para actualizarlo. El valor inicial (0) se pasa como argumento.
:::

### Hook useEffect: `useEffect()`

| Acción | Sintaxis |
| --- | --- |
| Realiza efectos secundarios en componentes funcionales. | `useEffect(() => { document.title = title }, [title])` |

```javascript
import React, { useState, useEffect } from 'react'

function Timer() {
  const [count, setCount] = useState(0)

  // El efecto se ejecuta después de cada renderizado
  useEffect(() => {
    document.title = `Contador: ${count}`
  })

  // Efecto con limpieza
  useEffect(() => {
    const timer = setInterval(() => setCount((c) => c + 1), 1000)
    return () => clearInterval(timer)
  }, [])
}
```

:::quiz react-useeffect-1
¿Qué significa el array de dependencias vacío `[]` en `useEffect(() => {...}, [])`?

- [ ] El efecto se ejecuta en cada renderizado
- [ ] El efecto nunca se ejecuta
- [ ] El efecto se ejecuta dos veces
- [x] El efecto se ejecuta solo una vez después del renderizado inicial

Un array de dependencias vacío significa que el efecto no tiene dependencias, por lo que solo se ejecutará una vez después de que el componente se monte. Esto es útil para código de configuración que solo debe ejecutarse una vez.
:::

### Estado de Clase: `this.state` / `setState()`

| Acción | Sintaxis |
| --- | --- |
| Gestiona el estado en componentes de clase. | `this.setState(({ count }) => ({ count: count + 1 }))` |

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
        <p>Contador: {this.state.count}</p>
        <button onClick={this.increment}>Incrementar</button>
      </div>
    )
  }
}
```

### Hooks Personalizados: `use...`

| Acción | Sintaxis |
| --- | --- |
| Crea lógica de estado reutilizable. | `function useToggle() { return useState(false) }` |

```javascript
// Hook personalizado
function useCounter(initialValue = 0) {
  const [count, setCount] = useState(initialValue)
  const increment = () => setCount(count + 1)
  const decrement = () => setCount(count - 1)
  const reset = () => setCount(initialValue)
  return { count, increment, decrement, reset }
}

// Uso
function Counter() {
  const { count, increment, decrement, reset } = useCounter(0)
  return (
    <div>
      <p>Contador: {count}</p>
      <button onClick={increment}>+</button>
      <button onClick={decrement}>-</button>
      <button onClick={reset}>Reiniciar</button>
    </div>
  )
}
```

## Manejo de Eventos

:::quiz react-props-2
¿Cuál es el propósito de PropTypes en React?

- [x] Validar los tipos de props pasadas a los componentes
- [ ] Mejorar el rendimiento de los componentes
- [ ] Estilizar componentes automáticamente
- [ ] Hacer que los componentes sean más rápidos

PropTypes ayuda a detectar errores validando que los componentes reciben props del tipo correcto. Proporcionan verificación de tipos en tiempo de ejecución y son especialmente útiles durante el desarrollo.
:::

### Eventos de Clic: `onClick`

<!-- quick: onClick={() => setOpen(true)} -->

| Acción | Sintaxis |
| --- | --- |
| Maneja clics de botones e interacciones de elementos. | `<button onClick={handleClick}>Save</button>` |

```javascript
function Button() {
  const handleClick = () => {
    alert('¡Botón presionado!')
  }
  return <button onClick={handleClick}>Haz clic</button>
}

// Manejador de eventos en línea
function Button() {
  return <button onClick={() => alert('¡Presionado!')}>Haz clic</button>
}

// Pasando parámetros
function Button() {
  const handleClick = (message) => {
    alert(message)
  }
  return <button onClick={() => handleClick('¡Hola!')}>Haz clic</button>
}
```

### Eventos de Formulario: `onChange` / `onSubmit`

| Acción | Sintaxis |
| --- | --- |
| Maneja entradas de formulario y envíos. | `<input value={name} onChange={e => setName(e.target.value)} />` |

```javascript
function Form() {
  const [value, setValue] = useState('')
  const handleChange = (e) => {
    setValue(e.target.value)
  }
  const handleSubmit = (e) => {
    e.preventDefault()
    console.log('Enviado:', value)
  }
  return (
    <form onSubmit={handleSubmit}>
      <input
        type="text"
        value={value}
        onChange={handleChange}
        placeholder="Introduce texto"
      />
      <button type="submit">Enviar</button>
    </form>
  )
}
```

### Objeto de Evento: `event.target` / `event.preventDefault()`

| Acción | Sintaxis |
| --- | --- |
| Accede a las propiedades del evento y controla el comportamiento predeterminado. | `const handleSubmit = e => e.preventDefault()` |

```javascript
function handleInput(event) {
  console.log('Valor de entrada:', event.target.value)
  console.log('Nombre de entrada:', event.target.name)
}

function handleFormSubmit(event) {
  event.preventDefault() // Previene el envío del formulario
  console.log('Formulario enviado')
}

// Delegación de eventos
function List() {
  const handleClick = (event) => {
    if (event.target.tagName === 'BUTTON') {
      console.log('Botón presionado:', event.target.textContent)
    }
  }
  return (
    <div onClick={handleClick}>
      <button>Botón 1</button>
      <button>Botón 2</button>
    </div>
  )
}
```

### Eventos de Teclado: `onKeyDown` / `onKeyUp`

| Acción | Sintaxis |
| --- | --- |
| Responde a las interacciones del teclado. | `<input onKeyDown={e => e.key === 'Enter' && save()} />` |

```javascript
function KeyboardHandler() {
  const handleKeyDown = (event) => {
    if (event.key === 'Enter') {
      console.log('Tecla Enter presionada')
    }
    if (event.ctrlKey && event.key === 's') {
      event.preventDefault()
      console.log('Ctrl+S presionado')
    }
  }
  return <input onKeyDown={handleKeyDown} placeholder="Escribe aquí..." />
}
```

## Renderizado Condicional

### Operadores Condicionales: `&&` / `?:`

<!-- quick: {open ? <Panel /> : null} -->

| Acción | Sintaxis |
| --- | --- |
| Muestra/oculta elementos basados en condiciones. | `{isReady ? <Content /> : <Spinner />}` |

```javascript
function Greeting({ user }) {
  return (
    <div>
      {user && <h1>Bienvenido, {user.name}!</h1>}
      {!user && <h1>Por favor, inicia sesión</h1>}
    </div>
  )
}

// Operador ternario
function Status({ isOnline }) {
  return <div>El usuario está {isOnline ? 'en línea' : 'desconectado'}</div>
}
```

### Lógica If/Else: Declaraciones `if`

| Acción | Sintaxis |
| --- | --- |
| Usa lógica tradicional de JavaScript para condiciones complejas. | `if (!user) return <Login />` |

```javascript
function UserProfile({ user, isAdmin }) {
  if (!user) {
    return <div>Cargando...</div>
  }
  if (isAdmin) {
    return <AdminPanel user={user} />
  }
  return <UserPanel user={user} />
}

// Patrón de retorno temprano
function Component({ data }) {
  if (!data) return null
  if (data.error) return <ErrorMessage />
  return <DataDisplay data={data} />
}
```

### Sentencias Switch: `switch`

| Acción | Sintaxis |
| --- | --- |
| Maneja múltiples condiciones de manera eficiente. | `switch (status) { case 'loading': return <Spinner /> }` |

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

### Estilos Dinámicos: CSS Condicional

| Acción | Sintaxis |
| --- | --- |
| Aplica estilos basados en el estado o las props del componente. | `<p className={active ? 'active' : ''}>{name}</p>` |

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
      Haz clic
    </button>
  )
}
```

## Renderizado de Listas y Claves (Keys)

### Función Map: `array.map()`

<!-- quick: {ids.map(id => <li key={id}>{id}</li>)} -->

| Acción | Sintaxis |
| --- | --- |
| Renderiza listas de componentes a partir de datos de arrays. | `{items.map(item => <li key={item.id}>{item.name}</li>)}` |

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

// Con índice (evitar cuando sea posible)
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

### Claves (Keys): Prop `key`

| Acción | Sintaxis |
| --- | --- |
| Proporciona identificadores únicos para los elementos de la lista para optimizar el renderizado. | `<Row key={item.id} item={item} />` |

```javascript
// Bueno: usando ID único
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

// Creando claves compuestas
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

### Filter y Map: Métodos de Array

| Acción | Sintaxis |
| --- | --- |
| Procesa arrays antes de renderizarlos. | `{items.filter(x => x.active).map(x => <Row key={x.id} item={x} />)}` |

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

### Estados Vacíos: Manejo de arrays vacíos

| Acción | Sintaxis |
| --- | --- |
| Muestra contenido apropiado cuando las listas están vacías. | `if (!items.length) return <p>No items</p>` |

```javascript
function ProductList({ products }) {
  if (products.length === 0) {
    return <div>No se encontraron productos.</div>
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

## Optimización del Rendimiento

### React.memo: `React.memo()`

| Acción | Sintaxis |
| --- | --- |
| Previene renderizados innecesarios de componentes funcionales. | `const Row = React.memo(ItemRow)` |

```javascript
const ExpensiveComponent = React.memo(function ExpensiveComponent({ data }) {
  return <div>{/* Lógica de renderizado compleja */}</div>
})

// Con comparación personalizada
const MyComponent = React.memo(
  function MyComponent({ user }) {
    return <div>{user.name}</div>
  },
  (prevProps, nextProps) => {
    return prevProps.user.id === nextProps.user.id
  },
)
```

### Hook useMemo: `useMemo()`

| Acción | Sintaxis |
| --- | --- |
| Memoriza cálculos costosos. | `const total = useMemo(() => sum(items), [items])` |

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

### Hook useCallback: `useCallback()`

| Acción | Sintaxis |
| --- | --- |
| Memoriza referencias de funciones para prevenir renderizados innecesarios. | `const onSave = useCallback(() => save(id), [id])` |

```javascript
function Parent({ items }) {
  const [count, setCount] = useState(0)
  const handleItemClick = useCallback((itemId) => {
    console.log('Elemento presionado:', itemId)
  }, []) // Array de dependencias vacío
  return (
    <div>
      <button onClick={() => setCount(count + 1)}>Contador: {count}</button>
      <ItemList items={items} onItemClick={handleItemClick} />
    </div>
  )
}
```

### Carga Diferida (Lazy Loading): `React.lazy()` / `Suspense`

| Acción | Sintaxis |
| --- | --- |
| Carga componentes solo cuando son necesarios para reducir el tamaño del paquete. | `const Panel = React.lazy(() => import('./Panel'))` |

```javascript
const LazyComponent = React.lazy(() => import('./LazyComponent'))

function App() {
  return (
    <div>
      <Suspense fallback={<div>Cargando...</div>}>
        <LazyComponent />
      </Suspense>
    </div>
  )
}
```

## Comunicación entre Componentes

### Props Hacia Abajo: Padre a Hijo

| Acción | Sintaxis |
| --- | --- |
| Pasa datos de componentes padre a componentes hijo. | `<Profile user={user} />` |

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
  return <div>Hola, {user.name}!</div>
}
```

### Callbacks Hacia Arriba: Hijo a Padre

| Acción | Sintaxis |
| --- | --- |
| Envía datos de componentes hijo de vuelta a componentes padre. | `<Editor onSave={setDocument} />` |

```javascript
function Parent() {
  const [message, setMessage] = useState('')
  const handleChildMessage = (msg) => {
    setMessage(msg)
  }
  return (
    <div>
      <p>Mensaje: {message}</p>
      <Child onMessage={handleChildMessage} />
    </div>
  )
}

function Child({ onMessage }) {
  return (
    <button onClick={() => onMessage('¡Hola desde el hijo!')}>
      Enviar Mensaje
    </button>
  )
}
```

### Context API: `createContext` / `useContext`

| Acción | Sintaxis |
| --- | --- |
| Comparte estado a través de múltiples componentes sin "prop drilling". | `const theme = useContext(ThemeContext)` |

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
  return <h1>Bienvenido, {user.name}!</h1>
}
```

### Refs: `useRef` / `forwardRef`

<!-- quick: const input = useRef(null) -->

| Acción | Sintaxis |
| --- | --- |
| Accede a elementos DOM o almacena valores mutables. | `const inputRef = useRef(null)` |

```javascript
function TextInput() {
  const inputRef = useRef(null)
  const focusInput = () => {
    inputRef.current.focus()
  }
  return (
    <div>
      <input ref={inputRef} type="text" />
      <button onClick={focusInput}>Enfocar Entrada</button>
    </div>
  )
}

// Reenvío de refs
const FancyInput = forwardRef((props, ref) => (
  <input className="fancy" ref={ref} {...props} />
))
```

## Herramientas de Desarrollo y Depuración

### React DevTools: Extensión del Navegador

| Acción | Sintaxis |
| --- | --- |
| Depura componentes de React e inspecciona el árbol de componentes. | `Components / Profiler` |

```javascript
// Instalar la extensión del navegador React DevTools
// Pestaña Components: Inspeccionar jerarquía de componentes
// Pestaña Profiler: Medir el rendimiento

// Depuración en consola
function MyComponent(props) {
  console.log('Props de MyComponent:', props)
  console.log('MyComponent renderizado')
  return <div>{props.children}</div>
}
```

### Límites de Error (Error Boundaries): `componentDidCatch`

| Acción | Sintaxis |
| --- | --- |
| Captura errores de JavaScript en el árbol de componentes y muestra una UI de respaldo. | `componentDidCatch(error, info) { logError(error, info) }` |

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
    console.log('Error capturado:', error, errorInfo)
  }
  render() {
    if (this.state.hasError) {
      return <h1>Algo salió mal.</h1>
    }
    return this.props.children
  }
}
```

### Strict Mode: `React.StrictMode`

| Acción | Sintaxis |
| --- | --- |
| Habilita verificaciones y advertencias adicionales para el desarrollo. | `<React.StrictMode><App /></React.StrictMode>` |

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

### Perfilado (Profiling): Medición de rendimiento

| Acción | Sintaxis |
| --- | --- |
| Mide el rendimiento de los componentes e identifica cuellos de botella. | `<Profiler id="App" onRender={onRender}><App /></Profiler>` |

```javascript
// Usando el Profiler de React DevTools
// Envuelve componentes para perfilar
import { Profiler } from 'react'

function onRenderCallback(id, phase, actualDuration) {
  console.log('Componente', id, 'tomó', actualDuration, 'ms')
}

;<Profiler id="App" onRender={onRenderCallback}>
  <App />
</Profiler>
```

## Instalación y Configuración de React

### Create React App: `npx create-react-app`

| Acción | Sintaxis |
| --- | --- |
| Crea rápidamente un nuevo proyecto React. | `npx create-react-app my-app` |

```bash
# Crear nueva app de React
npx create-react-app mi-app
cd mi-app

# Iniciar servidor de desarrollo
npm start

# Construir para producción
npm run build

# Ejecutar pruebas
npm test
```

### Vite: `npm create vite@latest`

| Acción | Sintaxis |
| --- | --- |
| Herramienta de compilación rápida y servidor de desarrollo para proyectos React. | `npm create vite@latest my-app -- --template react` |

```bash
# Crear nueva app de Vite React
npm create vite@latest mi-app-react -- --template react
cd mi-app-react
npm install

# Iniciar servidor de desarrollo
npm run dev

# Construir para producción
npm run build
```

### Configuración Manual / Importación

| Acción | Sintaxis |
| --- | --- |
| Instalar React y ReactDOM | `npm install react react-dom` |
| Para desarrollo | `npm install --save-dev @vitejs/plugin-react` |

```bash
# Instalar React y ReactDOM
npm install react react-dom

# Para desarrollo
npm install --save-dev @vitejs/plugin-react
```

```javascript
// Importación básica de React
import React from 'react'
import ReactDOM from 'react-dom/client'

// Renderizar en el DOM
const root = ReactDOM.createRoot(document.getElementById('root'))
root.render(<App />)
```

## Patrones y Características Avanzadas

### Componentes de Orden Superior (HOC)

| Acción | Sintaxis |
| --- | --- |
| Reutiliza la lógica de componentes envolviendo componentes. | `const Enhanced = withAuth(Profile)` |

```javascript
function withLoading(WrappedComponent) {
  return function WithLoadingComponent(props) {
    if (props.isLoading) {
      return <div>Cargando...</div>
    }
    return <WrappedComponent {...props} />
  }
}

// Uso
const UserListWithLoading = withLoading(UserList)
;<UserListWithLoading users={users} isLoading={loading} />
```

### Patrón Render Props

| Acción | Sintaxis |
| --- | --- |
| Comparte código entre componentes usando una prop cuyo valor es una función. | `<Data render={data => <List items={data} />} />` |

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

// Uso
;<DataFetcher
  url="/api/users"
  render={({ data, loading }) =>
    loading ? <Spinner /> : <UserList users={data} />
  }
/>
```

### Componentes Compuestos

| Acción | Sintaxis |
| --- | --- |
| Crea componentes que trabajan juntos como una unidad cohesiva. | `<Tabs><Tabs.Panel>Overview</Tabs.Panel></Tabs>` |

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

// Uso
;<Tabs activeTab={0}>
  <Tab>Contenido de Pestaña 1</Tab>
  <Tab>Contenido de Pestaña 2</Tab>
</Tabs>
```

### Portal: `ReactDOM.createPortal()`

| Acción | Sintaxis |
| --- | --- |
| Renderiza hijos en un nodo DOM fuera de la jerarquía del componente padre. | `createPortal(<Dialog />, document.body)` |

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

### Composición sobre Herencia

| Acción | Sintaxis |
| --- | --- |
| Usa patrones de composición en lugar de extender clases. | `<Card><Profile /></Card>` |

```javascript
// Bueno: Composición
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

### Patrones de Componentes: APIs Flexibles

| Acción | Sintaxis |
| --- | --- |
| Diseña APIs de componentes que sean flexibles y fáciles de usar. | `<Button variant="primary" onClick={save}>Save</Button>` |

```javascript
// Componente Card Flexible
function Card({ header, children, footer, variant = 'default' }) {
  return (
    <div className={`card card-${variant}`}>
      {header && <div className="card-header">{header}</div>}
      <div className="card-body">{children}</div>
      {footer && <div className="card-footer">{footer}</div>}
    </div>
  )
}

// Uso
;<Card header={<h3>Título</h3>} footer={<Button>Acción</Button>}>
  Contenido de la tarjeta aquí
</Card>
```

## Enlaces Relevantes

- [Hoja de Trucos de JavaScript](./javascript.md)
- [Hoja de Trucos de HTML](./html.md)
- [Hoja de Trucos de CSS](./css.md)
- [Hoja de Trucos de Desarrollo Web](./web-development.md)
