---
reference: syntax
title: 'React Cheat Sheet | LabEx'
description: 'Write JSX, manage state with hooks and render lists or conditional content. The toggle example uses the open state and its setter.'
pdfUrl: '/cheatsheets/pdf/react-cheatsheet.pdf'
---

# React Cheat Sheet

> [Learn React with Hands-On Labs](https://labex.io/learn/react)
>
> Learn React frontend development through hands-on labs and real-world scenarios. LabEx provides comprehensive React courses covering essential component creation, state management, hooks, event handling, and performance optimization. Master building efficient and maintainable user interfaces for modern web applications.

## Component Creation & JSX

### Functional Components: `function` / `=>`

| Task | Syntax |
| --- | --- |
| Create components using function syntax. | `const Welcome = ({ name }) => <h1>Hello, {name}!</h1>` |

```javascript
import React from 'react'

// Function declaration
function Welcome(props) {
  return <h1>Hello, {props.name}!</h1>
}

// Arrow function
const Welcome = (props) => {
  return <h1>Hello, {props.name}!</h1>
}

// Implicit return for simple components
const Greeting = ({ name }) => <h1>Hello, {name}!</h1>
```

### Class Components: `class extends React.Component`

| Task | Syntax |
| --- | --- |
| Create components using ES6 class syntax. | `class App extends React.Component { render() { return <Home /> } }` |

```javascript
import React, { Component } from 'react'

class Welcome extends Component {
  render() {
    return <h1>Hello, {this.props.name}!</h1>
  }
}

// With constructor
class Counter extends Component {
  constructor(props) {
    super(props)
    this.state = { count: 0 }
  }
  render() {
    return <div>Count: {this.state.count}</div>
  }
}
```

### JSX Elements: `<element>`

<!-- quick: <h1>{title}</h1> -->

| Task | Syntax |
| --- | --- |
| Write HTML-like syntax within JavaScript. | `const title = <h1>{message}</h1>` |

```javascript
// JSX element
const element = <h1>Hello, world!</h1>

// JSX with expressions
const name = 'John'
const greeting = <h1>Hello, {name}!</h1>

// Multi-line JSX
const element = (
  <div>
    <h1>Welcome!</h1>
    <p>Good to see you here.</p>
  </div>
)
```

### Component Export: `export default` / `export`

| Task | Syntax |
| --- | --- |
| Export components for use in other files. | `export default App` |

```javascript
// Default export
export default function App() {
  return <div>My App</div>
}

// Named export
export const Button = () => <button>Click me</button>
```

### Component Import: `import`

| Task | Syntax |
| --- | --- |
| Import default component | `import App from './App'` |
| Import named component | `import { Button } from './Button'` |
| Import multiple components | `import React, { useState, useEffect } from 'react'` |
| Import with alias | `import { Button as MyButton } from './Button'` |

### Fragment: `<React.Fragment>` / `<>`

| Task | Syntax |
| --- | --- |
| Group elements without adding extra DOM nodes. | `<><Header /><Main /></>` |

```javascript
// Using React.Fragment
return (
  <React.Fragment>
    <h1>Title</h1>
    <p>Description</p>
  </React.Fragment>
)

// Using short syntax
return (
  <>
    <h1>Title</h1>
    <p>Description</p>
  </>
)
```

## Props & Component Structure

### Props: `props.name`

| Task | Syntax |
| --- | --- |
| Pass data from parent to child components. | `function User({ name }) { return <span>{name}</span> }` |

```javascript
// Receiving props
function Welcome(props) {
  return <h1>Hello, {props.name}!</h1>
}

// Destructuring props
function Welcome({ name, age }) {
  return (
    <h1>
      Hello, {name}! You are {age} years old.
    </h1>
  )
}

// Default props
function Welcome({ name = 'Guest' }) {
  return <h1>Hello, {name}!</h1>
}
```

:::quiz react-props-1
How do you pass data from a parent component to a child component in React?

- [ ] Using state variables
- [x] Using props
- [ ] Using refs
- [ ] Using context API

Props (short for properties) are the primary way to pass data from parent to child components in React. You pass props as attributes when rendering the child component.
:::

### PropTypes: `Component.propTypes`

| Task | Syntax |
| --- | --- |
| Validate props passed to components (requires prop-types package). | `User.propTypes = { name: PropTypes.string.isRequired }` |

```javascript
import PropTypes from 'prop-types'

function Welcome({ name, age }) {
  return (
    <h1>
      Hello, {name}! Age: {age}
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

| Task | Syntax |
| --- | --- |
| Access content passed between component opening/closing tags. | `const Box = ({ children }) => <div>{children}</div>` |

```javascript
// Component that uses children
function Card({ children }) {
  return <div className="card">{children}</div>
}

// Usage
;<Card>
  <h2>Title</h2>
  <p>Content here</p>
</Card>
```

## State Management & Hooks

### useState Hook: `useState()`

<!-- quick: const [open, setOpen] = useState(false) -->

| Task | Syntax |
| --- | --- |
| Add state to functional components. | `const [count, setCount] = useState(0)` |

```javascript
import React, { useState } from 'react'

function Counter() {
  const [count, setCount] = useState(0)
  return (
    <div>
      <p>Count: {count}</p>
      <button onClick={() => setCount(count + 1)}>Increment</button>
    </div>
  )
}

// Multiple state variables
function Form() {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
}
```

:::quiz react-usestate-1
What does `useState(0)` return?

- [x] An array with the state value and a function to update it
- [ ] Just the state value
- [ ] A function to update the state
- [ ] Nothing, it just sets the state

`useState` returns an array with two elements: the current state value and a function to update it. The initial value (0) is passed as an argument.
:::

### useEffect Hook: `useEffect()`

| Task | Syntax |
| --- | --- |
| Perform side effects in functional components. | `useEffect(() => { document.title = title }, [title])` |

```javascript
import React, { useState, useEffect } from 'react'

function Timer() {
  const [count, setCount] = useState(0)

  // Effect runs after every render
  useEffect(() => {
    document.title = `Count: ${count}`
  })

  // Effect with cleanup
  useEffect(() => {
    const timer = setInterval(() => setCount((c) => c + 1), 1000)
    return () => clearInterval(timer)
  }, [])
}
```

:::quiz react-useeffect-1
What does the empty dependency array `[]` in `useEffect(() => {...}, [])` mean?

- [ ] The effect runs on every render
- [ ] The effect never runs
- [ ] The effect runs twice
- [x] The effect runs only once after the initial render

An empty dependency array means the effect has no dependencies, so it will only run once after the component mounts. This is useful for setup code that should only run once.
:::

### Class State: `this.state` / `setState()`

| Task | Syntax |
| --- | --- |
| Manage state in class components. | `this.setState(({ count }) => ({ count: count + 1 }))` |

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
        <p>Count: {this.state.count}</p>
        <button onClick={this.increment}>Increment</button>
      </div>
    )
  }
}
```

### Custom Hooks: `use...`

| Task | Syntax |
| --- | --- |
| Create reusable stateful logic. | `function useToggle() { return useState(false) }` |

```javascript
// Custom hook
function useCounter(initialValue = 0) {
  const [count, setCount] = useState(initialValue)
  const increment = () => setCount(count + 1)
  const decrement = () => setCount(count - 1)
  const reset = () => setCount(initialValue)
  return { count, increment, decrement, reset }
}

// Usage
function Counter() {
  const { count, increment, decrement, reset } = useCounter(0)
  return (
    <div>
      <p>Count: {count}</p>
      <button onClick={increment}>+</button>
      <button onClick={decrement}>-</button>
      <button onClick={reset}>Reset</button>
    </div>
  )
}
```

## Event Handling

:::quiz react-props-2
What is the purpose of PropTypes in React?

- [x] To validate the types of props passed to components
- [ ] To improve component performance
- [ ] To automatically style components
- [ ] To make components faster

PropTypes help catch bugs by validating that components receive props of the correct type. They provide runtime type checking and are especially useful during development.
:::

### Click Events: `onClick`

<!-- quick: onClick={() => setOpen(true)} -->

| Task | Syntax |
| --- | --- |
| Handle button clicks and element interactions. | `<button onClick={handleClick}>Save</button>` |

```javascript
function Button() {
  const handleClick = () => {
    alert('Button clicked!')
  }
  return <button onClick={handleClick}>Click me</button>
}

// Inline event handler
function Button() {
  return <button onClick={() => alert('Clicked!')}>Click me</button>
}

// Passing parameters
function Button() {
  const handleClick = (message) => {
    alert(message)
  }
  return <button onClick={() => handleClick('Hello!')}>Click me</button>
}
```

### Form Events: `onChange` / `onSubmit`

| Task | Syntax |
| --- | --- |
| Handle form inputs and submissions. | `<input value={name} onChange={e => setName(e.target.value)} />` |

```javascript
function Form() {
  const [value, setValue] = useState('')
  const handleChange = (e) => {
    setValue(e.target.value)
  }
  const handleSubmit = (e) => {
    e.preventDefault()
    console.log('Submitted:', value)
  }
  return (
    <form onSubmit={handleSubmit}>
      <input
        type="text"
        value={value}
        onChange={handleChange}
        placeholder="Enter text"
      />
      <button type="submit">Submit</button>
    </form>
  )
}
```

### Event Object: `event.target` / `event.preventDefault()`

| Task | Syntax |
| --- | --- |
| Access event properties and control default behavior. | `const handleSubmit = e => e.preventDefault()` |

```javascript
function handleInput(event) {
  console.log('Input value:', event.target.value)
  console.log('Input name:', event.target.name)
}

function handleFormSubmit(event) {
  event.preventDefault() // Prevent form submission
  console.log('Form submitted')
}

// Event delegation
function List() {
  const handleClick = (event) => {
    if (event.target.tagName === 'BUTTON') {
      console.log('Button clicked:', event.target.textContent)
    }
  }
  return (
    <div onClick={handleClick}>
      <button>Button 1</button>
      <button>Button 2</button>
    </div>
  )
}
```

### Keyboard Events: `onKeyDown` / `onKeyUp`

| Task | Syntax |
| --- | --- |
| Respond to keyboard interactions. | `<input onKeyDown={e => e.key === 'Enter' && save()} />` |

```javascript
function KeyboardHandler() {
  const handleKeyDown = (event) => {
    if (event.key === 'Enter') {
      console.log('Enter key pressed')
    }
    if (event.ctrlKey && event.key === 's') {
      event.preventDefault()
      console.log('Ctrl+S pressed')
    }
  }
  return <input onKeyDown={handleKeyDown} placeholder="Type here..." />
}
```

## Conditional Rendering

### Conditional Operators: `&&` / `?:`

<!-- quick: {open ? <Panel /> : null} -->

| Task | Syntax |
| --- | --- |
| Show/hide elements based on conditions. | `{isReady ? <Content /> : <Spinner />}` |

```javascript
function Greeting({ user }) {
  return (
    <div>
      {user && <h1>Welcome, {user.name}!</h1>}
      {!user && <h1>Please log in</h1>}
    </div>
  )
}

// Ternary operator
function Status({ isOnline }) {
  return <div>User is {isOnline ? 'online' : 'offline'}</div>
}
```

### If/Else Logic: `if` statements

| Task | Syntax |
| --- | --- |
| Use traditional JavaScript logic for complex conditions. | `if (!user) return <Login />` |

```javascript
function UserProfile({ user, isAdmin }) {
  if (!user) {
    return <div>Loading...</div>
  }
  if (isAdmin) {
    return <AdminPanel user={user} />
  }
  return <UserPanel user={user} />
}

// Early return pattern
function Component({ data }) {
  if (!data) return null
  if (data.error) return <ErrorMessage />
  return <DataDisplay data={data} />
}
```

### Switch Statements: `switch`

| Task | Syntax |
| --- | --- |
| Handle multiple conditions efficiently. | `switch (status) { case 'loading': return <Spinner /> }` |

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

### Dynamic Styles: Conditional CSS

| Task | Syntax |
| --- | --- |
| Apply styles based on component state or props. | `<p className={active ? 'active' : ''}>{name}</p>` |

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
      Click me
    </button>
  )
}
```

## List Rendering & Keys

### Map Function: `array.map()`

<!-- quick: {ids.map(id => <li key={id}>{id}</li>)} -->

| Task | Syntax |
| --- | --- |
| Render lists of components from array data. | `{items.map(item => <li key={item.id}>{item.name}</li>)}` |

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

// With index (avoid when possible)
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

### Keys: `key` prop

| Task | Syntax |
| --- | --- |
| Provide unique identifiers for list items to optimize rendering. | `<Row key={item.id} item={item} />` |

```javascript
// Good: using unique ID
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

// Creating compound keys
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

### Filter & Map: Array methods

| Task | Syntax |
| --- | --- |
| Process arrays before rendering them. | `{items.filter(x => x.active).map(x => <Row key={x.id} item={x} />)}` |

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

### Empty States: Handling empty arrays

| Task | Syntax |
| --- | --- |
| Display appropriate content when lists are empty. | `if (!items.length) return <p>No items</p>` |

```javascript
function ProductList({ products }) {
  if (products.length === 0) {
    return <div>No products found.</div>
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

## Performance Optimization

### React.memo: `React.memo()`

| Task | Syntax |
| --- | --- |
| Prevent unnecessary re-renders of functional components. | `const Row = React.memo(ItemRow)` |

```javascript
const ExpensiveComponent = React.memo(function ExpensiveComponent({ data }) {
  return <div>{/* Complex rendering logic */}</div>
})

// With custom comparison
const MyComponent = React.memo(
  function MyComponent({ user }) {
    return <div>{user.name}</div>
  },
  (prevProps, nextProps) => {
    return prevProps.user.id === nextProps.user.id
  },
)
```

### useMemo Hook: `useMemo()`

| Task | Syntax |
| --- | --- |
| Memoize expensive calculations. | `const total = useMemo(() => sum(items), [items])` |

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

### useCallback Hook: `useCallback()`

| Task | Syntax |
| --- | --- |
| Memoize function references to prevent unnecessary re-renders. | `const onSave = useCallback(() => save(id), [id])` |

```javascript
function Parent({ items }) {
  const [count, setCount] = useState(0)
  const handleItemClick = useCallback((itemId) => {
    console.log('Item clicked:', itemId)
  }, []) // Empty dependency array
  return (
    <div>
      <button onClick={() => setCount(count + 1)}>Count: {count}</button>
      <ItemList items={items} onItemClick={handleItemClick} />
    </div>
  )
}
```

### Lazy Loading: `React.lazy()` / `Suspense`

| Task | Syntax |
| --- | --- |
| Load components only when needed to reduce bundle size. | `const Panel = React.lazy(() => import('./Panel'))` |

```javascript
const LazyComponent = React.lazy(() => import('./LazyComponent'))

function App() {
  return (
    <div>
      <Suspense fallback={<div>Loading...</div>}>
        <LazyComponent />
      </Suspense>
    </div>
  )
}
```

## Component Communication

### Props Down: Parent to Child

| Task | Syntax |
| --- | --- |
| Pass data from parent components to child components. | `<Profile user={user} />` |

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
  return <div>Hello, {user.name}!</div>
}
```

### Callbacks Up: Child to Parent

| Task | Syntax |
| --- | --- |
| Send data from child components back to parent components. | `<Editor onSave={setDocument} />` |

```javascript
function Parent() {
  const [message, setMessage] = useState('')
  const handleChildMessage = (msg) => {
    setMessage(msg)
  }
  return (
    <div>
      <p>Message: {message}</p>
      <Child onMessage={handleChildMessage} />
    </div>
  )
}

function Child({ onMessage }) {
  return (
    <button onClick={() => onMessage('Hello from child!')}>Send Message</button>
  )
}
```

### Context API: `createContext` / `useContext`

| Task | Syntax |
| --- | --- |
| Share state across multiple components without prop drilling. | `const theme = useContext(ThemeContext)` |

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
  return <h1>Welcome, {user.name}!</h1>
}
```

### Refs: `useRef` / `forwardRef`

<!-- quick: const input = useRef(null) -->

| Task | Syntax |
| --- | --- |
| Access DOM elements or store mutable values. | `const inputRef = useRef(null)` |

```javascript
function TextInput() {
  const inputRef = useRef(null)
  const focusInput = () => {
    inputRef.current.focus()
  }
  return (
    <div>
      <input ref={inputRef} type="text" />
      <button onClick={focusInput}>Focus Input</button>
    </div>
  )
}

// Forward refs
const FancyInput = forwardRef((props, ref) => (
  <input className="fancy" ref={ref} {...props} />
))
```

## Development Tools & Debugging

### React DevTools: Browser Extension

| Task | Syntax |
| --- | --- |
| Debug React components and inspect component tree. | `Components / Profiler` |

```javascript
// Install React DevTools browser extension
// Components tab: Inspect component hierarchy
// Profiler tab: Measure performance

// Console debugging
function MyComponent(props) {
  console.log('MyComponent props:', props)
  console.log('MyComponent rendered')
  return <div>{props.children}</div>
}
```

### Error Boundaries: `componentDidCatch`

| Task | Syntax |
| --- | --- |
| Catch JavaScript errors in component tree and display fallback UI. | `componentDidCatch(error, info) { logError(error, info) }` |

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
    console.log('Error caught:', error, errorInfo)
  }
  render() {
    if (this.state.hasError) {
      return <h1>Something went wrong.</h1>
    }
    return this.props.children
  }
}
```

### Strict Mode: `React.StrictMode`

| Task | Syntax |
| --- | --- |
| Enable additional checks and warnings for development. | `<React.StrictMode><App /></React.StrictMode>` |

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

### Profiling: Performance measurement

| Task | Syntax |
| --- | --- |
| Measure component performance and identify bottlenecks. | `<Profiler id="App" onRender={onRender}><App /></Profiler>` |

```javascript
// Using React DevTools Profiler
// Wrap components to profile
import { Profiler } from 'react'

function onRenderCallback(id, phase, actualDuration) {
  console.log('Component', id, 'took', actualDuration, 'ms')
}

;<Profiler id="App" onRender={onRenderCallback}>
  <App />
</Profiler>
```

## React Installation & Setup

### Create React App: `npx create-react-app`

| Task | Syntax |
| --- | --- |
| Quickly bootstrap a new React project. | `npx create-react-app my-app` |

```bash
# Create new React app
npx create-react-app my-app
cd my-app

# Start development server
npm start

# Build for production
npm run build

# Run tests
npm test
```

### Vite: `npm create vite@latest`

| Task | Syntax |
| --- | --- |
| Fast build tool and dev server for React projects. | `npm create vite@latest my-app -- --template react` |

```bash
# Create new Vite React app
npm create vite@latest my-react-app -- --template react
cd my-react-app
npm install

# Start development server
npm run dev

# Build for production
npm run build
```

### Manual Setup / Import

| Task | Syntax |
| --- | --- |
| Install React and ReactDOM | `npm install react react-dom` |
| For development | `npm install --save-dev @vitejs/plugin-react` |

```bash
# Install React and ReactDOM
npm install react react-dom

# For development
npm install --save-dev @vitejs/plugin-react
```

```javascript
// Basic React import
import React from 'react'
import ReactDOM from 'react-dom/client'

// Render to DOM
const root = ReactDOM.createRoot(document.getElementById('root'))
root.render(<App />)
```

## Advanced Patterns & Features

### Higher-Order Components (HOC)

| Task | Syntax |
| --- | --- |
| Reuse component logic by wrapping components. | `const Enhanced = withAuth(Profile)` |

```javascript
function withLoading(WrappedComponent) {
  return function WithLoadingComponent(props) {
    if (props.isLoading) {
      return <div>Loading...</div>
    }
    return <WrappedComponent {...props} />
  }
}

// Usage
const UserListWithLoading = withLoading(UserList)
;<UserListWithLoading users={users} isLoading={loading} />
```

### Render Props Pattern

| Task | Syntax |
| --- | --- |
| Share code between components using a prop whose value is a function. | `<Data render={data => <List items={data} />} />` |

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

// Usage
;<DataFetcher
  url="/api/users"
  render={({ data, loading }) =>
    loading ? <Spinner /> : <UserList users={data} />
  }
/>
```

### Compound Components

| Task | Syntax |
| --- | --- |
| Create components that work together as a cohesive unit. | `<Tabs><Tabs.Panel>Overview</Tabs.Panel></Tabs>` |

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

// Usage
;<Tabs activeTab={0}>
  <Tab>Tab 1 Content</Tab>
  <Tab>Tab 2 Content</Tab>
</Tabs>
```

### Portal: `ReactDOM.createPortal()`

| Task | Syntax |
| --- | --- |
| Render children into a DOM node outside the parent component's hierarchy. | `createPortal(<Dialog />, document.body)` |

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

### Composition over Inheritance

| Task | Syntax |
| --- | --- |
| Use composition patterns instead of extending classes. | `<Card><Profile /></Card>` |

```javascript
// Good: Composition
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

### Component Patterns: Flexible APIs

| Task | Syntax |
| --- | --- |
| Design component APIs that are flexible and easy to use. | `<Button variant="primary" onClick={save}>Save</Button>` |

```javascript
// Flexible Card component
function Card({ header, children, footer, variant = 'default' }) {
  return (
    <div className={`card card-${variant}`}>
      {header && <div className="card-header">{header}</div>}
      <div className="card-body">{children}</div>
      {footer && <div className="card-footer">{footer}</div>}
    </div>
  )
}

// Usage
;<Card header={<h3>Title</h3>} footer={<Button>Action</Button>}>
  Card content here
</Card>
```

## Relevant Links

- [JavaScript Cheat Sheet](./javascript.md)
- [HTML Cheat Sheet](./html.md)
- [CSS Cheat Sheet](./css.md)
- [Web Development Cheat Sheet](./web-development.md)
