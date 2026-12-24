---
reference: syntax
title: 'CSS Cheat Sheet | LabEx'
description: 'Set spacing, center content and create responsive layouts with Flexbox, Grid and media queries. Apply grid tracks to a grid container.'
pdfUrl: '/cheatsheets/pdf/css-cheatsheet.pdf'
---

# CSS Cheat Sheet

> [Learn CSS with Hands-On Labs](https://labex.io/learn/css)
>
> Learn CSS web styling through hands-on labs and real-world scenarios. LabEx provides comprehensive CSS courses covering essential properties, selectors, layout techniques, responsive design, and modern features. Master efficient web styling and layout design for modern web development workflows.

## CSS Syntax & Selectors

### Basic Syntax

| Task | Syntax |
| --- | --- |
| Basic syntax | `selector { property: value; property: value; }` |
| Example | `p { color: red; font-size: 16px; }` |

### Element Selectors

| Task | Syntax |
| --- | --- |
| Select all paragraphs | `p { color: blue; }` |
| Select all headings | `h1 { font-size: 2em; }` |
| Select all links | `a { text-decoration: none; }` |

### Class Selectors

| Task | Syntax |
| --- | --- |
| Select elements with class="highlight" | `.highlight { background-color: yellow; }` |
| Select paragraphs with class="intro" | `p.intro { font-weight: bold; }` |
| Multiple classes | `.large.bold { font-size: 20px; font-weight: bold; }` |

:::quiz css-class-1
How do you select an element with class="highlight" in CSS?

- [ ] highlight { }
- [x] .highlight { }
- [ ] #highlight { }
- [ ] class="highlight" { }

Class selectors use a dot (`.`) prefix. `.highlight` selects all elements with `class="highlight"`. ID selectors use `#`, and element selectors use no prefix.
:::

### ID Selectors

| Task | Syntax |
| --- | --- |
| Target elements with specific ID attributes. | `#header { padding: 1rem; }` |

```css
/* Select element with id="header" */
#header {
  background-color: #333;
}

/* IDs should be unique per page */
#navigation {
  position: fixed;
}
```

### Attribute Selectors

| Task | Syntax |
| --- | --- |
| Elements with title attribute | `[title] { cursor: help; }` |
| Links to external sites | `a[href^='http'] { color: red; }` |
| Input elements of type text | `input[type='text'] { border: 1px solid #ccc; }` |

### Pseudo-classes

| Task | Syntax |
| --- | --- |
| Pseudo-classes apply CSS based on state changes and user interactions. | `a:hover { text-decoration: underline; }` |

```css
/* Link states */
a:hover {
  color: red;
}
a:visited {
  color: purple;
}
a:active {
  color: orange;
}

/* Form states */
input:focus {
  border-color: blue;
}
input:invalid {
  border-color: red;
}

/* Structural pseudo-classes */
li:first-child {
  font-weight: bold;
}
li:nth-child(odd) {
  background-color: #f0f0f0;
}
```

## Box Model & Layout

### Content: `width` / `height`

| Task | Syntax |
| --- | --- |
| Set dimensions | `div { width: 300px; height: 200px; }` |
| Responsive sizing | `.container { width: 100%; max-width: 1200px; }` |
| Min/max constraints | `.box { min-height: 100px; max-width: 500px; }` |

### Padding: `padding`

<!-- quick: padding: 12px 16px; -->

| Task | Syntax |
| --- | --- |
| All sides | `div { padding: 20px; }` |
| Individual sides | `div { padding-top: 10px; padding-right: 15px; }` |
| Shorthand: top right bottom left | `div { padding: 10px 15px 20px 5px; }` |

:::quiz css-padding-1
What does `padding: 10px 20px` set?

- [ ] 10px top/bottom, 20px left/right
- [ ] 10px all sides
- [x] 10px top/bottom, 20px left/right
- [ ] 10px top, 20px bottom

When two values are provided, the first applies to top and bottom, and the second applies to left and right. So `padding: 10px 20px` means 10px vertical padding and 20px horizontal padding.
:::

### Border: `border`

| Task | Syntax |
| --- | --- |
| Border shorthand | `div { border: 2px solid #333; }` |
| Individual properties | `div { border-width: 1px; border-style: dashed; border-color: red; }` |
| Individual sides | `div { border-bottom: 3px solid blue; }` |

### Margin: `margin`

<!-- quick: margin-inline: auto; -->

| Task | Syntax |
| --- | --- |
| All sides | `div { margin: 20px; }` |
| Center horizontally | `div { margin: 0 auto; }` |
| Individual sides | `div { margin-top: 30px; margin-bottom: 10px; }` |
| Negative margins | `div { margin-left: -20px; }` |

:::quiz css-margin-1
What does `margin: 0 auto` do?

- [ ] Removes all margins
- [ ] Adds equal margins on all sides
- [x] Centers a block element horizontally
- [ ] Centers a block element vertically

`margin: 0 auto` sets top and bottom margins to 0 and left/right margins to auto, which centers a block-level element horizontally within its container.
:::

## Text & Typography

### Font Properties

| Task | Syntax |
| --- | --- |
| Control font family, size, weight, and style. | `body { font: 1rem/1.5 system-ui, sans-serif; }` |

```css
/* Font family */
body {
  font-family: Arial, sans-serif;
}

/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;700&display=swap');
body {
  font-family: 'Roboto', sans-serif;
}

/* Font size */
h1 {
  font-size: 2rem;
}
p {
  font-size: 16px;
}

/* Font weight */
h2 {
  font-weight: bold;
}
span {
  font-weight: 300;
}
```

### Text Alignment

| Task | Syntax |
| --- | --- |
| Control text positioning and spacing. | `p { text-align: center; }` |

```css
/* Horizontal alignment */
h1 {
  text-align: center;
}
p {
  text-align: justify;
}

/* Line height */
p {
  line-height: 1.6;
}

/* Letter and word spacing */
h1 {
  letter-spacing: 2px;
}
p {
  word-spacing: 4px;
}
```

### Text Styling

| Task | Syntax |
| --- | --- |
| Add decorations and transformations to text. | `em { text-decoration: underline; }` |

```css
/* Text decoration */
a {
  text-decoration: underline;
}
.strike {
  text-decoration: line-through;
}

/* Text transformation */
.uppercase {
  text-transform: uppercase;
}
.capitalize {
  text-transform: capitalize;
}

/* Text shadow */
h1 {
  text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.5);
}
```

### Colors

| Task | Syntax |
| --- | --- |
| CSS provides several different ways to specify colors for various styling needs. | `.box { color: #285c40; background: white; }` |

```css
/* Color formats */
p {
  color: red;
}
div {
  background-color: #ff5733;
}
span {
  color: rgb(255, 87, 51);
}
section {
  background-color: rgba(255, 87, 51, 0.8);
}

/* HSL colors */
header {
background-color: hsl(200, 100%, 50%);
}

/* CSS Variables for colors */
:root {
--primary-color: #3498db;
}
.button {
background-color: var(--primary-color);
}

```

:::quiz css-colors-1
Which CSS color format is most commonly used for web design?

- [ ] RGB only
- [ ] Named colors only
- [ ] HSL only
- [x] Hex codes (#RRGGBB) are very common, along with named colors and RGB

Hex color codes (#RRGGBB) are widely used because they're concise and easy to copy from design tools. Named colors and RGB/rgba are also common. The choice depends on the specific use case and preference.
:::

## Flexbox Layout

### Flex Container Properties

<!-- quick: display: flex; gap: 1rem; -->

| Task | Syntax |
| --- | --- |
| Properties applied to the parent container. | `.row { display: flex; justify-content: space-between; }` |

```css
/* Enable flexbox */
.container {
  display: flex;
}

/* Flex direction */
.container {
  flex-direction: row; /* default */
  flex-direction: column;
  flex-direction: row-reverse;
}

/* Justify content (main axis) */
.container {
  justify-content: flex-start; /* default */
  justify-content: center;
  justify-content: space-between;
  justify-content: space-around;
}

/* Align items (cross axis) */
.container {
  align-items: stretch; /* default */
  align-items: center;
  align-items: flex-start;
}
```

### Flex Item Properties

| Task | Syntax |
| --- | --- |
| Properties applied to child elements. | `.item { flex: 1 1 auto; }` |

```css
/* Flex grow/shrink */
.item {
  flex-grow: 1; /* grow to fill space */
  flex-shrink: 1; /* shrink if needed */
  flex-basis: auto; /* initial size */
}

/* Shorthand */
.item {
  flex: 1; /* flex: 1 1 0% */
  flex: 0 0 200px; /* fixed width */
}

/* Individual alignment */
.item {
  align-self: center;
  align-self: flex-end;
}

/* Order */
.item {
  order: 2; /* change visual order */
}
```

## CSS Grid Layout

### Grid Container

<!-- quick: grid-template-columns: repeat(3, 1fr); -->

| Task | Syntax |
| --- | --- |
| Enable grid | `.grid-container { display: grid; }` |
| Define columns and rows | `.grid-container { grid-template-columns: 1fr 2fr 1fr; grid-template-rows: 100px auto 50px; }` |
| Grid gaps | `.grid-container { gap: 20px; column-gap: 30px; row-gap: 10px; }` |
| Named grid areas | `.grid-container { grid-template-areas: 'header header header' 'sidebar main main' 'footer footer footer'; }` |

### Grid Items

| Task | Syntax |
| --- | --- |
| Position and size grid items. | `.item { grid-column: 1 / 3; }` |

```css
/* Grid positioning */
.grid-item {
  grid-column: 1 / 3; /* span columns 1-2 */
  grid-row: 2 / 4; /* span rows 2-3 */
}

/* Shorthand */
.grid-item {
  grid-area: 2 / 1 / 4 / 3; /* row-start / col-start / row-end / col-end */
}

/* Named areas */
.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}

/* Auto placement */
.grid-item {
  grid-column: span 2; /* span 2 columns */
  grid-row: span 3; /* span 3 rows */
}
```

## Positioning

### Position Property

| Task | Syntax |
| --- | --- |
| Static (default) | `.element { position: static; }` |
| Relative positioning | `.element { position: relative; top: 20px; left: 10px; }` |
| Absolute positioning | `.element { position: absolute; top: 0; right: 0; }` |
| Fixed positioning | `.navbar { position: fixed; top: 0; width: 100%; }` |
| Sticky positioning | `.sidebar { position: sticky; top: 20px; }` |

### Z-Index & Stacking

| Task | Syntax |
| --- | --- |
| Control the order in which elements layer on top of each other using z-index and stacking context. | `.overlay { position: fixed; z-index: 10; }` |

```css
/* Stacking order */
.modal {
  position: fixed;
  z-index: 1000;
}
.overlay {
  position: absolute;
  z-index: 999;
}

/* Creating stacking context */
.container {
  position: relative;
  z-index: 0;
}

/* Common z-index values */
.dropdown {
  z-index: 100;
}
.modal {
  z-index: 1000;
}
.tooltip {
  z-index: 10000;
}
```

## Responsive Design

### Media Queries

<!-- quick: @media (width < 640px) { .nav { display: none; } } -->

| Task | Syntax |
| --- | --- |
| Apply styles based on device characteristics. | `@media (max-width: 40rem) { main { padding: 1rem; } }` |

```css
/* Mobile first approach */
.container {
  width: 100%;
}

/* Tablet styles */
@media (min-width: 768px) {
  .container {
    width: 750px;
  }
}

/* Desktop styles */
@media (min-width: 1024px) {
  .container {
    width: 960px;
  }
}

/* Print styles */
@media print {
  body {
    font-size: 12pt;
  }
  .no-print {
    display: none;
  }
}

/* Orientation */
@media (orientation: landscape) {
  .sidebar {
    display: block;
  }
}
```

### Responsive Units

| Task | Syntax |
| --- | --- |
| CSS Grid responsive | `.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }` |
| Flexbox responsive | `.flex-container { display: flex; flex-wrap: wrap; }` |

```css
/* Viewport units */
.hero {
  height: 100vh;
} /* full viewport height */
.sidebar {
  width: 25vw;
} /* 25% of viewport width */

/* Relative units */
p {
  font-size: 1.2em;
} /* 1.2x parent font size */
h1 {
  font-size: 2rem;
} /* 2x root font size */

/* Percentage units */
.container {
  width: 80%;
}
.column {
  width: 50%;
}

/* CSS Grid responsive */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
}

/* Flexbox responsive */
.flex-container {
  display: flex;
  flex-wrap: wrap;
}
```

## Animations & Transitions

### CSS Transitions

| Task | Syntax |
| --- | --- |
| Smooth changes between property values. | `button { transition: color 150ms ease; }` |

```css
/* Basic transition */
.button {
  background-color: blue;
  transition: background-color 0.3s ease;
}
.button:hover {
  background-color: red;
}

/* Multiple properties */
.card {
  transform: scale(1);
  opacity: 1;
  transition: all 0.3s ease-in-out;
}
.card:hover {
  transform: scale(1.05);
  opacity: 0.8;
}

/* Individual transitions */
.element {
  transition-property: width, height;
  transition-duration: 0.5s, 1s;
  transition-timing-function: ease, linear;
}
```

### CSS Animations

| Task | Syntax |
| --- | --- |
| Create complex animations with keyframes. | `@keyframes fade { from { opacity: 0; } to { opacity: 1; } }` |

```css
/* Define keyframes */
@keyframes slideIn {
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(0);
  }
}

@keyframes pulse {
  0%,
  100% {
    transform: scale(1);
  }
  50% {
    transform: scale(1.1);
  }
}

/* Apply animations */
.slide-in {
  animation: slideIn 0.5s ease-out;
}
.pulse {
  animation: pulse 2s infinite;
}

/* Animation shorthand */
.spinner {
  animation: spin 1s linear infinite;
}
@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
```

## CSS Variables & Functions

### CSS Variables

<!-- quick: color: var(--ink, #222); -->

| Task | Syntax |
| --- | --- |
| Use variables | `.button { background-color: var(--primary-color); border-radius: var(--border-radius); }` |
| Fallback values | `.text { color: var(--text-color, #333); }` |
| Local variables | `.card { --card-padding: 20px; padding: var(--card-padding); }` |

```css
/* Define variables */
:root {
  --primary-color: #3498db;
  --secondary-color: #2ecc71;
  --font-size-large: 24px;
  --border-radius: 8px;
}

/* Use variables */
.button {
  background-color: var(--primary-color);
  border-radius: var(--border-radius);
}

/* Fallback values */
.text {
  color: var(--text-color, #333);
}

/* Local variables */
.card {
  --card-padding: 20px;
  padding: var(--card-padding);
}
```

### CSS Functions

| Task | Syntax |
| --- | --- |
| Calc function | `.container { width: calc(100% - 40px); height: calc(100vh - 60px); }` |
| Min/max functions | `.responsive { width: min(90%, 1200px); font-size: max(16px, 1.2vw); height: clamp(200px, 50vh, 400px); }` |
| Color functions | `.element { background-color: hsl(200, 50%, 50%); color: rgb(255, 87, 51); }` |

```css
/* Calc function */
.container {
  width: calc(100% - 40px);
  height: calc(100vh - 60px);
}

/* Min/max functions */
.responsive {
  width: min(90%, 1200px);
  font-size: max(16px, 1.2vw);
  height: clamp(200px, 50vh, 400px);
}

/* Color functions */
.element {
  background-color: hsl(200, 50%, 50%);
  color: rgb(255, 87, 51);
}

/* Transform functions */
.rotate {
  transform: rotate(45deg);
}
.scale {
  transform: scale(1.5);
}
.translate {
  transform: translate(20px, 30px);
}
```

## Best Practices & Organization

### CSS Organization

| Task | Syntax |
| --- | --- |
| Structure your CSS for maintainability. | `.card__title { font-weight: 600; }` |

```css
/* Use meaningful class names */
.hero-section {
}
.primary-button {
}
.navigation-menu {
}

/* BEM methodology */
.block {
}
.block__element {
}
.block--modifier {
}

/* Example */
.card {
}
.card__header {
}
.card__body {
}
.card--featured {
}

/* Group related styles */
/* ===== LAYOUT ===== */
.container {
}
.grid {
}

/* ===== COMPONENTS ===== */
.button {
}
.card {
}
```

### Performance & Optimization

| Task | Syntax |
| --- | --- |
| Bad | `.header .nav ul li a { }` |
| Good | `.nav-link { }` |
| Bad | `body div.container > p { }` |
| Good | `.content-text { }` |
| Group vendor prefixes | `.element { -webkit-border-radius: 5px; -moz-border-radius: 5px; border-radius: 5px; }` |

```css
/* Avoid deep nesting */
/* Bad */
.header .nav ul li a {
}

/* Good */
.nav-link {
}

/* Use efficient selectors */
/* Bad */
body div.container > p {
}

/* Good */
.content-text {
}

/* Minimize repaints */
/* Use transform instead of changing position */
.element {
  transform: translateX(100px);
  /* instead of left: 100px; */
}

/* Group vendor prefixes */
.element {
  -webkit-border-radius: 5px;
  -moz-border-radius: 5px;
  border-radius: 5px;
}
```

## CSS Debugging

### Browser DevTools

| Task | Syntax |
| --- | --- |
| Inspect and modify CSS in real-time. | `getComputedStyle(document.body).color` |

```css
/* Common debugging steps */
/* 1. Right-click → Inspect Element */
/* 2. Check Computed styles */
/* 3. Look for overridden properties */
/* 4. Test changes in real-time */
/* 5. Copy modified CSS back to your file */
```

### Common CSS Issues

| Task | Syntax |
| --- | --- |
| Clearing floats | `.clearfix::after { content: ''; display: table; clear: both; }` |
| Ensure positioned elements for z-index to work | `.element { position: relative; z-index: 1; }` |

```css
/* Box model issues */
* {
  box-sizing: border-box;
}

/* Clearing floats */
.clearfix::after {
  content: '';
  display: table;
  clear: both;
}

/* Z-index issues */
/* Ensure positioned elements for z-index to work */
.element {
  position: relative;
  z-index: 1;
}
```

### CSS Validation

| Task | Syntax |
| --- | --- |
| Ensure your CSS follows standards and best practices. | `npx stylelint "**/*.css"` |

```css
/* Use CSS validators */
/* W3C CSS Validator */
/* Browser compatibility tools */

/* Comment your code */
/* ===== HEADER STYLES ===== */
.header {
}

/* TODO: Add mobile styles */
/* FIXME: Fix IE compatibility */

/* Use consistent formatting */
.element {
  property: value;
  property: value;
}
```

## CSS Frameworks & Tools

### CSS Preprocessors

| Task | Syntax |
| --- | --- |
| Extend CSS with variables, nesting, and functions. | `$accent: teal;` |

```scss
/* SCSS/Sass example */
$primary-color: #3498db;
$border-radius: 8px;

.button {
  background-color: $primary-color;
  border-radius: $border-radius;

  &:hover {
    background-color: darken($primary-color, 10%);
  }
}
```

```less
/* Less example */
@primary-color: #3498db;

.button {
  background-color: @primary-color;

  &:hover {
    background-color: lighten(@primary-color, 10%);
  }
}
```

### CSS-in-JS & Modern Tools

| Task | Syntax |
| --- | --- |
| Modern approaches to styling in web applications. | `const styles = { color: 'teal' }` |

```css
/* PostCSS plugins */
/* Autoprefixer - adds vendor prefixes */
/* PurgeCSS - removes unused CSS */

/* CSS Modules */
.button {
  composes: base-button;
  background-color: blue;
}
```

```javascript
/* Utility-first CSS (Tailwind) */
;<div class="flex items-center justify-center p-4 bg-blue-500">
  <span class="text-white font-bold">Button</span>
</div>

/* CSS-in-JS (Styled Components) */
const Button = styled.button`
  background: ${(props) => (props.primary ? 'blue' : 'white')};
  padding: 1rem 2rem;
`
```

## Relevant Links

- [HTML Cheat Sheet](./html.md)
- [JavaScript Cheat Sheet](./javascript.md)
- [React Cheat Sheet](./react.md)
- [Web Development Cheat Sheet](./web-development.md)
