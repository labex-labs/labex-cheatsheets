---
reference: syntax
title: 'Шпаргалка по CSS | LabEx'
description: 'Изучите CSS3 с помощью этой исчерпывающей шпаргалки. Быстрый справочник по селекторам CSS, flexbox, grid, анимации, адаптивному дизайну и современным методам стилизации для веб-разработчиков.'
pdfUrl: '/cheatsheets/pdf/css-cheatsheet.pdf'
---

# CSS Шпаргалка

> [Изучайте CSS с практическими лабораториями](https://labex.io/ru/learn/css)
>
> Изучайте веб-стилизацию CSS с помощью практических лабораторий и сценариев из реального мира. LabEx предлагает комплексные курсы по CSS, охватывающие основные свойства, селекторы, методы макетирования, адаптивный дизайн и современные функции. Освойте эффективную веб-стилизацию и разработку макетов для современных рабочих процессов веб-разработки.

## Синтаксис CSS и Селекторы

### Базовый Синтаксис

| Действие | Синтаксис |
| --- | --- |
| Базовый синтаксис | `selector { property: value; property: value; }` |
| Пример | `p { color: red; font-size: 16px; }` |

### Селекторы Элементов

| Действие | Синтаксис |
| --- | --- |
| Выбрать все абзацы | `p { color: blue; }` |
| Выбрать все заголовки | `h1 { font-size: 2em; }` |
| Выбрать все ссылки | `a { text-decoration: none; }` |

### Селекторы Классов

| Действие | Синтаксис |
| --- | --- |
| Выбрать элементы с class="highlight" | `.highlight { background-color: yellow; }` |
| Выбрать абзацы с class="intro" | `p.intro { font-weight: bold; }` |
| Множественные классы | `.large.bold { font-size: 20px; font-weight: bold; }` |

:::quiz css-class-1
Как выбрать элемент с классом "highlight" в CSS?

- [ ] highlight { }
- [x] .highlight { }
- [ ] #highlight { }
- [ ] class="highlight" { }

Селекторы классов используют точку (`.`) в качестве префикса. `.highlight` выбирает все элементы с `class="highlight"`. Селекторы ID используют `#`, а селекторы элементов не используют префикс.
:::

### Селекторы ID

| Действие | Синтаксис |
| --- | --- |
| Нацеливание на элементы с определенным атрибутом id. | `#header { padding: 1rem; }` |

```css
/* Выбрать элемент с id="header" */
#header {
  background-color: #333;
}

/* ID должны быть уникальными на странице */
#navigation {
  position: fixed;
}
```

### Селекторы Атрибутов

| Действие | Синтаксис |
| --- | --- |
| Элементы с атрибутом title | `[title] { cursor: help; }` |
| Ссылки на внешние сайты | `a[href^='http'] { color: red; }` |
| Элементы ввода типа text | `input[type='text'] { border: 1px solid #ccc; }` |

### Псевдоклассы

| Действие | Синтаксис |
| --- | --- |
| Псевдоклассы применяют CSS на основе изменений состояния и взаимодействия с пользователем. | `a:hover { text-decoration: underline; }` |

```css
/* Состояния ссылок */
a:hover {
  color: red;
}
a:visited {
  color: purple;
}
a:active {
  color: orange;
}

/* Состояния форм */
input:focus {
  border-color: blue;
}
input:invalid {
  border-color: red;
}

/* Структурные псевдоклассы */
li:first-child {
  font-weight: bold;
}
li:nth-child(odd) {
  background-color: #f0f0f0;
}
```

## Модель Блока и Макет

### Содержимое: `width` / `height`

| Действие | Синтаксис |
| --- | --- |
| Установка размеров | `div { width: 300px; height: 200px; }` |
| Адаптивное изменение размера | `.container { width: 100%; max-width: 1200px; }` |
| Ограничения мин/макс | `.box { min-height: 100px; max-width: 500px; }` |

### Отступ (Padding): `padding`

<!-- quick: padding: 12px 16px; -->

| Действие | Синтаксис |
| --- | --- |
| Все стороны | `div { padding: 20px; }` |
| Отдельные стороны | `div { padding-top: 10px; padding-right: 15px; }` |
| Сокращенная запись: верх, право, низ, лево | `div { padding: 10px 15px 20px 5px; }` |

:::quiz css-padding-1
Что устанавливает `padding: 10px 20px`?

- [ ] 10px сверху/снизу, 20px слева/справа
- [ ] 10px со всех сторон
- [x] 10px сверху/снизу, 20px слева/справа
- [ ] 10px сверху, 20px снизу

Когда указаны два значения, первое применяется к верху и низу, а второе — к левой и правой сторонам. Таким образом, `padding: 10px 20px` означает 10px вертикального отступа и 20px горизонтального отступа.
:::

### Граница (Border): `border`

| Действие | Синтаксис |
| --- | --- |
| Сокращенная запись границы | `div { border: 2px solid #333; }` |
| Отдельные свойства | `div { border-width: 1px; border-style: dashed; border-color: red; }` |
| Отдельные стороны | `div { border-bottom: 3px solid blue; }` |

### Внешний отступ (Margin): `margin`

<!-- quick: margin-inline: auto; -->

| Действие | Синтаксис |
| --- | --- |
| Все стороны | `div { margin: 20px; }` |
| Центрирование по горизонтали | `div { margin: 0 auto; }` |
| Отдельные стороны | `div { margin-top: 30px; margin-bottom: 10px; }` |
| Отрицательные отступы | `div { margin-left: -20px; }` |

:::quiz css-margin-1
Что делает `margin: 0 auto`?

- [ ] Удаляет все отступы
- [ ] Добавляет одинаковые отступы со всех сторон
- [x] Центрирует блочный элемент по горизонтали
- [ ] Центрирует блочный элемент по вертикали

`margin: 0 auto` устанавливает верхний и нижний отступы равными 0, а левый/правый отступы — auto, что центрирует блочный элемент по горизонтали внутри его контейнера.
:::

## Текст и Типографика

### Свойства Шрифта

| Действие | Синтаксис |
| --- | --- |
| Управление семейством шрифтов, размером, начертанием и стилем. | `body { font: 1rem/1.5 system-ui, sans-serif; }` |

```css
/* Семейство шрифтов */
body {
  font-family: Arial, sans-serif;
}

/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;700&display=swap');
body {
  font-family: 'Roboto', sans-serif;
}

/* Размер шрифта */
h1 {
  font-size: 2rem;
}
p {
  font-size: 16px;
}

/* Насыщенность шрифта (вес) */
h2 {
  font-weight: bold;
}
span {
  font-weight: 300;
}
```

### Выравнивание Текста

| Действие | Синтаксис |
| --- | --- |
| Управление позиционированием и интервалами текста. | `p { text-align: center; }` |

```css
/* Горизонтальное выравнивание */
h1 {
  text-align: center;
}
p {
  text-align: justify;
}

/* Высота строки */
p {
  line-height: 1.6;
}

/* Интервал между буквами и словами */
h1 {
  letter-spacing: 2px;
}
p {
  word-spacing: 4px;
}
```

### Стилизация Текста

| Действие | Синтаксис |
| --- | --- |
| Добавление декораций и преобразований к тексту. | `em { text-decoration: underline; }` |

```css
/* Декорация текста */
a {
  text-decoration: underline;
}
.strike {
  text-decoration: line-through;
}

/* Преобразование текста */
.uppercase {
  text-transform: uppercase;
}
.capitalize {
  text-transform: capitalize;
}

/* Тень текста */
h1 {
  text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.5);
}
```

### Цвета

| Действие | Синтаксис |
| --- | --- |
| CSS предоставляет несколько различных способов указания цветов для различных потребностей стилизации. | `.box { color: #285c40; background: white; }` |

```css
/* Форматы цветов */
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

/* Цвета HSL */
header {
background-color: hsl(200, 100%, 50%);
}

/* Переменные CSS для цветов */
:root {
--primary-color: #3498db;
}
.button {
background-color: var(--primary-color);
}

```

:::quiz css-colors-1
Какой формат цвета CSS наиболее часто используется для веб-дизайна?

- [ ] Только RGB
- [ ] Только именованные цвета
- [ ] Только HSL
- [x] Шестнадцатеричные коды (#RRGGBB) очень распространены, наряду с именованными цветами и RGB

Шестнадцатеричные коды цветов (#RRGGBB) широко используются, поскольку они лаконичны и их легко скопировать из инструментов дизайна. Именованные цвета и RGB/rgba также распространены. Выбор зависит от конкретного случая использования и предпочтений.
:::

## Макет Flexbox

### Свойства Контейнера Flex

<!-- quick: display: flex; gap: 1rem; -->

| Действие | Синтаксис |
| --- | --- |
| Свойства, применяемые к родительскому контейнеру. | `.row { display: flex; justify-content: space-between; }` |

```css
/* Включить flexbox */
.container {
  display: flex;
}

/* Направление flex */
.container {
  flex-direction: row; /* по умолчанию */
  flex-direction: column;
  flex-direction: row-reverse;
}

/* Выравнивание содержимого (главная ось) */
.container {
  justify-content: flex-start; /* по умолчанию */
  justify-content: center;
  justify-content: space-between;
  justify-content: space-around;
}

/* Выравнивание элементов (поперечная ось) */
.container {
  align-items: stretch; /* по умолчанию */
  align-items: center;
  align-items: flex-start;
}
```

### Свойства Элементов Flex

| Действие | Синтаксис |
| --- | --- |
| Свойства, применяемые к дочерним элементам. | `.item { flex: 1 1 auto; }` |

```css
/* Рост/сжатие flex */
.item {
  flex-grow: 1; /* расти, чтобы заполнить пространство */
  flex-shrink: 1; /* сжиматься при необходимости */
  flex-basis: auto; /* начальный размер */
}

/* Сокращенная запись */
.item {
  flex: 1; /* flex: 1 1 0% */
  flex: 0 0 200px; /* фиксированная ширина */
}

/* Индивидуальное выравнивание */
.item {
  align-self: center;
  align-self: flex-end;
}

/* Порядок */
.item {
  order: 2; /* изменить визуальный порядок */
}
```

## Макет CSS Grid

### Контейнер Сетки

<!-- quick: grid-template-columns: repeat(3, 1fr); -->

| Действие | Синтаксис |
| --- | --- |
| Включить сетку | `.grid-container { display: grid; }` |
| Определить столбцы и строки | `.grid-container { grid-template-columns: 1fr 2fr 1fr; grid-template-rows: 100px auto 50px; }` |
| Промежутки сетки | `.grid-container { gap: 20px; column-gap: 30px; row-gap: 10px; }` |
| Именованные области сетки | `.grid-container { grid-template-areas: 'header header header' 'sidebar main main' 'footer footer footer'; }` |

### Элементы Сетки

| Действие | Синтаксис |
| --- | --- |
| Позиционирование и изменение размера элементов сетки. | `.item { grid-column: 1 / 3; }` |

```css
/* Позиционирование сетки */
.grid-item {
  grid-column: 1 / 3; /* охватывает столбцы 1-2 */
  grid-row: 2 / 4; /* охватывает строки 2-3 */
}

/* Сокращенная запись */
.grid-item {
  grid-area: 2 / 1 / 4 / 3; /* row-start / col-start / row-end / col-end */
}

/* Именованные области */
.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}

/* Автоматическое размещение */
.grid-item {
  grid-column: span 2; /* охватывает 2 столбца */
  grid-row: span 3; /* охватывает 3 строки */
}
```

## Позиционирование

### Свойство Position

| Действие | Синтаксис |
| --- | --- |
| Static (по умолчанию) | `.element { position: static; }` |
| Относительное позиционирование | `.element { position: relative; top: 20px; left: 10px; }` |
| Абсолютное позиционирование | `.element { position: absolute; top: 0; right: 0; }` |
| Фиксированное позиционирование | `.navbar { position: fixed; top: 0; width: 100%; }` |
| Липкое позиционирование | `.sidebar { position: sticky; top: 20px; }` |

### Z-Index и Стек

| Действие | Синтаксис |
| --- | --- |
| Управление порядком наложения элементов друг на друга с помощью z-index и контекста стекирования. | `.overlay { position: fixed; z-index: 10; }` |

```css
/* Порядок наложения */
.modal {
  position: fixed;
  z-index: 1000;
}
.overlay {
  position: absolute;
  z-index: 999;
}

/* Создание контекста стекирования */
.container {
  position: relative;
  z-index: 0;
}

/* Общие значения z-index */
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

## Адаптивный Дизайн

### Медиа-запросы

<!-- quick: @media (width < 640px) { .nav { display: none; } } -->

| Действие | Синтаксис |
| --- | --- |
| Применение стилей на основе характеристик устройства. | `@media (max-width: 40rem) { main { padding: 1rem; } }` |

```css
/* Подход Mobile first */
.container {
  width: 100%;
}

/* Стили для планшетов */
@media (min-width: 768px) {
  .container {
    width: 750px;
  }
}

/* Стили для настольных ПК */
@media (min-width: 1024px) {
  .container {
    width: 960px;
  }
}

/* Стили для печати */
@media print {
  body {
    font-size: 12pt;
  }
  .no-print {
    display: none;
  }
}

/* Ориентация */
@media (orientation: landscape) {
  .sidebar {
    display: block;
  }
}
```

### Адаптивные Единицы

| Действие | Синтаксис |
| --- | --- |
| Адаптивная сетка CSS | `.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }` |
| Адаптивный Flexbox | `.flex-container { display: flex; flex-wrap: wrap; }` |

```css
/* Единицы области просмотра (Viewport) */
.hero {
  height: 100vh;
} /* полная высота области просмотра */
.sidebar {
  width: 25vw;
} /* 25% ширины области просмотра */

/* Относительные единицы */
p {
  font-size: 1.2em;
} /* 1.2x размер шрифта родителя */
h1 {
  font-size: 2rem;
} /* 2x размер шрифта корня */

/* Процентные единицы */
.container {
  width: 80%;
}
.column {
  width: 50%;
}

/* Адаптивная сетка CSS */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
}

/* Адаптивный Flexbox */
.flex-container {
  display: flex;
  flex-wrap: wrap;
}
```

## Анимации и Переходы

### CSS Переходы

| Действие | Синтаксис |
| --- | --- |
| Плавные изменения между значениями свойств. | `button { transition: color 150ms ease; }` |

```css
/* Базовый переход */
.button {
  background-color: blue;
  transition: background-color 0.3s ease;
}
.button:hover {
  background-color: red;
}

/* Несколько свойств */
.card {
  transform: scale(1);
  opacity: 1;
  transition: all 0.3s ease-in-out;
}
.card:hover {
  transform: scale(1.05);
  opacity: 0.8;
}

/* Индивидуальные переходы */
.element {
  transition-property: width, height;
  transition-duration: 0.5s, 1s;
  transition-timing-function: ease, linear;
}
```

### CSS Анимации

| Действие | Синтаксис |
| --- | --- |
| Создание сложных анимаций с помощью ключевых кадров. | `@keyframes fade { from { opacity: 0; } to { opacity: 1; } }` |

```css
/* Определение ключевых кадров */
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

/* Применение анимаций */
.slide-in {
  animation: slideIn 0.5s ease-out;
}
.pulse {
  animation: pulse 2s infinite;
}

/* Сокращенная запись анимации */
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

## Переменные CSS и Функции

### Переменные CSS

<!-- quick: color: var(--ink, #222); -->

| Действие | Синтаксис |
| --- | --- |
| Использование переменных | `.button { background-color: var(--primary-color); border-radius: var(--border-radius); }` |
| Значения по умолчанию (Fallback) | `.text { color: var(--text-color, #333); }` |
| Локальные переменные | `.card { --card-padding: 20px; padding: var(--card-padding); }` |

```css
/* Определение переменных */
:root {
  --primary-color: #3498db;
  --secondary-color: #2ecc71;
  --font-size-large: 24px;
  --border-radius: 8px;
}

/* Использование переменных */
.button {
  background-color: var(--primary-color);
  border-radius: var(--border-radius);
}

/* Значения по умолчанию (Fallback) */
.text {
  color: var(--text-color, #333);
}

/* Локальные переменные */
.card {
  --card-padding: 20px;
  padding: var(--card-padding);
}
```

### Функции CSS

| Действие | Синтаксис |
| --- | --- |
| Функция Calc | `.container { width: calc(100% - 40px); height: calc(100vh - 60px); }` |
| Функции Min/Max | `.responsive { width: min(90%, 1200px); font-size: max(16px, 1.2vw); height: clamp(200px, 50vh, 400px); }` |
| Цветовые функции | `.element { background-color: hsl(200, 50%, 50%); color: rgb(255, 87, 51); }` |

```css
/* Функция Calc */
.container {
  width: calc(100% - 40px);
  height: calc(100vh - 60px);
}

/* Функции Min/Max */
.responsive {
  width: min(90%, 1200px);
  font-size: max(16px, 1.2vw);
  height: clamp(200px, 50vh, 400px);
}

/* Цветовые функции */
.element {
  background-color: hsl(200, 50%, 50%);
  color: rgb(255, 87, 51);
}

/* Функции Transform */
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

## Лучшие Практики и Организация

### Организация CSS

| Действие | Синтаксис |
| --- | --- |
| Структурирование вашего CSS для удобства сопровождения. | `.card__title { font-weight: 600; }` |

```css
/* Использование осмысленных имен классов */
.hero-section {
}
.primary-button {
}
.navigation-menu {
}

/* Методология BEM */
.block {
}
.block__element {
}
.block--modifier {
}

/* Пример */
.card {
}
.card__header {
}
.card__body {
}
.card--featured {
}

/* Группировка связанных стилей */
/* ===== МАКЕТ ===== */
.container {
}
.grid {
}

/* ===== КОМПОНЕНТЫ ===== */
.button {
}
.card {
}
```

### Производительность и Оптимизация

| Действие | Синтаксис |
| --- | --- |
| Плохо | `.header .nav ul li a { }` |
| Хорошо | `.nav-link { }` |
| Плохо | `body div.container > p { }` |
| Хорошо | `.content-text { }` |
| Группировка префиксов вендоров | `.element { -webkit-border-radius: 5px; -moz-border-radius: 5px; border-radius: 5px; }` |

```css
/* Избегайте глубокой вложенности */
/* Плохо */
.header .nav ul li a {
}

/* Хорошо */
.nav-link {
}

/* Используйте эффективные селекторы */
/* Плохо */
body div.container > p {
}

/* Хорошо */
.content-text {
}

/* Минимизация перерисовок */
/* Используйте transform вместо изменения position */
.element {
  transform: translateX(100px);
  /* вместо left: 100px; */
}

/* Группировка префиксов вендоров */
.element {
  -webkit-border-radius: 5px;
  -moz-border-radius: 5px;
  border-radius: 5px;
}
```

## Отладка CSS

### Инструменты Разработчика Браузера

| Действие | Синтаксис |
| --- | --- |
| Просмотр и изменение CSS в реальном времени. | `getComputedStyle(document.body).color` |

```css
/* Общие шаги отладки */
/* 1. Щелкните правой кнопкой мыши → Проверить элемент (Inspect Element) */
/* 2. Проверьте вычисленные стили (Computed styles) */
/* 3. Ищите переопределенные свойства */
/* 4. Тестируйте изменения в реальном времени */
/* 5. Скопируйте измененный CSS обратно в ваш файл */
```

### Распространенные Проблемы CSS

| Действие | Синтаксис |
| --- | --- |
| Очистка float | `.clearfix::after { content: ''; display: table; clear: both; }` |
| Убедитесь, что элементы позиционированы для работы z-index | `.element { position: relative; z-index: 1; }` |

```css
/* Проблемы модели блока */
* {
  box-sizing: border-box;
}

/* Очистка float */
.clearfix::after {
  content: '';
  display: table;
  clear: both;
}

/* Проблемы z-index */
/* Убедитесь, что элементы позиционированы для работы z-index */
.element {
  position: relative;
  z-index: 1;
}
```

### Валидация CSS

| Действие | Синтаксис |
| --- | --- |
| Убедитесь, что ваш CSS соответствует стандартам и лучшим практикам. | `npx stylelint "**/*.css"` |

```css
/* Используйте валидаторы CSS */
/* Валидатор CSS W3C */
/* Инструменты совместимости с браузерами */

/* Комментируйте свой код */
/* ===== СТИЛИ ЗАГОЛОВКА ===== */
.header {
}

/* TODO: Добавить мобильные стили */
/* FIXME: Исправить совместимость с IE */

/* Используйте согласованное форматирование */
.element {
  property: value;
  property: value;
}
```

## Фреймворки и Инструменты CSS

### Препроцессоры CSS

| Действие | Синтаксис |
| --- | --- |
| Расширение CSS переменными, вложенностью и функциями. | `$accent: teal;` |

```scss
/* Пример SCSS/Sass */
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
/* Пример Less */
@primary-color: #3498db;

.button {
  background-color: @primary-color;

  &:hover {
    background-color: lighten(@primary-color, 10%);
  }
}
```

### CSS-in-JS и Современные Инструменты

| Действие | Синтаксис |
| --- | --- |
| Современные подходы к стилизации в веб-приложениях. | `const styles = { color: 'teal' }` |

```css
/* Плагины PostCSS */
/* Autoprefixer - добавляет префиксы вендоров */
/* PurgeCSS - удаляет неиспользуемый CSS */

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

## Связанные Ссылки

- [HTML Шпаргалка](./html.md)
- [JavaScript Шпаргалка](./javascript.md)
- [React Шпаргалка](./react.md)
- [Шпаргалка по Веб-Разработке](./web-development.md)
