---
reference: syntax
title: 'Folha de Referência CSS | LabEx'
description: 'Aprenda CSS3 com esta folha de referência abrangente. Referência rápida para seletores CSS, flexbox, grid, animações, design responsivo e técnicas modernas de estilização para desenvolvedores web.'
pdfUrl: '/cheatsheets/pdf/css-cheatsheet.pdf'
---

# Folha de Dicas de CSS

> [Aprenda CSS com Laboratórios Práticos](https://labex.io/pt/learn/css)
>
> Aprenda estilização web com CSS através de laboratórios práticos e cenários do mundo real. O LabEx oferece cursos abrangentes de CSS cobrindo propriedades essenciais, seletores, técnicas de layout, design responsivo e recursos modernos. Domine a estilização web eficiente e o design de layout para fluxos de trabalho de desenvolvimento web modernos.

## Sintaxe CSS e Seletores

### Sintaxe Básica

| Ação | Sintaxe |
| --- | --- |
| Sintaxe básica | `selector { property: value; property: value; }` |
| Exemplo | `p { color: red; font-size: 16px; }` |

### Seletores de Elementos

| Ação | Sintaxe |
| --- | --- |
| Selecionar todos os parágrafos | `p { color: blue; }` |
| Selecionar todos os cabeçalhos | `h1 { font-size: 2em; }` |
| Selecionar todos os links | `a { text-decoration: none; }` |

### Seletores de Classe

| Ação | Sintaxe |
| --- | --- |
| Selecionar elementos com class="highlight" | `.highlight { background-color: yellow; }` |
| Selecionar parágrafos com class="intro" | `p.intro { font-weight: bold; }` |
| Múltiplas classes | `.large.bold { font-size: 20px; font-weight: bold; }` |

:::quiz css-class-1
Como você seleciona um elemento com class="highlight" em CSS?

- [ ] highlight { }
- [x] .highlight { }
- [ ] #highlight { }
- [ ] class="highlight" { }

Seletores de classe usam um ponto (`.`) como prefixo. `.highlight` seleciona todos os elementos com `class="highlight"`. Seletores de ID usam `#`, e seletores de elemento não usam prefixo.
:::

### Seletores de ID

| Ação | Sintaxe |
| --- | --- |
| Visam elementos com atributos de ID específicos. | `#header { padding: 1rem; }` |

```css
/* Selecionar elemento com id="header" */
#header {
  background-color: #333;
}

/* IDs devem ser únicos por página */
#navigation {
  position: fixed;
}
```

### Seletores de Atributo

| Ação | Sintaxe |
| --- | --- |
| Elementos com atributo title | `[title] { cursor: help; }` |
| Links para sites externos | `a[href^='http'] { color: red; }` |
| Elementos de input do tipo text | `input[type='text'] { border: 1px solid #ccc; }` |

### Pseudo-classes

| Ação | Sintaxe |
| --- | --- |
| Pseudo-classes aplicam CSS com base em mudanças de estado e interações do usuário. | `a:hover { text-decoration: underline; }` |

```css
/* Estados de link */
a:hover {
  color: red;
}
a:visited {
  color: purple;
}
a:active {
  color: orange;
}

/* Estados de formulário */
input:focus {
  border-color: blue;
}
input:invalid {
  border-color: red;
}

/* Pseudo-classes estruturais */
li:first-child {
  font-weight: bold;
}
li:nth-child(odd) {
  background-color: #f0f0f0;
}
```

## Modelo de Caixa e Layout

### Conteúdo: `width` / `height`

| Ação | Sintaxe |
| --- | --- |
| Definir dimensões | `div { width: 300px; height: 200px; }` |
| Dimensionamento responsivo | `.container { width: 100%; max-width: 1200px; }` |
| Restrições Mínimas/Máximas | `.box { min-height: 100px; max-width: 500px; }` |

### Preenchimento (Padding): `padding`

<!-- quick: padding: 12px 16px; -->

| Ação | Sintaxe |
| --- | --- |
| Todos os lados | `div { padding: 20px; }` |
| Lados individuais | `div { padding-top: 10px; padding-right: 15px; }` |
| Abreviação: topo direita inferior esquerda | `div { padding: 10px 15px 20px 5px; }` |

:::quiz css-padding-1
O que `padding: 10px 20px` define?

- [ ] 10px topo/inferior, 20px esquerda/direita
- [ ] 10px em todos os lados
- [x] 10px topo/inferior, 20px esquerda/direita
- [ ] 10px topo, 20px inferior

Quando dois valores são fornecidos, o primeiro aplica-se ao topo e inferior, e o segundo aplica-se à esquerda e direita. Portanto, `padding: 10px 20px` significa preenchimento vertical de 10px e preenchimento horizontal de 20px.
:::

### Borda (Border): `border`

| Ação | Sintaxe |
| --- | --- |
| Abreviação de borda | `div { border: 2px solid #333; }` |
| Propriedades individuais | `div { border-width: 1px; border-style: dashed; border-color: red; }` |
| Lados individuais | `div { border-bottom: 3px solid blue; }` |

### Margem (Margin): `margin`

<!-- quick: margin-inline: auto; -->

| Ação | Sintaxe |
| --- | --- |
| Todos os lados | `div { margin: 20px; }` |
| Centralizar horizontalmente | `div { margin: 0 auto; }` |
| Lados individuais | `div { margin-top: 30px; margin-bottom: 10px; }` |
| Margens negativas | `div { margin-left: -20px; }` |

:::quiz css-margin-1
O que `margin: 0 auto` faz?

- [ ] Remove todas as margens
- [ ] Adiciona margens iguais em todos os lados
- [x] Centraliza um elemento de bloco horizontalmente
- [ ] Centraliza um elemento de bloco verticalmente

`margin: 0 auto` define as margens superior e inferior como 0 e as margens esquerda/direita como auto, o que centraliza um elemento de bloco horizontalmente dentro de seu contêiner.
:::

## Texto e Tipografia

### Propriedades de Fonte

| Ação | Sintaxe |
| --- | --- |
| Controlam a família da fonte, tamanho, peso e estilo. | `body { font: 1rem/1.5 system-ui, sans-serif; }` |

```css
/* Família da fonte */
body {
  font-family: Arial, sans-serif;
}

/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;700&display=swap');
body {
  font-family: 'Roboto', sans-serif;
}

/* Tamanho da fonte */
h1 {
  font-size: 2rem;
}
p {
  font-size: 16px;
}

/* Peso da fonte */
h2 {
  font-weight: bold;
}
span {
  font-weight: 300;
}
```

### Alinhamento de Texto

| Ação | Sintaxe |
| --- | --- |
| Controla o posicionamento e espaçamento do texto. | `p { text-align: center; }` |

```css
/* Alinhamento horizontal */
h1 {
  text-align: center;
}
p {
  text-align: justify;
}

/* Altura da linha */
p {
  line-height: 1.6;
}

/* Espaçamento entre letras e palavras */
h1 {
  letter-spacing: 2px;
}
p {
  word-spacing: 4px;
}
```

### Estilização de Texto

| Ação | Sintaxe |
| --- | --- |
| Adiciona decorações e transformações ao texto. | `em { text-decoration: underline; }` |

```css
/* Decoração de texto */
a {
  text-decoration: underline;
}
.strike {
  text-decoration: line-through;
}

/* Transformação de texto */
.uppercase {
  text-transform: uppercase;
}
.capitalize {
  text-transform: capitalize;
}

/* Sombra de texto */
h1 {
  text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.5);
}
```

### Cores

| Ação | Sintaxe |
| --- | --- |
| CSS fornece várias maneiras diferentes de especificar cores para diversas necessidades de estilização. | `.box { color: #285c40; background: white; }` |

```css
/* Formatos de cor */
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

/* Cores HSL */
header {
background-color: hsl(200, 100%, 50%);
}

/* Variáveis CSS para cores */
:root {
--primary-color: #3498db;
}
.button {
background-color: var(--primary-color);
}

```

:::quiz css-colors-1
Qual formato de cor CSS é mais comumente usado para design web?

- [ ] Apenas RGB
- [ ] Apenas cores nomeadas
- [ ] Apenas HSL
- [x] Códigos Hexadecimais (#RRGGBB) são muito comuns, juntamente com cores nomeadas e RGB

Os códigos de cor Hexadecimais (#RRGGBB) são amplamente utilizados porque são concisos e fáceis de copiar de ferramentas de design. Cores nomeadas e RGB/rgba também são comuns. A escolha depende do caso de uso específico e da preferência.
:::

## Layout Flexbox

### Propriedades do Contêiner Flex

<!-- quick: display: flex; gap: 1rem; -->

| Ação | Sintaxe |
| --- | --- |
| Propriedades aplicadas ao contêiner pai. | `.row { display: flex; justify-content: space-between; }` |

```css
/* Habilitar flexbox */
.container {
  display: flex;
}

/* Direção flexível */
.container {
  flex-direction: row; /* padrão */
  flex-direction: column;
  flex-direction: row-reverse;
}

/* Justificar conteúdo (eixo principal) */
.container {
  justify-content: flex-start; /* padrão */
  justify-content: center;
  justify-content: space-between;
  justify-content: space-around;
}

/* Alinhar itens (eixo cruzado) */
.container {
  align-items: stretch; /* padrão */
  align-items: center;
  align-items: flex-start;
}
```

### Propriedades do Item Flex

| Ação | Sintaxe |
| --- | --- |
| Propriedades aplicadas aos elementos filhos. | `.item { flex: 1 1 auto; }` |

```css
/* Crescimento/Encolhimento flexível */
.item {
  flex-grow: 1; /* crescer para preencher o espaço */
  flex-shrink: 1; /* encolher se necessário */
  flex-basis: auto; /* tamanho inicial */
}

/* Abreviação */
.item {
  flex: 1; /* flex: 1 1 0% */
  flex: 0 0 200px; /* largura fixa */
}

/* Alinhamento individual */
.item {
  align-self: center;
  align-self: flex-end;
}

/* Ordem */
.item {
  order: 2; /* alterar ordem visual */
}
```

## Layout CSS Grid

### Contêiner Grid

<!-- quick: grid-template-columns: repeat(3, 1fr); -->

| Ação | Sintaxe |
| --- | --- |
| Habilitar grid | `.grid-container { display: grid; }` |
| Definir colunas e linhas | `.grid-container { grid-template-columns: 1fr 2fr 1fr; grid-template-rows: 100px auto 50px; }` |
| Espaços da grade (gaps) | `.grid-container { gap: 20px; column-gap: 30px; row-gap: 10px; }` |
| Áreas de grade nomeadas | `.grid-container { grid-template-areas: 'header header header' 'sidebar main main' 'footer footer footer'; }` |

### Itens da Grade

| Ação | Sintaxe |
| --- | --- |
| Posicionar e dimensionar itens da grade. | `.item { grid-column: 1 / 3; }` |

```css
/* Posicionamento da grade */
.grid-item {
  grid-column: 1 / 3; /* abranger colunas 1-2 */
  grid-row: 2 / 4; /* abranger linhas 2-3 */
}

/* Abreviação */
.grid-item {
  grid-area: 2 / 1 / 4 / 3; /* linha-início / coluna-início / linha-fim / coluna-fim */
}

/* Áreas nomeadas */
.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}

/* Colocação automática */
.grid-item {
  grid-column: span 2; /* abranger 2 colunas */
  grid-row: span 3; /* abranger 3 linhas */
}
```

## Posicionamento

### Propriedade Position

| Ação | Sintaxe |
| --- | --- |
| Estático (padrão) | `.element { position: static; }` |
| Posicionamento relativo | `.element { position: relative; top: 20px; left: 10px; }` |
| Posicionamento absoluto | `.element { position: absolute; top: 0; right: 0; }` |
| Posicionamento fixo | `.navbar { position: fixed; top: 0; width: 100%; }` |
| Posicionamento pegajoso (sticky) | `.sidebar { position: sticky; top: 20px; }` |

### Z-Index e Empilhamento

| Ação | Sintaxe |
| --- | --- |
| Controla a ordem em que os elementos se sobrepõem usando z-index e contexto de empilhamento. | `.overlay { position: fixed; z-index: 10; }` |

```css
/* Ordem de empilhamento */
.modal {
  position: fixed;
  z-index: 1000;
}
.overlay {
  position: absolute;
  z-index: 999;
}

/* Criando contexto de empilhamento */
.container {
  position: relative;
  z-index: 0;
}

/* Valores comuns de z-index */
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

## Design Responsivo

### Media Queries

<!-- quick: @media (width < 640px) { .nav { display: none; } } -->

| Ação | Sintaxe |
| --- | --- |
| Aplicam estilos com base nas características do dispositivo. | `@media (max-width: 40rem) { main { padding: 1rem; } }` |

```css
/* Abordagem mobile first */
.container {
  width: 100%;
}

/* Estilos para Tablet */
@media (min-width: 768px) {
  .container {
    width: 750px;
  }
}

/* Estilos para Desktop */
@media (min-width: 1024px) {
  .container {
    width: 960px;
  }
}

/* Estilos de impressão */
@media print {
  body {
    font-size: 12pt;
  }
  .no-print {
    display: none;
  }
}

/* Orientação */
@media (orientation: landscape) {
  .sidebar {
    display: block;
  }
}
```

### Unidades Responsivas

| Ação | Sintaxe |
| --- | --- |
| Grid CSS responsivo | `.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }` |
| Flexbox responsivo | `.flex-container { display: flex; flex-wrap: wrap; }` |

```css
/* Unidades de Viewport */
.hero {
  height: 100vh;
} /* altura total da viewport */
.sidebar {
  width: 25vw;
} /* 25% da largura da viewport */

/* Unidades Relativas */
p {
  font-size: 1.2em;
} /* 1.2x o tamanho da fonte do pai */
h1 {
  font-size: 2rem;
} /* 2x o tamanho da fonte raiz */

/* Unidades de Porcentagem */
.container {
  width: 80%;
}
.column {
  width: 50%;
}

/* Grid CSS responsivo */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
}

/* Flexbox responsivo */
.flex-container {
  display: flex;
  flex-wrap: wrap;
}
```

## Animações e Transições

### Transições CSS

| Ação | Sintaxe |
| --- | --- |
| Mudanças suaves entre valores de propriedade. | `button { transition: color 150ms ease; }` |

```css
/* Transição básica */
.button {
  background-color: blue;
  transition: background-color 0.3s ease;
}
.button:hover {
  background-color: red;
}

/* Múltiplas propriedades */
.card {
  transform: scale(1);
  opacity: 1;
  transition: all 0.3s ease-in-out;
}
.card:hover {
  transform: scale(1.05);
  opacity: 0.8;
}

/* Transições individuais */
.element {
  transition-property: width, height;
  transition-duration: 0.5s, 1s;
  transition-timing-function: ease, linear;
}
```

### Animações CSS

| Ação | Sintaxe |
| --- | --- |
| Criam animações complexas com keyframes. | `@keyframes fade { from { opacity: 0; } to { opacity: 1; } }` |

```css
/* Definir keyframes */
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

/* Aplicar animações */
.slide-in {
  animation: slideIn 0.5s ease-out;
}
.pulse {
  animation: pulse 2s infinite;
}

/* Abreviação de animação */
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

## Variáveis e Funções CSS

### Variáveis CSS

<!-- quick: color: var(--ink, #222); -->

| Ação | Sintaxe |
| --- | --- |
| Usar variáveis | `.button { background-color: var(--primary-color); border-radius: var(--border-radius); }` |
| Valores de fallback | `.text { color: var(--text-color, #333); }` |
| Variáveis locais | `.card { --card-padding: 20px; padding: var(--card-padding); }` |

```css
/* Definir variáveis */
:root {
  --primary-color: #3498db;
  --secondary-color: #2ecc71;
  --font-size-large: 24px;
  --border-radius: 8px;
}

/* Usar variáveis */
.button {
  background-color: var(--primary-color);
  border-radius: var(--border-radius);
}

/* Valores de fallback */
.text {
  color: var(--text-color, #333);
}

/* Variáveis locais */
.card {
  --card-padding: 20px;
  padding: var(--card-padding);
}
```

### Funções CSS

| Ação | Sintaxe |
| --- | --- |
| Função Calc | `.container { width: calc(100% - 40px); height: calc(100vh - 60px); }` |
| Funções Min/Max | `.responsive { width: min(90%, 1200px); font-size: max(16px, 1.2vw); height: clamp(200px, 50vh, 400px); }` |
| Funções de Cor | `.element { background-color: hsl(200, 50%, 50%); color: rgb(255, 87, 51); }` |

```css
/* Função Calc */
.container {
  width: calc(100% - 40px);
  height: calc(100vh - 60px);
}

/* Funções Min/Max */
.responsive {
  width: min(90%, 1200px);
  font-size: max(16px, 1.2vw);
  height: clamp(200px, 50vh, 400px);
}

/* Funções de Cor */
.element {
  background-color: hsl(200, 50%, 50%);
  color: rgb(255, 87, 51);
}

/* Funções de Transformação */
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

## Melhores Práticas e Organização

### Organização CSS

| Ação | Sintaxe |
| --- | --- |
| Estruturar seu CSS para manutenção. | `.card__title { font-weight: 600; }` |

```css
/* Usar nomes de classe significativos */
.hero-section {
}
.primary-button {
}
.navigation-menu {
}

/* Metodologia BEM */
.block {
}
.block__element {
}
.block--modifier {
}

/* Exemplo */
.card {
}
.card__header {
}
.card__body {
}
.card--featured {
}

/* Agrupar estilos relacionados */
/* ===== LAYOUT ===== */
.container {
}
.grid {
}

/* ===== COMPONENTES ===== */
.button {
}
.card {
}
```

### Desempenho e Otimização

| Ação | Sintaxe |
| --- | --- |
| Ruim | `.header .nav ul li a { }` |
| Bom | `.nav-link { }` |
| Ruim | `body div.container > p { }` |
| Bom | `.content-text { }` |
| Agrupar prefixos de fornecedor | `.element { -webkit-border-radius: 5px; -moz-border-radius: 5px; border-radius: 5px; }` |

```css
/* Evitar aninhamento profundo */
/* Ruim */
.header .nav ul li a {
}

/* Bom */
.nav-link {
}

/* Usar seletores eficientes */
/* Ruim */
body div.container > p {
}

/* Bom */
.content-text {
}

/* Minimizar repaints */
/* Usar transform em vez de mudar position */
.element {
  transform: translateX(100px);
  /* em vez de left: 100px; */
}

/* Agrupar prefixos de fornecedor */
.element {
  -webkit-border-radius: 5px;
  -moz-border-radius: 5px;
  border-radius: 5px;
}
```

## Depuração CSS

### Ferramentas de Desenvolvedor do Navegador

| Ação | Sintaxe |
| --- | --- |
| Inspecionar e modificar CSS em tempo real. | `getComputedStyle(document.body).color` |

```css
/* Passos comuns de depuração */
/* 1. Clique com o botão direito → Inspecionar Elemento */
/* 2. Verificar estilos Calculados */
/* 3. Procurar propriedades substituídas */
/* 4. Testar alterações em tempo real */
/* 5. Copiar CSS modificado de volta para o seu arquivo */
```

### Problemas Comuns de CSS

| Ação | Sintaxe |
| --- | --- |
| Limpando floats | `.clearfix::after { content: ''; display: table; clear: both; }` |
| Garantir elementos posicionados para z-index funcionar | `.element { position: relative; z-index: 1; }` |

```css
/* Problemas de modelo de caixa */
* {
  box-sizing: border-box;
}

/* Limpando floats */
.clearfix::after {
  content: '';
  display: table;
  clear: both;
}

/* Problemas de z-index */
/* Garantir elementos posicionados para z-index funcionar */
.element {
  position: relative;
  z-index: 1;
}
```

### Validação CSS

| Ação | Sintaxe |
| --- | --- |
| Garantir que seu CSS siga padrões e melhores práticas. | `npx stylelint "**/*.css"` |

```css
/* Usar validadores CSS */
/* Validador CSS W3C */
/* Ferramentas de compatibilidade de navegador */

/* Comentar seu código */
/* ===== ESTILOS DO CABEÇALHO ===== */
.header {
}

/* TODO: Adicionar estilos móveis */
/* FIXME: Corrigir compatibilidade com IE */

/* Usar formatação consistente */
.element {
  property: value;
  property: value;
}
```

## Frameworks e Ferramentas CSS

### Pré-processadores CSS

| Ação | Sintaxe |
| --- | --- |
| Estender CSS com variáveis, aninhamento e funções. | `$accent: teal;` |

```scss
/* Exemplo SCSS/Sass */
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
/* Exemplo Less */
@primary-color: #3498db;

.button {
  background-color: @primary-color;

  &:hover {
    background-color: lighten(@primary-color, 10%);
  }
}
```

### CSS-in-JS e Ferramentas Modernas

| Ação | Sintaxe |
| --- | --- |
| Abordagens modernas para estilização em aplicações web. | `const styles = { color: 'teal' }` |

```css
/* Plugins PostCSS */
/* Autoprefixer - adiciona prefixos de fornecedor */
/* PurgeCSS - remove CSS não utilizado */

/* Módulos CSS */
.button {
  composes: base-button;
  background-color: blue;
}
```

```javascript
/* CSS utilitário-primeiro (Tailwind) */
;<div class="flex items-center justify-center p-4 bg-blue-500">
  <span class="text-white font-bold">Botão</span>
</div>

/* CSS-in-JS (Styled Components) */
const Button = styled.button`
  background: ${(props) => (props.primary ? 'blue' : 'white')};
  padding: 1rem 2rem;
`
```

## Links Relevantes

- [Folha de Dicas de HTML](./html.md)
- [Folha de Dicas de JavaScript](./javascript.md)
- [Folha de Dicas de React](./react.md)
- [Folha de Dicas de Desenvolvimento Web](./web-development.md)
