---
reference: syntax
title: 'Fiche de Référence CSS | LabEx'
description: 'Apprenez le CSS3 avec cette fiche de référence complète. Référence rapide pour les sélecteurs CSS, flexbox, grid, animations, conception responsive et techniques de style modernes pour les développeurs web.'
pdfUrl: '/cheatsheets/pdf/css-cheatsheet.pdf'
---

# Feuille de triche CSS

> [Apprenez le CSS avec des Labs Pratiques](https://labex.io/fr/learn/css)
>
> Apprenez le style web CSS grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours CSS complets couvrant les propriétés essentielles, les sélecteurs, les techniques de mise en page, la conception réactive et les fonctionnalités modernes. Maîtrisez le style web efficace et la conception de mise en page pour les flux de travail de développement web modernes.

## Syntaxe CSS et Sélecteurs

### Syntaxe de Base

| Action | Syntaxe |
| --- | --- |
| Syntaxe de base | `selector { property: value; property: value; }` |
| Exemple | `p { color: red; font-size: 16px; }` |

### Sélecteurs d'Élément

| Action | Syntaxe |
| --- | --- |
| Sélectionner tous les paragraphes | `p { color: blue; }` |
| Sélectionner tous les titres | `h1 { font-size: 2em; }` |
| Sélectionner tous les liens | `a { text-decoration: none; }` |

### Sélecteurs de Classe

| Action | Syntaxe |
| --- | --- |
| Sélectionner les éléments avec class="highlight" | `.highlight { background-color: yellow; }` |
| Sélectionner les paragraphes avec class="intro" | `p.intro { font-weight: bold; }` |
| Classes multiples | `.large.bold { font-size: 20px; font-weight: bold; }` |

:::quiz css-class-1
Comment sélectionnez-vous un élément avec class="highlight" en CSS ?

- [ ] highlight { }
- [x] .highlight { }
- [ ] #highlight { }
- [ ] class="highlight" { }

Les sélecteurs de classe utilisent un point (`.`) comme préfixe. `.highlight` sélectionne tous les éléments avec `class="highlight"`. Les sélecteurs d'ID utilisent `#`, et les sélecteurs d'élément n'ont pas de préfixe.
:::

### Sélecteurs d'ID

| Action | Syntaxe |
| --- | --- |
| Ciblez les éléments avec des attributs d'ID spécifiques. | `#header { padding: 1rem; }` |

```css
/* Sélectionner l'élément avec id="header" */
#header {
  background-color: #333;
}

/* Les ID doivent être uniques par page */
#navigation {
  position: fixed;
}
```

### Sélecteurs d'Attribut

| Action | Syntaxe |
| --- | --- |
| Éléments avec l'attribut title | `[title] { cursor: help; }` |
| Liens vers des sites externes | `a[href^='http'] { color: red; }` |
| Éléments d'entrée de type text | `input[type='text'] { border: 1px solid #ccc; }` |

### Pseudo-classes

| Action | Syntaxe |
| --- | --- |
| Les pseudo-classes appliquent du CSS basé sur des changements d'état et des interactions utilisateur. | `a:hover { text-decoration: underline; }` |

```css
/* États des liens */
a:hover {
  color: red;
}
a:visited {
  color: purple;
}
a:active {
  color: orange;
}

/* États des formulaires */
input:focus {
  border-color: blue;
}
input:invalid {
  border-color: red;
}

/* Pseudo-classes structurelles */
li:first-child {
  font-weight: bold;
}
li:nth-child(odd) {
  background-color: #f0f0f0;
}
```

## Modèle de Boîte et Mise en Page

### Contenu : `width` / `height`

| Action | Syntaxe |
| --- | --- |
| Définir les dimensions | `div { width: 300px; height: 200px; }` |
| Dimensionnement réactif | `.container { width: 100%; max-width: 1200px; }` |
| Contraintes Min/Max | `.box { min-height: 100px; max-width: 500px; }` |

### Rembourrage (Padding) : `padding`

<!-- quick: padding: 12px 16px; -->

| Action | Syntaxe |
| --- | --- |
| Tous les côtés | `div { padding: 20px; }` |
| Côtés individuels | `div { padding-top: 10px; padding-right: 15px; }` |
| Raccourci : haut droite bas gauche | `div { padding: 10px 15px 20px 5px; }` |

:::quiz css-padding-1
Que définit `padding: 10px 20px` ?

- [ ] 10px haut/bas, 20px gauche/droite
- [ ] 10px tous les côtés
- [x] 10px haut/bas, 20px gauche/droite
- [ ] 10px haut, 20px bas

Lorsque deux valeurs sont fournies, la première s'applique au haut et au bas, et la seconde à la gauche et à la droite. Donc `padding: 10px 20px` signifie 10px de rembourrage vertical et 20px de rembourrage horizontal.
:::

### Bordure : `border`

| Action | Syntaxe |
| --- | --- |
| Raccourci de bordure | `div { border: 2px solid #333; }` |
| Propriétés individuelles | `div { border-width: 1px; border-style: dashed; border-color: red; }` |
| Côtés individuels | `div { border-bottom: 3px solid blue; }` |

### Marge : `margin`

<!-- quick: margin-inline: auto; -->

| Action | Syntaxe |
| --- | --- |
| Tous les côtés | `div { margin: 20px; }` |
| Centrer horizontalement | `div { margin: 0 auto; }` |
| Côtés individuels | `div { margin-top: 30px; margin-bottom: 10px; }` |
| Marges négatives | `div { margin-left: -20px; }` |

:::quiz css-margin-1
Que fait `margin: 0 auto` ?

- [ ] Supprime toutes les marges
- [ ] Ajoute des marges égales sur tous les côtés
- [x] Centre un élément de type bloc horizontalement
- [ ] Centre un élément de type bloc verticalement

`margin: 0 auto` définit les marges supérieure et inférieure à 0 et les marges gauche/droite à auto, ce qui centre un élément de niveau bloc horizontalement dans son conteneur.
:::

## Texte et Typographie

### Propriétés de Police

| Action | Syntaxe |
| --- | --- |
| Contrôlez la famille de police, la taille, l'épaisseur et le style. | `body { font: 1rem/1.5 system-ui, sans-serif; }` |

```css
/* Famille de police */
body {
  font-family: Arial, sans-serif;
}

/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;700&display=swap');
body {
  font-family: 'Roboto', sans-serif;
}

/* Taille de police */
h1 {
  font-size: 2rem;
}
p {
  font-size: 16px;
}

/* Épaisseur de police */
h2 {
  font-weight: bold;
}
span {
  font-weight: 300;
}
```

### Alignement du Texte

| Action | Syntaxe |
| --- | --- |
| Contrôlez le positionnement et l'espacement du texte. | `p { text-align: center; }` |

```css
/* Alignement horizontal */
h1 {
  text-align: center;
}
p {
  text-align: justify;
}

/* Hauteur de ligne */
p {
  line-height: 1.6;
}

/* Espacement des lettres et des mots */
h1 {
  letter-spacing: 2px;
}
p {
  word-spacing: 4px;
}
```

### Style de Texte

| Action | Syntaxe |
| --- | --- |
| Ajoutez des décorations et des transformations au texte. | `em { text-decoration: underline; }` |

```css
/* Décoration de texte */
a {
  text-decoration: underline;
}
.strike {
  text-decoration: line-through;
}

/* Transformation de texte */
.uppercase {
  text-transform: uppercase;
}
.capitalize {
  text-transform: capitalize;
}

/* Ombre de texte */
h1 {
  text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.5);
}
```

### Couleurs

| Action | Syntaxe |
| --- | --- |
| Le CSS fournit plusieurs façons différentes de spécifier les couleurs pour divers besoins de style. | `.box { color: #285c40; background: white; }` |

```css
/* Formats de couleur */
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

/* Couleurs HSL */
header {
background-color: hsl(200, 100%, 50%);
}

/* Variables CSS pour les couleurs */
:root {
--primary-color: #3498db;
}
.button {
background-color: var(--primary-color);
}

```

:::quiz css-colors-1
Quel format de couleur CSS est le plus couramment utilisé pour la conception web ?

- [ ] RGB uniquement
- [ ] Couleurs nommées uniquement
- [ ] HSL uniquement
- [x] Les codes Hex (#RRGGBB) sont très courants, ainsi que les couleurs nommées et RGB

Les codes de couleur Hex (#RRGGBB) sont largement utilisés car ils sont concis et faciles à copier à partir des outils de conception. Les couleurs nommées et RGB/rgba sont également courants. Le choix dépend du cas d'utilisation spécifique et de la préférence.
:::

## Mise en Page Flexbox

### Propriétés du Conteneur Flex

<!-- quick: display: flex; gap: 1rem; -->

| Action | Syntaxe |
| --- | --- |
| Propriétés appliquées au conteneur parent. | `.row { display: flex; justify-content: space-between; }` |

```css
/* Activer flexbox */
.container {
  display: flex;
}

/* Direction flex */
.container {
  flex-direction: row; /* par défaut */
  flex-direction: column;
  flex-direction: row-reverse;
}

/* Justify content (axe principal) */
.container {
  justify-content: flex-start; /* par défaut */
  justify-content: center;
  justify-content: space-between;
  justify-content: space-around;
}

/* Align items (axe transversal) */
.container {
  align-items: stretch; /* par défaut */
  align-items: center;
  align-items: flex-start;
}
```

### Propriétés des Éléments Flex

| Action | Syntaxe |
| --- | --- |
| Propriétés appliquées aux éléments enfants. | `.item { flex: 1 1 auto; }` |

```css
/* Flex grow/shrink */
.item {
  flex-grow: 1; /* grandir pour remplir l'espace */
  flex-shrink: 1; /* rétrécir si nécessaire */
  flex-basis: auto; /* taille initiale */
}

/* Raccourci */
.item {
  flex: 1; /* flex: 1 1 0% */
  flex: 0 0 200px; /* largeur fixe */
}

/* Alignement individuel */
.item {
  align-self: center;
  align-self: flex-end;
}

/* Ordre */
.item {
  order: 2; /* changer l'ordre visuel */
}
```

## Mise en Page CSS Grid

### Conteneur Grid

<!-- quick: grid-template-columns: repeat(3, 1fr); -->

| Action | Syntaxe |
| --- | --- |
| Activer la grille | `.grid-container { display: grid; }` |
| Définir les colonnes et les lignes | `.grid-container { grid-template-columns: 1fr 2fr 1fr; grid-template-rows: 100px auto 50px; }` |
| Espacements de grille | `.grid-container { gap: 20px; column-gap: 30px; row-gap: 10px; }` |
| Zones de grille nommées | `.grid-container { grid-template-areas: 'header header header' 'sidebar main main' 'footer footer footer'; }` |

### Éléments Grid

| Action | Syntaxe |
| --- | --- |
| Positionner et dimensionner les éléments de la grille. | `.item { grid-column: 1 / 3; }` |

```css
/* Positionnement de grille */
.grid-item {
  grid-column: 1 / 3; /* étendre les colonnes 1-2 */
  grid-row: 2 / 4; /* étendre les lignes 2-3 */
}

/* Raccourci */
.grid-item {
  grid-area: 2 / 1 / 4 / 3; /* row-start / col-start / row-end / col-end */
}

/* Zones nommées */
.header {
  grid-area: header;
}
.sidebar {
  grid-area: sidebar;
}
.main {
  grid-area: main;
}

/* Placement automatique */
.grid-item {
  grid-column: span 2; /* étendre 2 colonnes */
  grid-row: span 3; /* étendre 3 lignes */
}
```

## Positionnement

### Propriété Position

| Action | Syntaxe |
| --- | --- |
| Statique (par défaut) | `.element { position: static; }` |
| Positionnement relatif | `.element { position: relative; top: 20px; left: 10px; }` |
| Positionnement absolu | `.element { position: absolute; top: 0; right: 0; }` |
| Positionnement fixe | `.navbar { position: fixed; top: 0; width: 100%; }` |
| Positionnement collant (sticky) | `.sidebar { position: sticky; top: 20px; }` |

### Z-Index et Contexte d'Empilement

| Action | Syntaxe |
| --- | --- |
| Contrôlez l'ordre dans lequel les éléments se superposent en utilisant z-index et le contexte d'empilement. | `.overlay { position: fixed; z-index: 10; }` |

```css
/* Ordre d'empilement */
.modal {
  position: fixed;
  z-index: 1000;
}
.overlay {
  position: absolute;
  z-index: 999;
}

/* Création d'un contexte d'empilement */
.container {
  position: relative;
  z-index: 0;
}

/* Valeurs z-index courantes */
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

## Conception Réactive (Responsive Design)

### Media Queries

<!-- quick: @media (width < 640px) { .nav { display: none; } } -->

| Action | Syntaxe |
| --- | --- |
| Appliquer des styles basés sur les caractéristiques de l'appareil. | `@media (max-width: 40rem) { main { padding: 1rem; } }` |

```css
/* Approche mobile d'abord */
.container {
  width: 100%;
}

/* Styles pour tablette */
@media (min-width: 768px) {
  .container {
    width: 750px;
  }
}

/* Styles pour ordinateur de bureau */
@media (min-width: 1024px) {
  .container {
    width: 960px;
  }
}

/* Styles d'impression */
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

### Unités Réactives

| Action | Syntaxe |
| --- | --- |
| Grid CSS réactif | `.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); }` |
| Flexbox réactif | `.flex-container { display: flex; flex-wrap: wrap; }` |

```css
/* Unités de vue (Viewport) */
.hero {
  height: 100vh;
} /* hauteur complète de la vue */
.sidebar {
  width: 25vw;
} /* 25% de la largeur de la vue */

/* Unités relatives */
p {
  font-size: 1.2em;
} /* 1.2x la taille de police du parent */
h1 {
  font-size: 2rem;
} /* 2x la taille de police racine */

/* Unités en pourcentage */
.container {
  width: 80%;
}
.column {
  width: 50%;
}

/* Grid CSS réactif */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
}

/* Flexbox réactif */
.flex-container {
  display: flex;
  flex-wrap: wrap;
}
```

## Animations et Transitions

### Transitions CSS

| Action | Syntaxe |
| --- | --- |
| Changements fluides entre les valeurs des propriétés. | `button { transition: color 150ms ease; }` |

```css
/* Transition de base */
.button {
  background-color: blue;
  transition: background-color 0.3s ease;
}
.button:hover {
  background-color: red;
}

/* Propriétés multiples */
.card {
  transform: scale(1);
  opacity: 1;
  transition: all 0.3s ease-in-out;
}
.card:hover {
  transform: scale(1.05);
  opacity: 0.8;
}

/* Transitions individuelles */
.element {
  transition-property: width, height;
  transition-duration: 0.5s, 1s;
  transition-timing-function: ease, linear;
}
```

### Animations CSS

| Action | Syntaxe |
| --- | --- |
| Créez des animations complexes avec des keyframes. | `@keyframes fade { from { opacity: 0; } to { opacity: 1; } }` |

```css
/* Définir les keyframes */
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

/* Appliquer les animations */
.slide-in {
  animation: slideIn 0.5s ease-out;
}
.pulse {
  animation: pulse 2s infinite;
}

/* Raccourci d'animation */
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

## Variables CSS et Fonctions

### Variables CSS

<!-- quick: color: var(--ink, #222); -->

| Action | Syntaxe |
| --- | --- |
| Utiliser les variables | `.button { background-color: var(--primary-color); border-radius: var(--border-radius); }` |
| Valeurs de secours | `.text { color: var(--text-color, #333); }` |
| Variables locales | `.card { --card-padding: 20px; padding: var(--card-padding); }` |

```css
/* Définir les variables */
:root {
  --primary-color: #3498db;
  --secondary-color: #2ecc71;
  --font-size-large: 24px;
  --border-radius: 8px;
}

/* Utiliser les variables */
.button {
  background-color: var(--primary-color);
  border-radius: var(--border-radius);
}

/* Valeurs de secours */
.text {
  color: var(--text-color, #333);
}

/* Variables locales */
.card {
  --card-padding: 20px;
  padding: var(--card-padding);
}
```

### Fonctions CSS

| Action | Syntaxe |
| --- | --- |
| Fonction Calc | `.container { width: calc(100% - 40px); height: calc(100vh - 60px); }` |
| Fonctions Min/Max | `.responsive { width: min(90%, 1200px); font-size: max(16px, 1.2vw); height: clamp(200px, 50vh, 400px); }` |
| Fonctions de couleur | `.element { background-color: hsl(200, 50%, 50%); color: rgb(255, 87, 51); }` |

```css
/* Fonction Calc */
.container {
  width: calc(100% - 40px);
  height: calc(100vh - 60px);
}

/* Fonctions Min/Max */
.responsive {
  width: min(90%, 1200px);
  font-size: max(16px, 1.2vw);
  height: clamp(200px, 50vh, 400px);
}

/* Fonctions de couleur */
.element {
  background-color: hsl(200, 50%, 50%);
  color: rgb(255, 87, 51);
}

/* Fonctions de transformation */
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

## Bonnes Pratiques et Organisation

### Organisation CSS

| Action | Syntaxe |
| --- | --- |
| Structurez votre CSS pour la maintenabilité. | `.card__title { font-weight: 600; }` |

```css
/* Utiliser des noms de classe significatifs */
.hero-section {
}
.primary-button {
}
.navigation-menu {
}

/* Méthodologie BEM */
.block {
}
.block__element {
}
.block--modifier {
}

/* Exemple */
.card {
}
.card__header {
}
.card__body {
}
.card--featured {
}

/* Grouper les styles associés */
/* ===== MISE EN PAGE ===== */
.container {
}
.grid {
}

/* ===== COMPOSANTS ===== */
.button {
}
.card {
}
```

### Performance et Optimisation

| Action | Syntaxe |
| --- | --- |
| Mauvais | `.header .nav ul li a { }` |
| Bon | `.nav-link { }` |
| Mauvais | `body div.container > p { }` |
| Bon | `.content-text { }` |
| Grouper les préfixes vendeur | `.element { -webkit-border-radius: 5px; -moz-border-radius: 5px; border-radius: 5px; }` |

```css
/* Éviter l'imbrication profonde */
/* Mauvais */
.header .nav ul li a {
}

/* Bon */
.nav-link {
}

/* Utiliser des sélecteurs efficaces */
/* Mauvais */
body div.container > p {
}

/* Bon */
.content-text {
}

/* Minimiser les repeints */
/* Utiliser transform au lieu de changer position */
.element {
  transform: translateX(100px);
  /* au lieu de left: 100px; */
}

/* Grouper les préfixes vendeur */
.element {
  -webkit-border-radius: 5px;
  -moz-border-radius: 5px;
  border-radius: 5px;
}
```

## Débogage CSS

### Outils de Développement du Navigateur

| Action | Syntaxe |
| --- | --- |
| Inspectez et modifiez le CSS en temps réel. | `getComputedStyle(document.body).color` |

```css
/* Étapes de débogage courantes */
/* 1. Clic droit → Inspecter l'élément */
/* 2. Vérifier les styles Calculés */
/* 3. Rechercher les propriétés remplacées */
/* 4. Tester les changements en temps réel */
/* 5. Copier le CSS modifié dans votre fichier */
```

### Problèmes CSS Courants

| Action | Syntaxe |
| --- | --- |
| Effacer les flottants (floats) | `.clearfix::after { content: ''; display: table; clear: both; }` |
| Assurez-vous que les éléments sont positionnés pour que z-index fonctionne | `.element { position: relative; z-index: 1; }` |

```css
/* Problèmes de modèle de boîte */
* {
  box-sizing: border-box;
}

/* Effacer les flottants (floats) */
.clearfix::after {
  content: '';
  display: table;
  clear: both;
}

/* Problèmes de z-index */
/* Assurez-vous que les éléments sont positionnés pour que z-index fonctionne */
.element {
  position: relative;
  z-index: 1;
}
```

### Validation CSS

| Action | Syntaxe |
| --- | --- |
| Assurez-vous que votre CSS suit les normes et les meilleures pratiques. | `npx stylelint "**/*.css"` |

```css
/* Utiliser des validateurs CSS */
/* Validateur CSS W3C */
/* Outils de compatibilité des navigateurs */

/* Commentez votre code */
/* ===== STYLES D'EN-TÊTE ===== */
.header {
}

/* TODO: Ajouter des styles mobiles */
/* FIXME: Corriger la compatibilité IE */

/* Utiliser un formatage cohérent */
.element {
  property: value;
  property: value;
}
```

## Frameworks et Outils CSS

### Préprocesseurs CSS

| Action | Syntaxe |
| --- | --- |
| Étendez le CSS avec des variables, l'imbrication et des fonctions. | `$accent: teal;` |

```scss
/* Exemple SCSS/Sass */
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
/* Exemple Less */
@primary-color: #3498db;

.button {
  background-color: @primary-color;

  &:hover {
    background-color: lighten(@primary-color, 10%);
  }
}
```

### CSS-in-JS et Outils Modernes

| Action | Syntaxe |
| --- | --- |
| Approches modernes pour le style dans les applications web. | `const styles = { color: 'teal' }` |

```css
/* Plugins PostCSS */
/* Autoprefixer - ajoute les préfixes vendeur */
/* PurgeCSS - supprime le CSS inutilisé */

/* Modules CSS */
.button {
  composes: base-button;
  background-color: blue;
}
```

```javascript
/* CSS utilitaire (Tailwind) */
;<div class="flex items-center justify-center p-4 bg-blue-500">
  <span class="text-white font-bold">Bouton</span>
</div>

/* CSS-in-JS (Styled Components) */
const Button = styled.button`
  background: ${(props) => (props.primary ? 'blue' : 'white')};
  padding: 1rem 2rem;
`
```

## Liens Pertinents

- [Feuille de triche HTML](./html.md)
- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche React](./react.md)
- [Feuille de triche Développement Web](./web-development.md)
