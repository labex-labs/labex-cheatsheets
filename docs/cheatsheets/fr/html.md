---
reference: syntax
title: 'Fiche de Référence HTML | LabEx'
description: 'Apprenez le HTML5 avec cette fiche de référence complète. Référence rapide des balises HTML, éléments sémantiques, formulaires, accessibilité et normes de développement web modernes pour les développeurs frontend.'
pdfUrl: '/cheatsheets/pdf/html-cheatsheet.pdf'
---

# Feuille de triche HTML

> [Apprendre le HTML avec des Labs Pratiques](https://labex.io/fr/learn/html)
>
> Apprenez la structure Web HTML grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours HTML complets couvrant les éléments essentiels, le balisage sémantique, les formulaires, l'intégration multimédia et les fonctionnalités modernes de HTML5. Maîtrisez la structure de page Web efficace et l'organisation du contenu pour les flux de travail de développement Web modernes.

## Structure du Document HTML

### Document HTML de Base : `<!DOCTYPE html>`

| Action | Syntaxe |
| --- | --- |
| Chaque document HTML commence par une déclaration de type de document et suit une structure standard. | `<!doctype html>` |

```html
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Titre de la Page</title>
  </head>
  <body>
    <!-- Le contenu de la page va ici -->
  </body>
</html>
```

:::quiz html-doctype-1
Quel est le but de `<!DOCTYPE html>` ?

- [x] Il déclare le type de document et la version HTML
- [ ] Il crée un nouvel élément HTML
- [ ] Il lie une feuille de style externe
- [ ] Il définit le titre de la page

La déclaration `<!DOCTYPE html>` indique au navigateur quelle version de HTML le document utilise. Pour HTML5, cette déclaration simple est suffisante et doit être la première ligne de chaque document HTML.
:::

### Éléments Head : `<head>`

<!-- quick: <meta charset="utf-8"> -->

| Action | Syntaxe |
| --- | --- |
| Encodage des caractères | `<meta charset="UTF-8" />` |
| Viewport pour la conception réactive | `<meta name="viewport" content="width=device-width, initial-scale=1.0" />` |
| Description de la page | `<meta name="description" content="Description de la page" />` |
| Lien vers la feuille de style CSS | `<link rel="stylesheet" href="styles.css" />` |
| Lien vers le favicon | `<link rel="icon" href="favicon.ico" />` |

### Commentaires HTML : `<!-- -->`

| Action | Syntaxe |
| --- | --- |
| Les commentaires ne sont pas affichés mais aident à documenter votre code. | `<!-- Note -->` |

```html
<!-- Ceci est un commentaire -->
<!-- 
  Commentaire multi-lignes
  pour des explications plus longues
-->
```

### Anatomie des Éléments HTML

| Action | Syntaxe |
| --- | --- |
| Les éléments HTML se composent de balises d'ouverture, de contenu et de balises de fermeture. | `<a href="/docs">Docs</a>` |

```html
<!-- Élément avec contenu -->
<p>Ceci est un paragraphe</p>
<!-- Éléments auto-fermants -->
<img src="image.jpg" alt="Description" />
<br />
<hr />
<!-- Éléments avec attributs -->
<a href="https://example.com" target="_blank">Lien</a>
<!-- Éléments imbriqués -->
<div>
  <p>Paragraphe imbriqué</p>
</div>
```

## Éléments de Contenu Textuel

### Titres : `h1` à `h6`

| Action | Syntaxe |
| --- | --- |
| Définissent la hiérarchie et l'importance des sections de contenu. | `<h1>Page title</h1>` |

```html
<h1>Titre Principal</h1>
<h2>Titre de Section</h2>
<h3>Titre de Sous-section</h3>
<h4>Titre de Sous-sous-section</h4>
<h5>Titre Mineur</h5>
<h6>Titre le Plus Petit</h6>
```

:::quiz html-headings-1
Quelle est la hiérarchie correcte des titres ?

- [ ] h1 doit être utilisé plusieurs fois sur une page
- [x] h1 doit être utilisé une seule fois comme titre principal, suivi de h2, h3, etc.
- [ ] Tous les titres ont la même importance
- [ ] h6 est le titre le plus important

Les titres HTML doivent suivre une hiérarchie logique : utilisez un seul `h1` pour le titre principal de la page, puis `h2` pour les sections majeures, `h3` pour les sous-sections, et ainsi de suite. Ceci est utile pour l'accessibilité et le SEO.
:::

### Paragraphes : `p`

| Action | Syntaxe |
| --- | --- |
| L'élément le plus courant pour les blocs de contenu textuel. | `<p>Text</p>` |

```html
<p>
  Ceci est un paragraphe de texte. Il peut contenir plusieurs phrases et
  s'ajuste automatiquement.
</p>
<p>
  Ceci est un autre paragraphe. Les paragraphes sont séparés par un espace de
  marge.
</p>
```

### Formatage de Texte : `<strong>`, `<em>`, `<b>`, `<i>`

| Action | Syntaxe |
| --- | --- |
| Éléments pour mettre en évidence et styliser le texte en ligne. | `<strong>Important</strong> <em>Emphasis</em>` |

```html
<strong>Importance forte (gras)</strong>
<em>Emphase (italique)</em>
<b>Texte en gras</b>
<i>Texte en italique</i>
<u>Texte souligné</u>
<mark>Texte surligné</mark>
<small>Petit texte</small>
<del>Texte supprimé</del>
<ins>Texte inséré</ins>
```

### Sauts de Ligne et Espacement : `<br>`, `<hr>`, `<pre>`

| Action | Syntaxe |
| --- | --- |
| Contrôler le flux de texte et l'espacement dans le contenu. | `<pre>Line 1<br>Line 2</pre>` |

```html
<!-- Saut de ligne -->
Ligne 1<br />
Ligne 2
<!-- Règle horizontale -->
<hr />
<!-- Texte préformaté -->
<pre>
  Texte avec
    espacement    préservé
      et sauts de ligne
</pre>
<!-- Formatage de code -->
<code>console.log('Hello');</code>
```

## Listes et Navigation

### Listes Non Ordonnées : `<ul>`

| Action | Syntaxe |
| --- | --- |
| Crée des listes à puces pour les éléments non séquentiels. | `<ul><li>Item</li></ul>` |

```html
<ul>
  <li>Premier élément</li>
  <li>Deuxième élément</li>
  <li>Troisième élément</li>
</ul>
<!-- Listes imbriquées -->
<ul>
  <li>
    Élément principal
    <ul>
      <li>Sous-élément 1</li>
      <li>Sous-élément 2</li>
    </ul>
  </li>
</ul>
```

### Listes Ordonnées : `<ol>`

| Action | Syntaxe |
| --- | --- |
| Crée des listes numérotées pour les éléments séquentiels. | `<ol><li>First</li></ol>` |

```html
<ol>
  <li>Première étape</li>
  <li>Deuxième étape</li>
  <li>Troisième étape</li>
</ol>
<!-- Numérotation personnalisée -->
<ol start="5">
  <li>Élément 5</li>
  <li>Élément 6</li>
</ol>
<!-- Types de numérotation différents -->
<ol type="A">
  <li>Élément A</li>
  <li>Élément B</li>
</ol>
```

### Listes de Description : `<dl>`

| Action | Syntaxe |
| --- | --- |
| Crée des listes de termes et de leurs descriptions. | `<dl><dt>Term</dt><dd>Definition</dd></dl>` |

```html
<dl>
  <dt>HTML</dt>
  <dd>HyperText Markup Language</dd>

  <dt>CSS</dt>
  <dd>Cascading Style Sheets</dd>

  <dt>JavaScript</dt>
  <dd>Langage de programmation pour le Web</dd>
</dl>
```

### Liens et Navigation : `<a>`

<!-- quick: <a href="/docs">Docs</a> -->

| Action | Syntaxe |
| --- | --- |
| Crée des hyperliens et des structures de navigation. | `<a href="#intro">Introduction</a>` |

```html
<!-- Lien de base -->
<a href="https://example.com">Visiter Example</a>
<!-- Lien dans un nouvel onglet -->
<a href="https://example.com" target="_blank">Nouvel Onglet</a>
<!-- Lien email -->
<a href="mailto:email@example.com">Envoyer un Email</a>
<!-- Lien téléphone -->
<a href="tel:+1234567890">Appelez-nous</a>
<!-- Ancres de page internes -->
<a href="#section1">Aller à la Section 1</a>
<h2 id="section1">Section 1</h2>
```

:::quiz html-links-1
Que fait `target="_blank"` dans une balise ancre ?

- [ ] Ouvre le lien dans la même fenêtre
- [x] Ouvre le lien dans un nouvel onglet ou une nouvelle fenêtre
- [ ] Ferme la fenêtre actuelle
- [ ] Télécharge le lien

L'attribut `target="_blank"` ouvre la page liée dans un nouvel onglet ou une nouvelle fenêtre du navigateur, permettant aux utilisateurs de garder la page originale ouverte.
:::

## Formulaires et Éléments d'Entrée

### Structure de Formulaire de Base : `<form>`

| Action | Syntaxe |
| --- | --- |
| La base de la collecte des entrées utilisateur. | `<form method="post"><button>Submit</button></form>` |

```html
<form action="/submit" method="POST">
  <label for="username">Nom d'utilisateur :</label>
  <input type="text" id="username" name="username" required />

  <label for="email">Email :</label>
  <input type="email" id="email" name="email" required />

  <input type="submit" value="Soumettre" />
</form>
```

### Types d'Entrée : `<input>`

<!-- quick: <input type="email" name="email"> -->

| Action | Syntaxe |
| --- | --- |
| Divers types d'entrée pour différents besoins de collecte de données. | `<input type="email" name="email">` |

```html
<!-- Entrées texte -->
<input type="text" placeholder="Entrez du texte" />
<input type="email" placeholder="email@example.com" />
<input type="password" placeholder="Mot de passe" />
<input type="url" placeholder="https://example.com" />
<input type="tel" placeholder="+1234567890" />
<!-- Entrées numériques -->
<input type="number" min="1" max="100" step="1" />
<input type="range" min="0" max="100" value="50" />
<!-- Date et heure -->
<input type="date" />
<input type="time" />
<input type="datetime-local" />
```

### Contrôles de Formulaire : `<checkbox>`, `<radio>`, `<select>`, `<textarea>`

| Action | Syntaxe |
| --- | --- |
| Éléments de formulaire supplémentaires pour l'interaction utilisateur. | `<label><input type="checkbox" name="news"> News</label>` |

```html
<!-- Cases à cocher -->
<input type="checkbox" id="agree" name="agree" />
<label for="agree">J'accepte les conditions</label>
<!-- Boutons radio -->
<input type="radio" id="option1" name="choice" value="1" />
<label for="option1">Option 1</label>
<input type="radio" id="option2" name="choice" value="2" />
<label for="option2">Option 2</label>
<!-- Menu déroulant Select -->
<select name="country">
  <option value="us">États-Unis</option>
  <option value="uk">Royaume-Uni</option>
  <option value="ca">Canada</option>
</select>
<!-- Zone de texte -->
<textarea
  name="message"
  rows="4"
  cols="50"
  placeholder="Entrez votre message"
></textarea>
```

### Validation de Formulaire : `required`, `min`, `max`, `pattern`

| Action | Syntaxe |
| --- | --- |
| Attributs de validation de formulaire HTML intégrés. | `<input type="number" min="1" max="10" required>` |

```html
<input type="text" required />
<input type="email" required />
<input type="text" minlength="3" maxlength="20" />
<input type="number" min="1" max="100" />
<input type="text" pattern="[0-9]{3}-[0-9]{3}-[0-9]{4}" />
```

:::quiz html-validation-1
Que fait l'attribut `required` dans une entrée HTML ?

- [x] Empêche la soumission du formulaire si le champ est vide
- [ ] Rend le champ en lecture seule
- [ ] Masque le champ
- [ ] Définit une valeur par défaut

L'attribut `required` rend un champ d'entrée obligatoire. Si le champ est vide lors de la soumission du formulaire, le navigateur empêchera la soumission et affichera un message de validation.
:::

## Éléments Multimédias

### Images : `<img>`, `<picture>`

<!-- quick: <img src="map.png" alt="Site map"> -->

| Action | Syntaxe |
| --- | --- |
| Afficher des images avec divers attributs et options. | `<img src="cat.jpg" alt="A sleeping cat">` |

```html
<!-- Image de base -->
<img src="image.jpg" alt="Description" />
<!-- Image réactive -->
<img src="image.jpg" alt="Description" width="100%" height="auto" />
<!-- Image avec taille -->
<img src="image.jpg" alt="Description" width="300" height="200" />
<!-- Élément Picture pour les images réactives -->
<picture>
  <source media="(min-width: 800px)" srcset="large.jpg" />
  <source media="(min-width: 400px)" srcset="medium.jpg" />
  <img src="small.jpg" alt="Description" />
</picture>
```

### Audio : `<audio>`

| Action | Syntaxe |
| --- | --- |
| Intégrer du contenu audio avec des commandes de lecture. | `<audio src="clip.ogg" controls></audio>` |

```html
<!-- Audio de base -->
<audio controls>
  <source src="audio.mp3" type="audio/mpeg" />
  <source src="audio.ogg" type="audio/ogg" />
  Votre navigateur ne prend pas en charge l'audio.
</audio>
<!-- Audio avec lecture automatique -->
<audio controls autoplay loop>
  <source src="background.mp3" type="audio/mpeg" />
</audio>
```

### Vidéo : `<video>`

| Action | Syntaxe |
| --- | --- |
| Intégrer du contenu vidéo avec des options complètes. | `<video src="clip.mp4" controls></video>` |

```html
<!-- Vidéo de base -->
<video controls width="400" height="300">
  <source src="video.mp4" type="video/mp4" />
  <source src="video.webm" type="video/webm" />
  Votre navigateur ne prend pas en charge la vidéo.
</video>
<!-- Vidéo avec affiche et attributs -->
<video controls poster="thumbnail.jpg" width="100%" height="auto">
  <source src="video.mp4" type="video/mp4" />
  <track src="captions.vtt" kind="captions" srclang="en" label="English" />
</video>
```

### Contenu Intégré : `<iframe>`

| Action | Syntaxe |
| --- | --- |
| Intégrer du contenu et des applications externes. | `<iframe src="/map" title="Map"></iframe>` |

```html
<!-- iFrame pour contenu externe -->
<iframe src="https://example.com" width="100%" height="400"></iframe>
<!-- Intégration vidéo YouTube -->
<iframe
  width="560"
  height="315"
  src="https://www.youtube.com/embed/VIDEO_ID"
></iframe>
<!-- Intégration Google Maps -->
<iframe src="https://maps.google.com/..."></iframe>
```

## Tableaux

### Structure de Tableau de Base : `<table>`

| Action | Syntaxe |
| --- | --- |
| Créer des affichages de données structurées avec des tableaux. | `<table><tr><th>Name</th><td>Sam</td></tr></table>` |

```html
<table>
  <thead>
    <tr>
      <th>Nom</th>
      <th>Âge</th>
      <th>Ville</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>John</td>
      <td>25</td>
      <td>New York</td>
    </tr>
    <tr>
      <td>Jane</td>
      <td>30</td>
      <td>Londres</td>
    </tr>
  </tbody>
</table>
```

### Fonctionnalités Avancées de Tableau : `rowspan`, `colspan`, `<caption>`

| Action | Syntaxe |
| --- | --- |
| Fonctionnalité de tableau améliorée avec fusion et regroupement. | `<th colspan="2">Total</th>` |

```html
<table>
  <caption>
    Rapport de Ventes
  </caption>
  <colgroup>
    <col style="width: 50%" />
    <col style="width: 25%" />
    <col style="width: 25%" />
  </colgroup>
  <thead>
    <tr>
      <th rowspan="2">Produit</th>
      <th colspan="2">Ventes</th>
    </tr>
    <tr>
      <th>T1</th>
      <th>T2</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Produit A</td>
      <td>1000 $</td>
      <td>1200 $</td>
    </tr>
  </tbody>
</table>
```

## Éléments HTML5 Sémantiques

### Éléments de Structure de Page : `<header>`, `<nav>`, `<main>`, `<footer>`

| Action | Syntaxe |
| --- | --- |
| Définissent les principales sections de la mise en page de votre page. | `<main><h1>Overview</h1></main>` |

```html
<!-- En-tête de page -->
<header>
  <nav>
    <ul>
      <li><a href="#home">Accueil</a></li>
      <li><a href="#about">À Propos</a></li>
    </ul>
  </nav>
</header>
<!-- Contenu principal -->
<main>
  <article>
    <h1>Titre de l'Article</h1>
    <p>Contenu de l'article...</p>
  </article>
</main>
<!-- Barre latérale -->
<aside>
  <h2>Liens Connexes</h2>
  <ul>
    <li><a href="#">Lien 1</a></li>
  </ul>
</aside>
<!-- Pied de page de la page -->
<footer>
  <p>© 2024 Nom de l'Entreprise</p>
</footer>
```

### Éléments de Groupement de Contenu : `<section>`, `<article>`, `<div>`, `<figure>`

| Action | Syntaxe |
| --- | --- |
| Organisent et regroupent les sections de contenu associées. | `<article><h2>Title</h2><p>Text</p></article>` |

```html
<!-- Section générique -->
<section>
  <h2>Titre de Section</h2>
  <p>Contenu de la section...</p>
</section>
<!-- Article autonome -->
<article>
  <header>
    <h1>Titre de l'Article</h1>
    <time datetime="2024-01-01">1er Janvier 2024</time>
  </header>
  <p>Contenu de l'article...</p>
</article>
<!-- Conteneur générique -->
<div class="container">
  <p>Regroupement de contenu générique</p>
</div>
<!-- Figure avec légende -->
<figure>
  <img src="chart.jpg" alt="Graphique des ventes" />
  <figcaption>Données de ventes pour le T1 2024</figcaption>
</figure>
```

## Attributs HTML

### Attributs Globaux : `id`, `class`, `title`, `data-*`

| Action | Syntaxe |
| --- | --- |
| ID pour identification unique | `<div id="unique-element">Contenu</div>` |
| Classe pour le style et la sélection | `<p class="highlight important">Texte</p>` |
| Titre pour les info-bulles | `<span title="Ceci est une info-bulle">Survolez-moi</span>` |
| Attributs de données | `<div data-user-id="123" data-role="admin">Utilisateur</div>` |
| Langue | `<p lang="es">Hola mundo</p>` |
| Direction du contenu | `<p dir="rtl">Texte de droite à gauche</p>` |
| Éléments masqués | `<div hidden>Ceci ne sera pas affiché</div>` |

### Attributs d'Accessibilité : `alt`, `aria-*`, `tabindex`, `role`

<!-- quick: <button aria-label="Close">×</button> -->

| Action | Syntaxe |
| --- | --- |
| Attributs qui améliorent l'accessibilité et l'expérience utilisateur. | `<button aria-label="Close">×</button>` |

```html
<!-- Texte alternatif pour les images -->
<img src="photo.jpg" alt="Un coucher de soleil sur les montagnes" />
<!-- Étiquettes ARIA -->
<button aria-label="Fermer la boîte de dialogue">×</button>
<div aria-hidden="true">Contenu décoratif</div>
<!-- Accessibilité du formulaire -->
<label for="email">Adresse E-mail :</label>
<input type="email" id="email" aria-describedby="email-help" />
<small id="email-help">Nous ne partagerons jamais votre e-mail</small>
<!-- Index de tabulation -->
<div tabindex="0">Div focalisable</div>
<div tabindex="-1">Focalisable par programme</div>
<!-- Attribut de rôle -->
<div role="button" tabindex="0">Bouton personnalisé</div>
```

## Fonctionnalités Modernes HTML5

### Nouvelles Fonctionnalités d'Entrée : `color`, `search`, `file`, `datalist`

| Action | Syntaxe |
| --- | --- |
| HTML5 a introduit de nouveaux types d'entrée et des attributs. | `<input type="color" name="accent">` |

```html
<!-- Nouveaux types d'entrée -->
<input type="color" value="#ff0000" />
<input type="search" placeholder="Rechercher..." />
<input type="file" accept="image/*" multiple />
<!-- Datalist pour l'auto-complétion -->
<input list="browsers" name="browser" />
<datalist id="browsers">
  <option value="Chrome"></option>
  <option value="Firefox"></option>
  <option value="Safari"></option>
</datalist>
<!-- Progress et meter -->
<progress value="70" max="100">70%</progress>
<meter value="0.6">60%</meter>
```

### Canvas et SVG : `<canvas>`, `<svg>`

| Action | Syntaxe |
| --- | --- |
| Capacités graphiques et de dessin en HTML5. | `<canvas id="chart" width="300" height="150"></canvas>` |

```html
<!-- Canvas pour les graphiques dynamiques -->
<canvas id="myCanvas" width="400" height="200">
  Votre navigateur ne prend pas en charge le canvas.
</canvas>
<!-- SVG en ligne -->
<svg width="100" height="100">
  <circle cx="50" cy="50" r="40" fill="blue" stroke="black" stroke-width="2" />
</svg>
```

### Détails et Résumé : `<details>`, `<summary>`

<!-- quick: <details><summary>Info</summary>…</details> -->

| Action | Syntaxe |
| --- | --- |
| Crée des sections de contenu rétractables sans JavaScript. | `<details><summary>More</summary>Text</details>` |

```html
<details>
  <summary>Cliquez pour développer</summary>
  <p>Ce contenu est masqué par défaut et révélé en cliquant sur le résumé.</p>
  <ul>
    <li>Élément 1</li>
    <li>Élément 2</li>
  </ul>
</details>
<details open>
  <summary>Ceci commence développé</summary>
  <p>Contenu visible par défaut.</p>
</details>
```

### Élément Dialog : `<dialog>`

| Action | Syntaxe |
| --- | --- |
| Fonctionnalité native de boîte de dialogue et de modale. | `<dialog id="info">Details</dialog>` |

```html
<!-- Élément Dialog -->
<dialog id="myDialog">
  <h2>Titre de la Boîte de Dialogue</h2>
  <p>Le contenu de la boîte de dialogue va ici.</p>
  <button onclick="closeDialog()">Fermer</button>
</dialog>
<button onclick="openDialog()">Ouvrir la Boîte de Dialogue</button>
<script>
  function openDialog() {
    document.getElementById('myDialog').showModal()
  }
</script>
```

## Bonnes Pratiques et Validation

### Bonnes Pratiques HTML

| Action | Syntaxe |
| --- | --- |
| Écrire un HTML propre, maintenable et accessible. | `<html lang="en">` |

```html
<!-- Déclarer toujours le doctype -->
<!DOCTYPE html>
<!-- Utiliser des éléments sémantiques -->
<header>...</header>
<main>...</main>
<footer>...</footer>
<!-- Imbrication correcte -->
<div>
  <p>Contenu correctement imbriqué</p>
</div>
<!-- Utiliser des minuscules pour les éléments et les attributs -->
<img src="image.jpg" alt="description" />
<!-- Fermer toutes les balises -->
<p>Fermez toujours vos balises</p>
<!-- Utiliser un texte alt significatif -->
<img src="chart.png" alt="Les ventes ont augmenté de 25% au T4" />
```

### Validation et Débogage HTML

| Action | Syntaxe |
| --- | --- |
| Assurez-vous que votre HTML est valide et accessible. | `<!doctype html>` |

```html
<!-- Utiliser le validateur HTML W3C -->
<!-- https://validator.w3.org/ -->
<!-- Erreurs de validation courantes -->
<!-- Attributs alt manquants -->
<img src="image.jpg" alt="" />
<!-- Fournir un texte alt -->
<!-- Balises non fermées -->
<p>Contenu texte</p>
<!-- Toujours fermer les balises -->
<!-- Imbrication invalide -->
<p>
  Contenu de paragraphe valide
  <!-- Ne pas placer d'éléments de bloc à l'intérieur des paragraphes -->
</p>
<!-- Utiliser les outils de développement -->
<!-- Clic droit → Inspecter l'élément -->
<!-- Vérifier la console pour les erreurs -->
<!-- Valider l'accessibilité avec WAVE ou axe -->
```

## Moteurs de Modèles et Frameworks HTML

### Moteurs de Modèles : Handlebars, Mustache

| Action | Syntaxe |
| --- | --- |
| Génération HTML dynamique avec des langages de modèles. | `<p>{{name}}</p>` |

```html
<!-- Modèle Handlebars -->
<div>
  <h1>{{title}}</h1>
  {{#each items}}
  <p>{{this}}</p>
  {{/each}}
</div>
<!-- Modèle Mustache -->
<div>
  <h1>{{title}}</h1>
  {{#items}}
  <p>{{.}}</p>
  {{/items}}
</div>
```

### Composants Web : `<template>`, Éléments Personnalisés

| Action | Syntaxe |
| --- | --- |
| Éléments HTML personnalisés réutilisables. | `<template id="row"><li></li></template>` |

```html
<!-- Définition d'un élément personnalisé -->
<template id="my-component">
  <style>
    p {
      color: blue;
    }
  </style>
  <p><slot></slot></p>
</template>
<!-- Utilisation -->
<my-component>Bonjour le Monde</my-component>
<script>
  class MyComponent extends HTMLElement {
    // Logique du composant
  }
  customElements.define('my-component', MyComponent)
</script>
```

### Intégration de Framework : React JSX, Modèles Vue

| Action | Syntaxe |
| --- | --- |
| HTML au sein des frameworks JavaScript modernes. | `<div className="item">{name}</div>` |

```html
<!-- React JSX -->
function Component() { return (
<div className="container">
  <h1>{title}</h1>
  <p>Contenu ici</p>
</div>
); }
<!-- Modèle Vue -->
<template>
  <div class="container">
    <h1>{{ title }}</h1>
    <p v-if="showContent">Contenu ici</p>
  </div>
</template>
```

## Liens Pertinents

- [Feuille de triche CSS](./css.md)
- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche Développement Web](./web-development.md)
- [Feuille de triche React](./react.md)
- [Feuille de triche Git](./git.md)
- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche Docker](./docker.md)
- [Aide-mémoire Markdown](./markdown.md)
