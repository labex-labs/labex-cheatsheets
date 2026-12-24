---
reference: commands
title: "Aide-mémoire OpenSSL : Certificats, CSR et PEM | LabEx"
description: "Examinez vos certificats TLS avec OpenSSL. Vérifiez dates, SAN, noms, chaîne de confiance et CSR. Convertissez PEM et DER."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# Aide-mémoire OpenSSL

> [TP LabEx · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Examinez vos certificats TLS avec OpenSSL. Vérifiez dates, SAN, noms, chaîne de confiance et CSR. Convertissez PEM et DER.

## OpenSSL CLI

### Version et aide

<!-- quick: openssl version -a -->

| Commande | Action |
| --- | --- |
| `openssl version -a` | Détails de compilation |
| `openssl list -providers` | Fournisseurs (3.0+) |
| `openssl x509 -help` | Options des certificats |
| `openssl verify -help` | Options de vérification |

## Certificat X.509

### Sujet et émetteur

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

Utilisez un certificat local `leaf.pem`. `-noout` masque le certificat encodé.

| Commande | Action |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Sujet et émetteur |
| `openssl x509 -in leaf.pem -noout -serial` | Numéro de série |
| `openssl x509 -in leaf.pem -noout -text` | Tous les champs |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | Empreinte SHA-256 |

### SAN et nom d’hôte

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Commande | Action |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | Nom DNS seul |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
Quelle option affiche les entrées SAN ?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Expiration

### Vérifier les dates

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Commande | Action |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Délai en secondes

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

`-checkend` renvoie une valeur non nulle si le certificat expire dans le délai. Zéro ne garantit pas la confiance.

| Commande | Action |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
Quel délai `-checkend` vaut une semaine ?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## Vérifier la chaîne TLS

### Racine et intermédiaire

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Utilisez une racine fiable dans `ca.pem`. Ajoutez l’intermédiaire éventuel avec `-untrusted` comme dans l’exemple.

| Commande | Action |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | Signature directe |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Afficher la chaîne |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | Usage serveur TLS |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR et formats

### Demande de signature

<!-- quick: openssl req -in req.pem -noout -verify -->

| Commande | Action |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Sujet |
| `openssl req -in req.pem -noout -text` | Détails CSR |
| `openssl req -in req.pem -noout -verify` | Signature CSR |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Commande | Action |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
Quelle option fournit les CA de confiance ?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

La première fixe la confiance, la seconde complète la chaîne.
:::

## Liens utiles

[OpenSSL référence](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Aide-mémoire des commandes Ubuntu](./linux.md)
- [Aide-mémoire des sous-réseaux IPv4](./subnetting.md)
- [Feuille de triche DevOps](./devops.md)
