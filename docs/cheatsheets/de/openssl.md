---
reference: commands
title: "OpenSSL Spickzettel – Zertifikate, CSR und PEM | LabEx"
description: "Lokale TLS-Zertifikate mit OpenSSL auf Ablauf, SAN, Hostnamen und Vertrauenskette prüfen, CSR verifizieren und PEM und DER konvertieren."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# OpenSSL Spickzettel

> [LabEx-Übung · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Lokale TLS-Zertifikate mit OpenSSL auf Ablauf, SAN, Hostnamen und Vertrauenskette prüfen, CSR verifizieren und PEM und DER konvertieren.

## OpenSSL CLI

### Version und Hilfe

<!-- quick: openssl version -a -->

| Befehl | Aktion |
| --- | --- |
| `openssl version -a` | Build-Details |
| `openssl list -providers` | Provider (3.0+) |
| `openssl x509 -help` | Zertifikatsoptionen |
| `openssl verify -help` | Prüfoptionen |

## X.509-Zertifikat

### Inhaber und Aussteller

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

Lokales Serverzertifikat `leaf.pem` verwenden. `-noout` unterdrückt das kodierte Zertifikat.

| Befehl | Aktion |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Inhaber und Aussteller |
| `openssl x509 -in leaf.pem -noout -serial` | Seriennummer |
| `openssl x509 -in leaf.pem -noout -text` | Alle Felder |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | SHA-256-Fingerabdruck |

### SAN und Hostname

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Befehl | Aktion |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | Nur DNS-Name |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
Welche Option zeigt die SAN-Einträge?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Ablauf

### Datum prüfen

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Befehl | Aktion |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Frist in Sekunden

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

Bei Ablauf innerhalb der Frist liefert `-checkend` einen Wert ungleich null. Null allein belegt kein Vertrauen.

| Befehl | Aktion |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
Welcher Wert für `-checkend` entspricht einer Woche?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## TLS-Kette prüfen

### Root-CA und Zwischenzertifikat

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Vertrauenswürdige Wurzel in `ca.pem` verwenden. Bei Bedarf Zwischenzertifikat wie im Beispiel mit `-untrusted` angeben.

| Befehl | Aktion |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | Direkt signiert |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Kette anzeigen |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | TLS-Serverzweck |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR und Formate

### Signaturanfrage

<!-- quick: openssl req -in req.pem -noout -verify -->

| Befehl | Aktion |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Inhaber |
| `openssl req -in req.pem -noout -text` | CSR-Details |
| `openssl req -in req.pem -noout -verify` | CSR-Signatur |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Befehl | Aktion |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
Welche Option gibt vertrauenswürdige CAs an?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

Die erste setzt Vertrauensanker, die zweite ergänzt die Kette.
:::

## Weiterführende Links

[OpenSSL Referenz](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Ubuntu Befehle Spickzettel](./linux.md)
- [Subnetting Spickzettel](./subnetting.md)
- [DevOps Spickzettel](./devops.md)
