---
reference: commands
title: "Guía rápida de OpenSSL: Certificados, CSR y PEM | LabEx"
description: "Examina certificados TLS locales con OpenSSL. Comprueba fechas, SAN, nombres y cadenas de confianza, verifica CSR y convierte PEM y DER."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# Guía rápida de OpenSSL

> [Laboratorio LabEx · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Examina certificados TLS locales con OpenSSL. Comprueba fechas, SAN, nombres y cadenas de confianza, verifica CSR y convierte PEM y DER.

## OpenSSL CLI

### Versión y ayuda

<!-- quick: openssl version -a -->

| Comando | Acción |
| --- | --- |
| `openssl version -a` | Detalles de compilación |
| `openssl list -providers` | Proveedores (3.0+) |
| `openssl x509 -help` | Opciones de certificados |
| `openssl verify -help` | Opciones de verificación |

## Certificado X.509

### Sujeto y emisor

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

Usa un certificado local `leaf.pem`. `-noout` omite el certificado codificado.

| Comando | Acción |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Sujeto y emisor |
| `openssl x509 -in leaf.pem -noout -serial` | Número de serie |
| `openssl x509 -in leaf.pem -noout -text` | Todos los campos |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | Huella SHA-256 |

### SAN y nombre de host

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Comando | Acción |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | Solo nombre DNS |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
¿Qué opción muestra los SAN del certificado?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Caducidad

### Comprobar fechas

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Comando | Acción |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Plazo en segundos

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

`-checkend` devuelve un valor distinto de cero si caduca en el plazo. Cero no acredita confianza.

| Comando | Acción |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
¿Qué intervalo de `-checkend` cubre una semana?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## Verificar una cadena TLS

### CA raíz e intermedio

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Usa una raíz fiable en `ca.pem`. Si firmó un intermediario, añádelo con `-untrusted` como en el ejemplo.

| Comando | Acción |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | CA directa |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Mostrar cadena |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | Uso de servidor TLS |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR y formatos

### Solicitud de firma

<!-- quick: openssl req -in req.pem -noout -verify -->

| Comando | Acción |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Sujeto |
| `openssl req -in req.pem -noout -text` | Detalles CSR |
| `openssl req -in req.pem -noout -verify` | Firma CSR |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Comando | Acción |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
¿Qué opción indica certificados CA de confianza?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

La primera aporta raíces fiables, la segunda completa la cadena.
:::

## Enlaces relacionados

[OpenSSL referencia](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Hoja de trucos de comandos Ubuntu](./linux.md)
- [Guía rápida de subnetting](./subnetting.md)
- [Hoja de Trucos de DevOps](./devops.md)
