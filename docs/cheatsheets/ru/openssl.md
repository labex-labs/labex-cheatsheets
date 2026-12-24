---
reference: commands
title: "Шпаргалка по OpenSSL: Сертификаты, CSR и PEM | LabEx"
description: "Проверяйте срок действия, SAN, имя узла, цепочку доверия и CSR в OpenSSL. Преобразуйте сертификаты TLS между PEM и DER."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# Шпаргалка по OpenSSL

> [Практика LabEx · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Проверяйте срок действия, SAN, имя узла, цепочку доверия и CSR в OpenSSL. Преобразуйте сертификаты TLS между PEM и DER.

## OpenSSL CLI

### Версия и справка

<!-- quick: openssl version -a -->

| Команда | Действие |
| --- | --- |
| `openssl version -a` | Данные сборки |
| `openssl list -providers` | Провайдеры (3.0+) |
| `openssl x509 -help` | Параметры сертификата |
| `openssl verify -help` | Параметры проверки |

## Сертификат X.509

### Субъект и издатель

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

`leaf.pem` — локальный сертификат сервера. `-noout` скрывает закодированный сертификат.

| Команда | Действие |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Субъект и издатель |
| `openssl x509 -in leaf.pem -noout -serial` | Серийный номер |
| `openssl x509 -in leaf.pem -noout -text` | Все поля |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | Отпечаток SHA-256 |

### SAN и имя узла

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Команда | Действие |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | Только имя DNS |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
Как вывести записи SAN сертификата?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Срок действия

### Проверка дат

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Команда | Действие |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Интервал в секундах

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

При истечении срока в интервале `-checkend` вернёт ненулевой код. Ноль не доказывает доверие.

| Команда | Действие |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
Какой интервал `-checkend` равен неделе?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## Проверка цепочки TLS

### Корневой и промежуточный УЦ

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Поместите доверенный корень в `ca.pem`. Промежуточный сертификат добавьте через `-untrusted` как в примере.

| Команда | Действие |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | Прямая подпись |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Показать цепочку |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | Назначение сервера TLS |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR и форматы

### Запрос на подпись

<!-- quick: openssl req -in req.pem -noout -verify -->

| Команда | Действие |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Субъект |
| `openssl req -in req.pem -noout -text` | Детали CSR |
| `openssl req -in req.pem -noout -verify` | Подпись CSR |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Команда | Действие |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
Как передать доверенные сертификаты УЦ?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

Первый задаёт доверие, второй дополняет цепочку.
:::

## Полезные ссылки

[OpenSSL справочник](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Шпаргалка по командам Ubuntu](./linux.md)
- [Шпаргалка по подсетям IPv4](./subnetting.md)
- [DevOps Шпаргалка](./devops.md)
