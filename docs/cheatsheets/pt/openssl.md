---
reference: commands
title: "Guia rápido de OpenSSL: Certificados, CSR e PEM | LabEx"
description: "Inspecione certificados TLS locais com OpenSSL. Confira validade, SAN, nomes, cadeia de confiança e CSR. Converta PEM e DER."
pdfUrl: '/cheatsheets/pdf/openssl-cheatsheet.pdf'
---

# Guia rápido de OpenSSL

> [Laboratório LabEx · TLS](https://labex.io/tutorials/inspect-ssl-certificates-663389)
>
> Inspecione certificados TLS locais com OpenSSL. Confira validade, SAN, nomes, cadeia de confiança e CSR. Converta PEM e DER.

## OpenSSL CLI

### Versão e ajuda

<!-- quick: openssl version -a -->

| Comando | Ação |
| --- | --- |
| `openssl version -a` | Detalhes da compilação |
| `openssl list -providers` | Provedores (3.0+) |
| `openssl x509 -help` | Opções de certificados |
| `openssl verify -help` | Opções de verificação |

## Certificado X.509

### Titular e emissor

<!-- quick: openssl x509 -in leaf.pem -noout -subject -issuer -->

Use o certificado local `leaf.pem`. `-noout` omite o certificado codificado.

| Comando | Ação |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -subject -issuer` | Titular e emissor |
| `openssl x509 -in leaf.pem -noout -serial` | Número de série |
| `openssl x509 -in leaf.pem -noout -text` | Todos os campos |
| `openssl x509 -in leaf.pem -noout -fingerprint -sha256` | Impressão SHA-256 |

### SAN e nome do host

<!-- quick: openssl x509 -in leaf.pem -noout -ext subjectAltName -->

| Comando | Ação |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -ext subjectAltName` | Subject Alternative Name (SAN) |
| `openssl x509 -in leaf.pem -noout -checkhost example.org` | Só nome DNS |
| `openssl x509 -in leaf.pem -noout -ext keyUsage` | Key Usage |
| `openssl x509 -in leaf.pem -noout -ext extendedKeyUsage` | Extended Key Usage |

:::quiz openssl-san
Qual opção exibe as entradas SAN?

- [ ] `-serial`
- [x] `-ext subjectAltName`
- [ ] `-dates`
- [ ] `-issuer`

`SAN` = `Subject Alternative Name`.
:::

## Validade

### Conferir datas

<!-- quick: openssl x509 -in leaf.pem -noout -dates -->

| Comando | Ação |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -dates` | notBefore + notAfter |
| `openssl x509 -in leaf.pem -noout -startdate` | notBefore |
| `openssl x509 -in leaf.pem -noout -enddate` | notAfter |

### Prazo em segundos

<!-- quick: openssl x509 -in leaf.pem -noout -checkend 604800 -->

`-checkend` retorna valor diferente de zero se expirar no prazo. Zero não comprova confiança.

| Comando | Ação |
| --- | --- |
| `openssl x509 -in leaf.pem -noout -checkend 86400` | 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 604800` | 7 x 24 h |
| `openssl x509 -in leaf.pem -noout -checkend 2592000` | 30 x 24 h |

:::quiz openssl-week
Qual intervalo de `-checkend` equivale a uma semana?

- [ ] `7`
- [ ] `86400`
- [x] `604800`
- [ ] `2592000`

`7 * 24 * 60 * 60 = 604800`.
:::

## Verificar cadeia TLS

### CA raiz e intermediário

<!-- quick: openssl verify -CAfile ca.pem leaf.pem -->

Use uma raiz confiável em `ca.pem`. Se houver intermediário, forneça-o com `-untrusted` como no exemplo.

| Comando | Ação |
| --- | --- |
| `openssl verify -CAfile ca.pem leaf.pem` | CA direta |
| `openssl verify -show_chain -CAfile ca.pem leaf.pem` | Mostrar cadeia |
| `openssl verify -purpose sslserver -CAfile ca.pem leaf.pem` | Uso de servidor TLS |

```bash
openssl verify -CAfile ca.pem -untrusted intermediate.pem \
  -purpose sslserver -verify_hostname example.org leaf.pem
```

## CSR e formatos

### Pedido de assinatura

<!-- quick: openssl req -in req.pem -noout -verify -->

| Comando | Ação |
| --- | --- |
| `openssl req -in req.pem -noout -subject` | Titular |
| `openssl req -in req.pem -noout -text` | Detalhes CSR |
| `openssl req -in req.pem -noout -verify` | Assinatura CSR |

### PEM / DER

<!-- quick: openssl x509 -in leaf.pem -outform DER -out leaf.der -->

| Comando | Ação |
| --- | --- |
| `openssl x509 -in leaf.pem -outform DER -out leaf.der` | PEM -> DER |
| `openssl x509 -inform DER -in leaf.der -out copy.pem` | DER -> PEM |

:::quiz openssl-trust
Qual opção fornece as CAs confiáveis?

- [ ] `-checkend`
- [ ] `-subject`
- [x] `-CAfile`
- [ ] `-serial`

A primeira define âncoras de confiança, a segunda completa a cadeia.
:::

## Links relacionados

[OpenSSL referência](https://docs.openssl.org/3.5/man1/openssl-x509/)

- [Folha de consulta de comandos Ubuntu](./linux.md)
- [Guia rápido de sub-redes](./subnetting.md)
- [Folha de Dicas DevOps](./devops.md)
