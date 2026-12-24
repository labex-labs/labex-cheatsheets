---
reference: syntax
title: "Guia rápido de sub-redes: Máscara e CIDR | LabEx"
description: "Consulte as máscaras IPv4 de /0 a /32 e calcule a rede, o broadcast e a faixa de hosts com CIDR."
pdfUrl: '/cheatsheets/pdf/subnetting-cheatsheet.pdf'
---

# Guia rápido de sub-redes

> [Laboratório LabEx · IPv4](https://labex.io/tutorials/linux-perform-ip-subnetting-and-binary-conversion-in-the-linux-terminal-592782)
>
> Consulte as máscaras IPv4 de /0 a /32 e calcule a rede, o broadcast e a faixa de hosts com CIDR.

## Tabela de máscaras IPv4

### CIDR /24 – /32

`/p` conta os bits 1 iniciais. O total inclui todos os endereços do bloco.

| CIDR | Máscara | Endereços |
| --- | --- | --- |
| /24 | 255.255.255.0 | 256 |
| /25 | 255.255.255.128 | 128 |
| /26 | 255.255.255.192 | 64 |
| /27 | 255.255.255.224 | 32 |
| /28 | 255.255.255.240 | 16 |
| /29 | 255.255.255.248 | 8 |
| /30 | 255.255.255.252 | 4 |
| /31 | 255.255.255.254 | 2 |
| /32 | 255.255.255.255 | 1 |

:::quiz subnetting-mask
`/27` = ?

- [ ] `255.255.255.128`
- [ ] `255.255.255.192`
- [x] `255.255.255.224`
- [ ] `255.255.255.240`

`11111111.11111111.11111111.11100000`, `128 + 64 + 32 = 224`.
:::

### CIDR /16 – /23

| CIDR | Máscara | Endereços |
| --- | --- | --- |
| /16 | 255.255.0.0 | 65536 |
| /17 | 255.255.128.0 | 32768 |
| /18 | 255.255.192.0 | 16384 |
| /19 | 255.255.224.0 | 8192 |
| /20 | 255.255.240.0 | 4096 |
| /21 | 255.255.248.0 | 2048 |
| /22 | 255.255.252.0 | 1024 |
| /23 | 255.255.254.0 | 512 |

### CIDR /8 – /15

| CIDR | Máscara | Endereços |
| --- | --- | --- |
| /8 | 255.0.0.0 | 16777216 |
| /9 | 255.128.0.0 | 8388608 |
| /10 | 255.192.0.0 | 4194304 |
| /11 | 255.224.0.0 | 2097152 |
| /12 | 255.240.0.0 | 1048576 |
| /13 | 255.248.0.0 | 524288 |
| /14 | 255.252.0.0 | 262144 |
| /15 | 255.254.0.0 | 131072 |

### CIDR /0 – /7

| CIDR | Máscara | Endereços |
| --- | --- | --- |
| /0 | 0.0.0.0 | 4294967296 |
| /1 | 128.0.0.0 | 2147483648 |
| /2 | 192.0.0.0 | 1073741824 |
| /3 | 224.0.0.0 | 536870912 |
| /4 | 240.0.0.0 | 268435456 |
| /5 | 248.0.0.0 | 134217728 |
| /6 | 252.0.0.0 | 67108864 |
| /7 | 254.0.0.0 | 33554432 |

## Cálculo de sub-rede

### Número de hosts

<!-- quick: 2^(32 - p) -->

| Ação | Resultado |
| --- | --- |
| Bits de host | `32 - p` |
| Total de endereços | `2^(32 - p)` |
| LAN comum até /30 | `2^(32 - p) - 2` |
| Enlace ponto a ponto /31 | `2` |
| Rota de host /32 | `1` |

### Hosts disponíveis por sub-rede

| Ação | Resultado |
| --- | --- |
| /24 | `254` |
| /25 | `126` |
| /26 | `62` |
| /27 | `30` |
| /28 | `14` |
| /29 | `6` |
| /30 | `2` |

### 192.0.2.130/26

<!-- quick: 255.255.255.192 -->

Aplique E bit a bit com a máscara para achar a rede. Ponha todos os bits de host em 1 para o broadcast.

| Ação | Resultado |
| --- | --- |
| /26 = 8 + 8 + 8 + 2 | `255.255.255.192` |
| Tamanho do bloco | `256 - 192 = 64` |
| Último octeto | `130 AND 192 = 128` |
| Endereço de rede | `192.0.2.128` |
| Broadcast (128 + 64 - 1) | `192.0.2.191` |
| 62 hosts | `192.0.2.129 - 192.0.2.190` |

:::quiz subnetting-hosts
Quantos hosts cabem em uma LAN /26 comum?

- [ ] `30`
- [x] `62`
- [ ] `64`
- [ ] `126`

Seis bits dão 64 endereços. Reserve o primeiro e o último.
:::

## Limites dos blocos CIDR

### 10.4.37.9/20

<!-- quick: 255.255.240.0 -->

| Ação | Resultado |
| --- | --- |
| /20 | `255.255.240.0` |
| Passo do terceiro octeto | `256 - 240 = 16` |
| 16 x 2 = 32 | `32 <= 37 < 48` |
| 4096 IPs | `10.4.32.0 - 10.4.47.255` |

### 192.0.2.0/24 -> /26

<!-- quick: 2^(26 - 24) = 4 -->

| Ação | Resultado |
| --- | --- |
| Sub-redes iguais | `2^(26 - 24) = 4` |
| .0 – .63 | `192.0.2.0/26` |
| .64 – .127 | `192.0.2.64/26` |
| .128 – .191 | `192.0.2.128/26` |
| .192 – .255 | `192.0.2.192/26` |

:::quiz subnetting-prefix
Menor sub-rede comum para 25 hosts?

- [ ] `/24`
- [ ] `/26`
- [x] `/27`
- [ ] `/28`

/27 -> 32 - 2 = 30. /28 -> 16 - 2 = 14.
:::

## Links relacionados

[Subnetting referência](https://www.rfc-editor.org/rfc/rfc4632) · [RFC 3021 · IPv4 /31](https://www.rfc-editor.org/rfc/rfc3021)

- [Folha de consulta de comandos Ubuntu](./linux.md)
- [Folha de Dicas CompTIA](./comptia.md)
- [Guia rápido de OpenSSL](./openssl.md)
