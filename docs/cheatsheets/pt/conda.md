---
reference: commands
title: "Guia rápido de Conda: Ambientes e pacotes | LabEx"
description: "Crie e ative ambientes Conda, escolha a versão do Python, instale pacotes, exporte environment.yml e restaure revisões."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Guia rápido de Conda

> [Laboratório LabEx · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Crie e ative ambientes Conda, escolha a versão do Python, instale pacotes, exporte environment.yml e restaure revisões.

## Ambientes Conda

### Criar e listar

<!-- quick: conda create -n demo python=3.12 -->

| Comando | Ação |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = ativo |
| `conda info` | Plataforma e caminhos |

### Ativar ou executar

<!-- quick: conda activate demo -->

| Comando | Ação |
| --- | --- |
| `conda activate demo` | Mudar para demo |
| `python -c "import sys; print(sys.executable)"` | Caminho do Python |
| `conda deactivate` | Sair do ambiente |
| `conda run -n demo python -V` | Sem ativar |

:::quiz conda-run
Como consultar a versão do Python em demo sem trocar de ambiente?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Pacotes e canais

### Verificar antes da instalação

<!-- quick: conda install -n demo numpy --dry-run -->

| Comando | Ação |
| --- | --- |
| `conda config --show channels` | Ordem dos canais |
| `conda search -c conda-forge numpy` | Incluir conda-forge |
| `conda install -n demo numpy --dry-run` | Prévia das alterações |

### Instalar e atualizar

<!-- quick: conda install -n demo numpy pandas -->

| Comando | Ação |
| --- | --- |
| `conda install -n demo numpy pandas` | Instalar juntos |
| `conda list -n demo` | Pacotes instalados |
| `conda update -n demo numpy` | Atualizar NumPy |
| `conda remove -n demo pandas --dry-run` | Simular remoção |

:::quiz conda-preview
Qual opção simula a instalação?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Exportar e recriar

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

Para outro sistema, comece pelos pacotes solicitados. Confira caminhos locais e builds antes de compartilhar.

| Comando | Ação |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Pacotes solicitados |
| `conda env export -n demo > full.yml` | YAML completo |
| `conda env create -n copy -f environment.yml` | Criar copy |
| `conda env update -n copy -f environment.yml` | Atualizar copy |

### Mesma plataforma

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Comando | Ação |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Builds exatos do Conda |
| `conda create -n replica --file specs.txt` | Recriar pacotes |

A lista explícita cobre Conda. Registre à parte os pacotes instalados apenas via pip.

## Histórico

### Reverter

<!-- quick: conda list -n demo --revisions -->

| Comando | Ação |
| --- | --- |
| `conda list -n demo --revisions` | Encontrar revisão |
| `conda install -n demo --revision 1 --dry-run` | Simular revisão 1 |
| `conda install -n demo --revision 1` | Restaurar se existir |

:::quiz conda-share
Qual opção omite dependências automáticas?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

Usa solicitações explícitas do histórico.
:::

## Links relacionados

[Conda referência](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Folha de Dicas Python](./python.md)
- [Folha de Dicas de Ciência de Dados](./datascience.md)
- [NumPy Cheat Sheet](./numpy.md)
