---
reference: commands
title: "Guía rápida de Conda: Entornos y paquetes | LabEx"
description: "Crea y activa entornos Conda, fija Python, instala paquetes, exporta environment.yml y recupera revisiones."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Guía rápida de Conda

> [Laboratorio LabEx · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Crea y activa entornos Conda, fija Python, instala paquetes, exporta environment.yml y recupera revisiones.

## Entornos Conda

### Crear y listar

<!-- quick: conda create -n demo python=3.12 -->

| Comando | Acción |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = activo |
| `conda info` | Plataforma y rutas |

### Activar o ejecutar

<!-- quick: conda activate demo -->

| Comando | Acción |
| --- | --- |
| `conda activate demo` | Cambiar a demo |
| `python -c "import sys; print(sys.executable)"` | Ruta de Python |
| `conda deactivate` | Salir del entorno |
| `conda run -n demo python -V` | Sin activar |

:::quiz conda-run
¿Cómo ver la versión de Python de demo sin cambiar de entorno?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Paquetes y canales

### Revisar antes de instalar

<!-- quick: conda install -n demo numpy --dry-run -->

| Comando | Acción |
| --- | --- |
| `conda config --show channels` | Orden de canales |
| `conda search -c conda-forge numpy` | Incluir conda-forge |
| `conda install -n demo numpy --dry-run` | Prever cambios |

### Instalar y actualizar

<!-- quick: conda install -n demo numpy pandas -->

| Comando | Acción |
| --- | --- |
| `conda install -n demo numpy pandas` | Instalar juntos |
| `conda list -n demo` | Paquetes instalados |
| `conda update -n demo numpy` | Actualizar NumPy |
| `conda remove -n demo pandas --dry-run` | Simular eliminación |

:::quiz conda-preview
¿Qué opción simula la instalación?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Exportar y recrear

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

Para otro sistema, empieza con los paquetes solicitados. Revisa rutas locales y compilaciones antes de compartir.

| Comando | Acción |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Requisitos solicitados |
| `conda env export -n demo > full.yml` | YAML completo |
| `conda env create -n copy -f environment.yml` | Crear copy |
| `conda env update -n copy -f environment.yml` | Actualizar copy |

### Misma plataforma

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Comando | Acción |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Builds exactas de Conda |
| `conda create -n replica --file specs.txt` | Recrear paquetes |

La lista explícita cubre Conda. Registra aparte los paquetes exclusivos de pip.

## Historial

### Revertir

<!-- quick: conda list -n demo --revisions -->

| Comando | Acción |
| --- | --- |
| `conda list -n demo --revisions` | Buscar revisión |
| `conda install -n demo --revision 1 --dry-run` | Prever revisión 1 |
| `conda install -n demo --revision 1` | Restaurar si existe |

:::quiz conda-share
¿Qué opción omite las dependencias automáticas?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

Usa solicitudes explícitas del historial.
:::

## Enlaces relacionados

[Conda referencia](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Hoja de Trucos de Python](./python.md)
- [Hoja de Trucos de Ciencia de Datos](./datascience.md)
- [Hoja de Trucos de NumPy](./numpy.md)
