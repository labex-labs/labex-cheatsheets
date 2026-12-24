---
reference: commands
title: "Conda Cheat Sheet: Environments & Packages | LabEx"
description: "Create and activate Conda environments, pin Python versions, install packages, export environment.yml and restore a previous revision."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Conda Cheat Sheet

> [LabEx lab · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Create and activate Conda environments, pin Python versions, install packages, export environment.yml and restore a previous revision.

## Conda environments

### Create and list

<!-- quick: conda create -n demo python=3.12 -->

| Command | Task |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = active |
| `conda info` | Platform and paths |

### Activate or run

<!-- quick: conda activate demo -->

| Command | Task |
| --- | --- |
| `conda activate demo` | Switch to demo |
| `python -c "import sys; print(sys.executable)"` | Python path |
| `conda deactivate` | Leave current environment |
| `conda run -n demo python -V` | Without activation |

:::quiz conda-run
How do you print the Python version in demo without switching environments?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Packages and channels

### Inspect before installing

<!-- quick: conda install -n demo numpy --dry-run -->

| Command | Task |
| --- | --- |
| `conda config --show channels` | Channel order |
| `conda search -c conda-forge numpy` | Include conda-forge |
| `conda install -n demo numpy --dry-run` | Preview changes |

### Install and update

<!-- quick: conda install -n demo numpy pandas -->

| Command | Task |
| --- | --- |
| `conda install -n demo numpy pandas` | Install together |
| `conda list -n demo` | Installed packages |
| `conda update -n demo numpy` | Update NumPy |
| `conda remove -n demo pandas --dry-run` | Preview removal |

:::quiz conda-preview
Which flag previews the install plan without applying it?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Export and recreate

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

For another OS, start with requested packages. Check the YAML for local paths and unavailable builds before sharing.

| Command | Task |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Requested specs |
| `conda env export -n demo > full.yml` | Full YAML |
| `conda env create -n copy -f environment.yml` | Create copy |
| `conda env update -n copy -f environment.yml` | Update copy |

### Same platform

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Command | Task |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Exact Conda builds |
| `conda create -n replica --file specs.txt` | Recreate packages |

Explicit lists cover Conda builds. Record packages installed only through pip separately.

## Revision history

### Rollback

<!-- quick: conda list -n demo --revisions -->

| Command | Task |
| --- | --- |
| `conda list -n demo --revisions` | Find revision ID |
| `conda install -n demo --revision 1 --dry-run` | Preview revision 1 |
| `conda install -n demo --revision 1` | Restore if listed |

:::quiz conda-share
Which export option omits automatically resolved dependencies?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

`--from-history` uses explicit requests from Conda history.
:::

## Relevant Links

[Conda reference](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Python Cheat Sheet](./python.md)
- [Data Science Cheat Sheet](./datascience.md)
- [NumPy Cheat Sheet](./numpy.md)
