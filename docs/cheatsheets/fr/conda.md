---
reference: commands
title: "Aide-mémoire Conda : Environnements et paquets | LabEx"
description: "Créez et activez un environnement Conda, fixez Python, installez des paquets, exportez environment.yml et restaurez une révision."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Aide-mémoire Conda

> [TP LabEx · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Créez et activez un environnement Conda, fixez Python, installez des paquets, exportez environment.yml et restaurez une révision.

## Environnements Conda

### Créer et lister

<!-- quick: conda create -n demo python=3.12 -->

| Commande | Action |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = actif |
| `conda info` | Plateforme et chemins |

### Activer ou exécuter

<!-- quick: conda activate demo -->

| Commande | Action |
| --- | --- |
| `conda activate demo` | Passer à demo |
| `python -c "import sys; print(sys.executable)"` | Chemin de Python |
| `conda deactivate` | Quitter l’environnement |
| `conda run -n demo python -V` | Sans activation |

:::quiz conda-run
Comment afficher la version de Python de demo sans changer d’environnement ?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Paquets et canaux

### Vérifier avant installation

<!-- quick: conda install -n demo numpy --dry-run -->

| Commande | Action |
| --- | --- |
| `conda config --show channels` | Ordre des canaux |
| `conda search -c conda-forge numpy` | Inclure conda-forge |
| `conda install -n demo numpy --dry-run` | Prévisualiser les changements |

### Installer et mettre à jour

<!-- quick: conda install -n demo numpy pandas -->

| Commande | Action |
| --- | --- |
| `conda install -n demo numpy pandas` | Installer ensemble |
| `conda list -n demo` | Paquets installés |
| `conda update -n demo numpy` | Mettre à jour NumPy |
| `conda remove -n demo pandas --dry-run` | Simuler le retrait |

:::quiz conda-preview
Quelle option simule l’installation ?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Exporter et recréer

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

Pour un autre système, partez des paquets demandés. Vérifiez chemins locaux et versions disponibles avant partage.

| Commande | Action |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Spécifications demandées |
| `conda env export -n demo > full.yml` | YAML complet |
| `conda env create -n copy -f environment.yml` | Créer copy |
| `conda env update -n copy -f environment.yml` | Actualiser copy |

### Même plateforme

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Commande | Action |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Builds Conda exacts |
| `conda create -n replica --file specs.txt` | Recréer les paquets |

La liste explicite couvre Conda. Notez séparément les paquets installés uniquement par pip.

## Historique

### Restauration

<!-- quick: conda list -n demo --revisions -->

| Commande | Action |
| --- | --- |
| `conda list -n demo --revisions` | Identifier la révision |
| `conda install -n demo --revision 1 --dry-run` | Simuler la révision 1 |
| `conda install -n demo --revision 1` | Restaurer si disponible |

:::quiz conda-share
Quelle option omet les dépendances automatiques ?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

Les demandes explicites sont lues dans l’historique.
:::

## Liens utiles

[Conda référence](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Feuille de triche Python](./python.md)
- [Feuille de triche en science des données](./datascience.md)
- [Feuille de triche NumPy](./numpy.md)
