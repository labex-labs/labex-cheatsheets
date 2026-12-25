---
reference: commands
title: 'Hoja de trucos de comandos Git | LabEx'
description: 'Revisa los cambios antes de hacer un commit, compara ramas, consulta el historial y retira archivos del área de preparación sin perder tus cambios.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Hoja de trucos de comandos Git

> [Practica comandos Git con laboratorios prácticos](https://labex.io/es/learn/git)
>
> Use esta hoja de trucos de comandos Git como referencia rápida para tareas diarias de control de versiones. Cubre configuración de repositorios, staging, commits, ramas, merges, rebases, remotos, stashes, historial, comandos para deshacer y flujos de colaboración en GitHub.

## Configuración e Inicialización del Repositorio

### Inicializar Repositorio: `git init`

| Comando | Acción |
| --- | --- |
| `git init` | Inicializar nuevo repositorio |
| `git init project-name` | Inicializar en nuevo directorio |
| `git init --bare` | Inicializar repositorio "bare" (sin directorio de trabajo) |
| `git init --template=path` | Usar directorio de plantilla personalizado |

### Clonar Repositorio: `git clone`

| Comando | Acción |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Clonar vía HTTPS |
| `git clone git@github.com:user/repo.git` | Clonar vía SSH |
| `git clone repo.git nombre-local` | Clonar con nombre personalizado |
| `git clone --depth 1 repo.git` | Clonar superficial (solo el último commit) |

### Configuración Global: `git config`

| Comando | Acción |
| --- | --- |
| `git config --global user.name "Tu Nombre"` | Nombre del autor |
| `git config --global user.email "tu.email@example.com"` | Correo del autor |
| `git config --global init.defaultBranch main` | Rama predeterminada |
| `git config --list` | Ver todas las configuraciones |

### Configuración Local: `git config --local`

| Comando | Acción |
| --- | --- |
| `git config user.name "Nombre del Proyecto"` | Establecer solo para el repo actual |
| `git config user.email "proyecto@example.com"` | Email específico del proyecto |

### Gestión de Remotos: `git remote`

| Comando | Acción |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Añadir remoto |
| `git remote -v` | Listar todos los remotos con URLs |
| `git remote show origin` | Mostrar información detallada del remoto |
| `git remote rename origin upstream` | Renombrar remoto |
| `git remote remove upstream` | Eliminar remoto |

### Almacenamiento de Credenciales: `git config credential`

| Comando | Acción |
| --- | --- |
| `git config --global credential.helper cache` | Caché por 15 minutos |
| `git config --global credential.helper store` | Guardar en texto plano |
| `git config --global credential.helper 'cache --timeout=3600'` | Caché por 1 hora |

## Información y Estado del Repositorio

### Verificar Estado: `git status`

<!-- quick: git status -sb -->

| Comando | Acción |
| --- | --- |
| `git status` | Información de estado completa |
| `git status -s` | Formato de estado corto |
| `git status --porcelain` | Formato legible por máquina |
| `git status --ignored` | Mostrar también archivos ignorados |

### Ver Diferencias: `git diff`

<!-- quick: git diff -->

| Comando | Acción |
| --- | --- |
| `git diff` | Cambios en el directorio de trabajo vs staging |
| `git diff --staged` | Cambios en staging vs último commit |
| `git diff HEAD` | Todos los cambios no confirmados |
| `git diff file.txt` | Cambios en un archivo específico |

### Ver Historial: `git log`

<!-- quick: git log --oneline -10 -->

| Comando | Acción |
| --- | --- |
| `git log` | Historial de commits completo |
| `git log --oneline` | Formato condensado de una sola línea |
| `git log -5` | Mostrar los últimos 5 commits |
| `git log --graph --all` | Gráfico visual de ramas |

## Preparación y Confirmación de Cambios

### Preparar Archivos: `git add`

| Comando | Acción |
| --- | --- |
| `git add file.txt` | Preparar archivo específico |
| `git add .` | Preparar todos los cambios en el directorio actual |
| `git add -A` | Preparar todos los cambios (incluyendo eliminaciones) |
| `git add *.js` | Preparar todos los archivos JavaScript |
| `git add -p` | Preparación interactiva (modo parche) |

### Confirmar Cambios: `git commit`

| Comando | Acción |
| --- | --- |
| `git commit -m "Añadir autenticación de usuario"` | Commit con mensaje |
| `git commit -a -m "Actualizar documentación"` | Preparar y confirmar archivos modificados |
| `git commit --amend` | Modificar el último commit |
| `git commit --no-edit --amend` | Modificar sin cambiar el mensaje |

:::quiz git-commit-1
¿Qué hace `git commit -m "message"`?

- [x] Crea un nuevo commit con el mensaje especificado
- [ ] Prepara todos los cambios en el directorio de trabajo
- [ ] Envía los cambios al repositorio remoto
- [ ] Crea una nueva rama

El comando `git commit -m` crea un nuevo commit con los cambios preparados y los guarda en el historial del repositorio con el mensaje proporcionado. No envía al remoto ni crea ramas.
:::

### Despreparar Archivos: `git reset`

<!-- quick: git restore --staged README.md -->

| Comando | Acción |
| --- | --- |
| `git reset file.txt` | Despreparar archivo específico |
| `git reset` | Despreparar todos los archivos |
| `git reset --soft HEAD~1` | Deshacer último commit, mantener cambios preparados |
| `git reset --hard HEAD~1` | Deshacer último commit, descartar cambios |

### Descartar Cambios: `git checkout` / `git restore`

| Comando | Acción |
| --- | --- |
| `git checkout -- file.txt` | Descartar cambios en archivo (sintaxis antigua) |
| `git restore file.txt` | Descartar cambios en archivo (nueva sintaxis) |
| `git restore --staged file.txt` | Despreparar archivo (nueva sintaxis) |
| `git checkout .` | Descartar todos los cambios no confirmados |

## Operaciones de Ramas (Branches)

### Listar Ramas: `git branch`

<!-- quick: git branch -a -->

| Comando | Acción |
| --- | --- |
| `git branch` | Listar ramas locales |
| `git branch -a` | Listar todas las ramas (locales y remotas) |
| `git branch -r` | Listar solo ramas remotas |
| `git branch -v` | Mostrar el último commit en cada rama |

### Crear y Cambiar: `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| Comando | Acción |
| --- | --- |
| `git checkout -b feature-branch` | Crear y cambiar a nueva rama |
| `git switch -c feature-branch` | Crear y cambiar (nueva sintaxis) |
| `git checkout main` | Cambiar a rama existente |
| `git switch main` | Cambiar a rama existente (nueva sintaxis) |

:::quiz git-branch-1
¿Qué hace `git checkout -b feature-branch`?

- [ ] Elimina la rama feature-branch
- [x] Crea una nueva rama llamada feature-branch y cambia a ella
- [ ] Fusiona feature-branch en la rama actual
- [ ] Muestra el historial de commits de feature-branch

El flag `-b` crea una nueva rama, y `checkout` cambia a ella. Este comando combina ambas operaciones: crear la rama y cambiar inmediatamente a ella.
:::

### Fusionar Ramas: `git merge`

| Comando | Acción |
| --- | --- |
| `git merge feature-branch` | Fusionar feature-branch en la rama actual |
| `git merge --no-ff feature-branch` | Fusión forzada (sin fast-forward) |
| `git merge --squash feature-branch` | Aplastar commits antes de fusionar |

### Eliminar Ramas: `git branch -d`

| Comando | Acción |
| --- | --- |
| `git branch -d feature-branch` | Eliminar rama fusionada |
| `git branch -D feature-branch` | Eliminar rama no fusionada forzosamente |
| `git push origin --delete feature-branch` | Eliminar rama remota |

## Operaciones de Repositorio Remoto

### Obtener Actualizaciones: `git fetch`

<!-- quick: git fetch origin -->

| Comando | Acción |
| --- | --- |
| `git fetch` | Obtener del remoto por defecto |
| `git fetch origin` | Obtener de un remoto específico |
| `git fetch --all` | Obtener de todos los remotos |
| `git fetch origin main` | Obtener rama específica |

### Traer Cambios: `git pull`

| Comando | Acción |
| --- | --- |
| `git pull` | Traer desde la rama de seguimiento |
| `git pull origin main` | Traer desde rama remota específica |
| `git pull --rebase` | Traer usando rebase en lugar de merge |
| `git pull --ff-only` | Solo fast-forward, sin commits de fusión |

:::quiz git-pull-1
¿Cuál es la diferencia entre `git fetch` y `git pull`?

- [ ] No hay diferencia; hacen lo mismo
- [ ] git fetch envía cambios, git pull descarga cambios
- [x] git fetch descarga cambios sin fusionar, git pull descarga y fusiona cambios
- [ ] git fetch funciona con repos locales, git pull funciona con repos remotos

`git fetch` descarga cambios del repositorio remoto pero no los fusiona en tu rama actual. `git pull` realiza ambas operaciones: obtiene los cambios y luego los fusiona en tu rama actual.
:::

### Enviar Cambios: `git push`

| Comando | Acción |
| --- | --- |
| `git push` | Enviar a la rama de seguimiento |
| `git push origin main` | Enviar a rama remota específica |
| `git push -u origin feature` | Enviar y establecer seguimiento (upstream) |
| `git push --force-with-lease` | Empujar forzadamente de forma segura |

:::quiz git-push-1
¿Qué hace `git push -u origin feature`?

- [ ] Elimina la rama feature del remoto
- [ ] Trae cambios desde la rama feature
- [ ] Fusiona la rama feature en main
- [x] Envía la rama feature a origin y establece el seguimiento

El flag `-u` (o `--set-upstream`) envía la rama al repositorio remoto y establece el seguimiento, por lo que los futuros comandos `git push` y `git pull` sabrán qué rama remota usar.
:::

### Seguir Ramas Remotas: `git branch --track`

| Comando | Acción |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Establecer seguimiento |
| `git checkout -b local-branch origin/remote-branch` | Seguir rama remota |

## Stashing y Almacenamiento Temporal

### Guardar Cambios Temporalmente: `git stash`

| Comando | Acción |
| --- | --- |
| `git stash` | Guardar cambios actuales |
| `git stash save "Trabajo en progreso en la característica X"` | Guardar con mensaje |
| `git stash -u` | Incluir archivos no rastreados |
| `git stash --keep-index` | Guardar solo cambios no preparados |

### Listar Stashes: `git stash list`

<!-- quick: git stash list -->

| Comando | Acción |
| --- | --- |
| `git stash list` | Mostrar todos los stashes |
| `git stash show` | Mostrar cambios en el último stash |
| `git stash show stash@{1}` | Mostrar cambios en un stash específico |

### Aplicar Stashes: `git stash apply`

| Comando | Acción |
| --- | --- |
| `git stash apply` | Aplicar el último stash |
| `git stash apply stash@{1}` | Aplicar stash específico |
| `git stash pop` | Aplicar y eliminar el último stash |
| `git stash drop` | Eliminar el último stash |
| `git stash branch new-branch stash@{1}` | Crear rama a partir de un stash |
| `git stash clear` | Eliminar todos los stashes |

:::quiz git-stash-1
¿Cuál es la diferencia entre `git stash apply` y `git stash pop`?

- [ ] git stash apply elimina el stash, git stash pop lo mantiene
- [x] git stash apply mantiene el stash, git stash pop lo elimina después de aplicarlo
- [ ] git stash apply funciona con repos remotos, git stash pop funciona localmente
- [ ] No hay diferencia; hacen lo mismo

`git stash apply` restaura los cambios guardados pero mantiene el stash en la lista. `git stash pop` aplica el stash y luego lo elimina de la lista, lo cual es útil cuando ya no necesitas el stash.
:::

## Análisis de Historial y Logs

### Ver Historial de Commits: `git log`

| Comando | Acción |
| --- | --- |
| `git log --oneline --graph --all` | Historial visual de ramas |
| `git log --author="John Doe"` | Commits de un autor específico |
| `git log --since="2 weeks ago"` | Commits recientes |
| `git log --grep="bug fix"` | Buscar en mensajes de commit |

### Culpar y Anotar: `git blame`

| Comando | Acción |
| --- | --- |
| `git blame file.txt` | Mostrar autoría línea por línea |
| `git blame -L 10,20 file.txt` | Culpar líneas específicas |
| `git annotate file.txt` | Alternativa a blame |

### Buscar en el Repositorio: `git grep`

| Comando | Acción |
| --- | --- |
| `git grep "function"` | Buscar texto en archivos rastreados |
| `git grep -n "TODO"` | Buscar con números de línea |
| `git grep --cached "bug"` | Buscar en archivos preparados |

### Mostrar Detalles del Commit: `git show`

| Comando | Acción |
| --- | --- |
| `git show` | Mostrar detalles del último commit |
| `git show HEAD~1` | Mostrar commit anterior |
| `git show abc123` | Mostrar commit específico por hash |
| `git show --stat` | Mostrar commit con estadísticas de archivos |

## Deshacer Cambios y Edición de Historial

### Revertir Commits: `git revert`

| Comando | Acción |
| --- | --- |
| `git revert HEAD` | Revertir el último commit |
| `git revert abc123` | Revertir commit específico |
| `git revert HEAD~3..HEAD` | Revertir rango de commits |
| `git revert --no-commit abc123` | Revertir sin commit automático |

### Restablecer Historial: `git reset`

| Comando | Acción |
| --- | --- |
| `git reset --soft HEAD~1` | Deshacer commit, mantener cambios preparados |
| `git reset --mixed HEAD~1` | Deshacer commit y staging |
| `git reset --hard HEAD~1` | Deshacer commit, staging y directorio de trabajo |

### Rebase Interactivo: `git rebase -i`

| Comando | Acción |
| --- | --- |
| `git rebase -i HEAD~3` | Rebase interactivo de los últimos 3 commits |
| `git rebase -i main` | Rebase de la rama actual sobre main |
| `git rebase --continue` | Continuar después de resolver conflictos |
| `git rebase --abort` | Cancelar operación de rebase |

### Cherry-pick: `git cherry-pick`

| Comando | Acción |
| --- | --- |
| `git cherry-pick abc123` | Aplicar commit específico a la rama actual |
| `git cherry-pick abc123..def456` | Aplicar rango de commits |
| `git cherry-pick -n abc123` | Cherry-pick sin confirmar |

## Resolución de Conflictos

### Conflictos de Fusión: Proceso de Resolución

| Comando | Acción |
| --- | --- |
| `git status` | Verificar archivos en conflicto |
| `git add resolved-file.txt` | Marcar archivo como resuelto |
| `git commit` | Completar la fusión |
| `git merge --abort` | Cancelar fusión y volver al estado anterior |

### Herramientas de Fusión: `git mergetool`

| Comando | Acción |
| --- | --- |
| `git mergetool` | Lanzar herramienta de fusión por defecto |
| `git config --global merge.tool vimdiff` | Establecer herramienta de fusión por defecto |
| `git mergetool --tool=meld` | Usar herramienta específica para esta fusión |

### Marcadores de Conflicto: Entender el Formato

Interpreta los marcadores de conflicto de Git en los archivos.

```text
<<<<<<< HEAD
Contenido de la rama actual
=======
Contenido de la rama entrante
>>>>>>> feature-branch
```

Después de editar el archivo para resolver:

```bash
git add conflicted-file.txt
git commit
```

### Herramientas de Diferencia: `git difftool`

| Comando | Acción |
| --- | --- |
| `git difftool` | Lanzar herramienta de diferencia para cambios |
| `git config --global diff.tool vimdiff` | Establecer herramienta de diferencia por defecto |

## Etiquetado y Lanzamientos (Releases)

### Crear Etiquetas: `git tag`

| Comando | Acción |
| --- | --- |
| `git tag v1.0` | Crear etiqueta ligera (lightweight) |
| `git tag -a v1.0 -m "Lanzamiento Versión 1.0"` | Crear etiqueta anotada |
| `git tag -a v1.0 abc123` | Etiquetar commit específico |
| `git tag -s v1.0` | Crear etiqueta firmada |

### Listar y Mostrar Etiquetas: `git tag -l`

| Comando | Acción |
| --- | --- |
| `git tag` | Listar todas las etiquetas |
| `git tag -l "v1.*"` | Listar etiquetas que coinciden con un patrón |
| `git show v1.0` | Mostrar detalles de la etiqueta |

### Enviar Etiquetas: `git push --tags`

| Comando | Acción |
| --- | --- |
| `git push origin v1.0` | Enviar etiqueta específica |
| `git push --tags` | Enviar todas las etiquetas |
| `git push origin --tags` | Enviar todas las etiquetas a un remoto específico |

### Eliminar Etiquetas: `git tag -d`

| Comando | Acción |
| --- | --- |
| `git tag -d v1.0` | Eliminar etiqueta local |
| `git push origin --delete tag v1.0` | Eliminar etiqueta remota |
| `git push origin :refs/tags/v1.0` | Sintaxis alternativa de eliminación |

## Configuración y Alias de Git

### Ver Configuración: `git config --list`

| Comando | Acción |
| --- | --- |
| `git config --list` | Mostrar todas las configuraciones |
| `git config --global --list` | Mostrar solo configuraciones globales |
| `git config --local --list` | Mostrar configuraciones específicas del repositorio |
| `git config user.name` | Mostrar configuración específica |

### Crear Alias: `git config alias`

| Comando | Acción |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Alias Avanzados: Comandos Complejos

| Comando | Acción |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Configuración del Editor: `git config core.editor`

| Comando | Acción |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Rendimiento y Optimización

### Mantenimiento del Repositorio: `git gc`

| Comando | Acción |
| --- | --- |
| `git gc` | Recolección de basura estándar |
| `git gc --aggressive` | Optimización más exhaustiva |
| `git gc --auto` | Ejecutar solo si es necesario |
| `git fsck` | Verificar integridad del repositorio |

### Manejo de Archivos Grandes: `git lfs`

| Comando | Acción |
| --- | --- |
| `git lfs install` | Instalar LFS en el repositorio |
| `git lfs track "*.pdf"` | Rastrear archivos PDF con LFS |
| `git lfs ls-files` | Listar archivos rastreados por LFS |
| `git lfs migrate import --include="*.zip"` | Migrar archivos existentes |

### Clonaciones Superficiales: Reducción del Tamaño del Repositorio

| Comando | Acción |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Solo el último commit |
| `git clone --depth 10 repo.git` | Últimos 10 commits |
| `git fetch --unshallow` | Convertir superficial a completo |

### Checkout Disperso (Sparse Checkout): Trabajar con Subdirectorios

Extrae solo partes específicas de repositorios grandes.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Aplicar sparse checkout
git read-tree -m -u HEAD
```

## Instalación y Configuración de Git

### Gestores de Paquetes: `apt`, `yum`, `brew`

| Comando | Acción |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS con Homebrew |
| `winget install Git.Git` | Windows con winget |

### Descarga e Instalación: Instaladores Oficiales

| Comando | Acción |
| --- | --- |
| `git --version` | Verificar instalación |
| `which git` | Mostrar ruta del ejecutable de Git |

Descargar desde [git-scm.com](https://git-scm.com/downloads)

### Configuración Inicial: Configuración del Usuario

| Comando | Acción |
| --- | --- |
| `git config --global user.name "Tu Nombre Completo"` | Nombre del autor |
| `git config --global user.email "tu.email@example.com"` | Correo del autor |
| `git config --global init.defaultBranch main` | Rama predeterminada |
| `git config --global pull.rebase false` | Establecer comportamiento de fusión |

## Flujos de Trabajo y Mejores Prácticas de Git

### Flujo de Trabajo de Ramas de Características (Feature Branch Workflow)

| Comando | Acción |
| --- | --- |
| `git checkout main` | Empezar desde la rama main |
| `git pull origin main` | Obtener los últimos cambios |
| `git checkout -b feature/user-auth` | Crear rama de característica |
| `git push -u origin feature/user-auth` | Enviar rama de característica |

### Git Flow: Modelo de Ramificación Estructurado

| Comando | Acción |
| --- | --- |
| `git flow init` | Inicializar Git Flow |
| `git flow feature start nueva-caracteristica` | Iniciar característica |
| `git flow feature finish nueva-caracteristica` | Finalizar característica |
| `git flow release start 1.0.0` | Iniciar rama de lanzamiento (release) |

### Convenciones de Mensajes de Commit

| Comando | Acción |
| --- | --- |
| `git commit -m "feat(auth): añadir funcionalidad de inicio de sesión de usuario"` | feat |
| `git commit -m "fix(api): resolver excepción de puntero nulo"` | fix |
| `git commit -m "docs(readme): actualizar instrucciones de instalación"` | docs |
| `git commit -m "refactor(utils): simplificar formato de fecha"` | refactor |

`<type>(<scope>): <subject>`

### Commits Atómicos: Mejores Prácticas

| Comando | Acción |
| --- | --- |
| `git add -p` | Preparar cambios interactivamente |
| `git commit -m "Añadir validación al campo de correo electrónico"` | Cambio específico |

```bash
# Evitar: git commit -m "Arreglar cosas" # Demasiado vago
# Bueno:  git commit -m "Arreglar patrón de expresión regular de validación de correo electrónico"
```

## Solución de Problemas y Recuperación

### Reflog: Herramienta de Recuperación

| Comando | Acción |
| --- | --- |
| `git reflog` | Mostrar registro de referencias |
| `git reflog show HEAD` | Mostrar movimientos de HEAD |
| `git checkout abc123` | Recuperar commit perdido |
| `git branch recovery-branch abc123` | Crear rama a partir de commit perdido |

### Repositorio Corrupto: Reparación

| Comando | Acción |
| --- | --- |
| `git fsck --full` | Verificar integridad del repositorio |
| `git fsck --unreachable` | Buscar objetos inalcanzables |
| `git ls-files --stage` | Inspeccionar el índice |

### Problemas de Autenticación

| Comando | Acción |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | Configurar la URL remota HTTPS |
| `ssh-add ~/.ssh/id_rsa` | Añadir clave SSH al agente |
| `git config --global credential.helper manager-core` | Administrador de credenciales de Windows |

### Problemas de Rendimiento: Depuración

| Comando | Acción |
| --- | --- |
| `git count-objects -vH` | Mostrar tamaño del repositorio |
| `git log --oneline \| wc -l` | Contar commits totales |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Contar ramas |

## Enlaces Relevantes

- [Guía rápida de comandos de Linux](https://linux-commands.labex.io/es)
- [Hoja de Trucos de Shell](./shell.md)
- [Hoja de Trucos de DevOps](./devops.md)
- [Hoja de Trucos de Docker](./docker.md)
- [Hoja de Trucos de Kubernetes](./kubernetes.md)
- [Hoja de Trucos de Ansible](./ansible.md)
- [Hoja de Trucos de Python](https://labex.io/pythoncheatsheet/es)
- [Hoja de Trucos de JavaScript](./javascript.md)
- [Guía rápida de Markdown](./markdown.md)
- [Guía rápida de Claude Code](./claude-code.md)
