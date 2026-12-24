---
reference: keys
title: "Guía rápida de tmux: atajos de teclado y comandos | LabEx"
description: "Divide paneles, cambia de ventana y recupera sesiones de tmux. Pulsa Ctrl+b, suelta las dos teclas y pulsa la siguiente. Descarga el PDF para imprimir."
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# Guía rápida de tmux

> [Practica tmux en LabEx](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> Deja procesos en ejecución al desconectarte de SSH.

## Atajos de teclado de tmux

### Cómo usar el prefijo

Dentro de tmux, pulsa `Ctrl+b`, suelta ambas teclas y pulsa `%` para dividir el panel en dos columnas. Sigue esa secuencia con los demás atajos. Escribe los comandos que empiezan por `tmux` en la shell.

| Atajo | Acción |
| --- | --- |
| `Ctrl+b %` | Dividir en dos columnas |
| `Ctrl+b "` | Dividir en dos filas |
| `Ctrl+b Arrow` | Ir al panel indicado por la flecha |
| `Ctrl+b z` | Ampliar el panel o restaurar la distribución |
| `Ctrl+b c` | Crear una ventana |
| `Ctrl+b w` | Elegir una ventana en el árbol |
| `Ctrl+b d` | Desconectarse sin detener los programas |
| `Ctrl+b s` | Cambiar de sesión |
| `Ctrl+b [` | Entrar en modo copia para desplazarse |
| `Ctrl+b ]` | Pegar el último búfer de tmux |
| `Ctrl+b :` | Abrir la línea de comandos de tmux |
| `Ctrl+b ?` | Mostrar los atajos |

## Sesiones

### Crear una sesión con nombre

<!-- quick[Nueva sesión]: tmux new -s work -->

| Comando | Acción |
| --- | --- |
| `tmux new -s work` | Ejecuta el comando fuera de tmux. Sustituye work por un nombre. Cada sesión contiene ventanas y cada ventana contiene uno o más paneles. |

### Desconectarse y listar sesiones

<!-- quick[Listar sesiones]: tmux ls -->

| Comando | Acción |
| --- | --- |
| `tmux ls` | Pulsa Ctrl+b y luego d. Consulta las sesiones en el mismo equipo con la misma cuenta. |

### Recuperar una sesión tras un corte de SSH

<!-- quick[Reconectar]: tmux attach -t work -->

| Comando | Acción |
| --- | --- |
| `tmux attach -t work` | Vuelve a entrar por SSH y ejecuta el comando en el equipo remoto. La sesión termina si se reinicia el equipo. |

### Crear o recuperar una sesión

| Comando | Acción |
| --- | --- |
| `tmux new -As work` | Con -A, tmux recupera work si existe o la crea. Dentro de tmux, cambia de sesión con Ctrl+b y luego s. |

### Renombrar o terminar una sesión

Usa `Ctrl+b` y luego `$` para cambiar el nombre. Guarda tu trabajo antes de usar `tmux kill-session -t work`, que cierra la sesión y las ventanas que no comparte con otras sesiones.

## Ventanas

### Cambiar, renombrar y cerrar ventanas

Las ventanas funcionan como pestañas. La barra de estado marca la activa con `*`.

| Atajo | Acción |
| --- | --- |
| `Ctrl+b n` | Ventana siguiente |
| `Ctrl+b p` | Ventana anterior |
| `Ctrl+b l` | Última ventana activa |
| `Ctrl+b 0–9` | Elegir por número |
| `Ctrl+b ,` | Renombrar la ventana |
| `Ctrl+b &` | Confirmar el cierre de la ventana y sus paneles |

## Dividir y redimensionar paneles

### División horizontal y vertical

En un panel, usa `-h` para abrir una shell a la derecha y después `-v` para dividir el lado derecho en dos filas.

```bash
tmux split-window -h
tmux split-window -v
```

### Moverse entre paneles, ajustar su tamaño y cerrarlos

Pulsa `Ctrl+b` y luego `:`, escribe `resize-pane -R 5` y pulsa Enter para mover el separador cinco columnas a la derecha.

| Atajo | Acción |
| --- | --- |
| `Ctrl+b o` | Ir al siguiente panel |
| `Ctrl+b q` | Ver los números y pulsar uno para saltar a ese panel |
| `Ctrl+b Ctrl+Arrow` | Ajustar una fila o columna |
| `Ctrl+b Space` | Alternar entre distribuciones |
| `Ctrl+b !` | Mover el panel a una ventana nueva |
| `Ctrl+b x` | Cerrar el panel tras confirmar |

## Desplazarse, buscar, copiar y pegar

### Revisar el historial en modo copia

| Comando | Acción |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Pulsa Ctrl+b y luego [. Usa las flechas o Re Pág y Av Pág. Sal con q. Consulta el modo de teclado activo con este comando. |

### Copiar texto con teclas de Emacs o vi

En modo copia, omite el prefijo. Inicia la selección, mueve el cursor y copia. Pega desde el búfer de tmux con `Ctrl+b` y luego `]`. La integración con el portapapeles del sistema depende de la configuración y del terminal.

| Acción | Emacs | vi |
| --- | --- | --- |
| Buscar hacia atrás | `Ctrl+r` | `?` |
| Iniciar selección | `Ctrl+Space` | `Space` |
| Copiar y salir | `Alt+w` | `Enter` |

## Configuración y solución de problemas

### Activar el ratón y las teclas de vi

Añade estas líneas a `~/.tmux.conf` para desplazarte y elegir paneles con el ratón y usar las teclas de vi en modo copia.

```text
set -g mouse on
setw -g mode-keys vi
```

### Recargar ~/.tmux.conf

| Comando | Acción |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | Tras guardar, ejecuta el comando en un panel para aplicar los cambios sin reiniciar tmux. |

### ¿Por qué no funciona Ctrl+b?

Comprueba el prefijo y los atajos. Si el primer comando devuelve `C-a`, usa `Ctrl+a`.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
Estás compilando por SSH en un panel de tmux. ¿Cómo te desconectas sin interrumpir la compilación?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

Pulsa `Ctrl+b` y luego `d`. Al volver al mismo equipo, busca la sesión con `tmux ls` y recupérala con `tmux attach -t work` si se llama `work`.
:::

## Enlaces relacionados

[Manual de tmux](https://man.openbsd.org/tmux.1)

- [Hoja de trucos de comandos Ubuntu](./linux.md)
- [Hoja de trucos de comandos Bash](./shell.md)
- [Hoja de trucos de comandos Vim](./vim.md)
- [Guía rápida de Neovim](./neovim.md)
