# LabEx Cheat Sheets

[Browse online](https://labex.io/cheatsheets/) · [Topic index](#cheat-sheet-index) · [Run locally](#run-locally) · [Contribute](#contributing)

Look up a command, copy a working example or download a printable PDF. LabEx Cheat Sheets covers 51 topics in nine languages.

Press `/` or `Ctrl` + `K` (`⌘` + `K` on macOS) on the site to search by topic or command. Select the `#` beside a heading to share a link to that section.

[![LabEx Cheat Sheets homepage with search and a directory of 51 topics](docs/images/homepage.png)](https://labex.io/cheatsheets/)

## Cheat sheet index

| Category | Cheat sheets |
| --- | --- |
| Linux & Shell | [Linux Commands](https://linux-commands.labex.io/) · [Ubuntu](https://labex.io/cheatsheets/ubuntu) · [Bash](https://labex.io/cheatsheets/shell) · [PowerShell commands](https://labex.io/cheatsheets/powershell) · [jq](https://labex.io/cheatsheets/jq) · [tmux](https://labex.io/cheatsheets/tmux) · [Vim](https://labex.io/cheatsheets/vim) · [Neovim](https://labex.io/cheatsheets/neovim) · [Red Hat Enterprise Linux](https://labex.io/cheatsheets/rhel) |
| DevOps & Git | [DevOps](https://labex.io/cheatsheets/devops) · [Git](https://labex.io/cheatsheets/git) · [Claude Code](https://labex.io/cheatsheets/claude-code) · [Docker](https://labex.io/cheatsheets/docker) · [Kubernetes](https://labex.io/cheatsheets/kubernetes) · [Ansible](https://labex.io/cheatsheets/ansible) · [Jenkins](https://labex.io/cheatsheets/jenkins) |
| Programming | [Python](https://labex.io/pythoncheatsheet/) · [JavaScript](https://labex.io/cheatsheets/javascript) · [Regular expressions (Regex)](https://labex.io/cheatsheets/regex) · [Java](https://labex.io/cheatsheets/java) · [Go (Golang)](https://labex.io/cheatsheets/golang) · [C](https://labex.io/cheatsheets/c-programming) · [C++](https://labex.io/cheatsheets/cpp) · [GDB](https://labex.io/cheatsheets/gdb) · [Rust](https://labex.io/cheatsheets/rust) · [Big O Notation](https://labex.io/cheatsheets/big-o-notation) |
| Databases | [SQL](https://labex.io/cheatsheets/database) · [MySQL](https://labex.io/cheatsheets/mysql) · [PostgreSQL](https://labex.io/cheatsheets/postgresql) · [SQLite](https://labex.io/cheatsheets/sqlite) · [MongoDB](https://labex.io/cheatsheets/mongodb) · [Redis](https://labex.io/cheatsheets/redis) |
| Web Development | [Web Development](https://labex.io/cheatsheets/web-development) · [HTML](https://labex.io/cheatsheets/html) · [Markdown](https://labex.io/cheatsheets/markdown) · [CSS](https://labex.io/cheatsheets/css) · [React](https://labex.io/cheatsheets/react) |
| Data Science | [Data Science](https://labex.io/cheatsheets/datascience) · [Conda](https://labex.io/cheatsheets/conda) · [NumPy](https://labex.io/cheatsheets/numpy) · [Pandas](https://labex.io/cheatsheets/pandas) · [Matplotlib](https://labex.io/cheatsheets/matplotlib) · [scikit-learn](https://labex.io/cheatsheets/sklearn) |
| Cybersecurity | [Cybersecurity](https://labex.io/cheatsheets/cybersecurity) · [Subnetting & CIDR](https://labex.io/cheatsheets/subnetting) · [OpenSSL](https://labex.io/cheatsheets/openssl) · [Kali Linux](https://labex.io/cheatsheets/kali) · [Nmap](https://labex.io/cheatsheets/nmap) · [Wireshark](https://labex.io/cheatsheets/wireshark) · [Hydra](https://labex.io/cheatsheets/hydra) · [CompTIA](https://labex.io/cheatsheets/comptia) |

## Run locally

Use Node.js 24 (see [.nvmrc](.nvmrc)) and pnpm 12. From the repository root, install the dependencies and start the Worker with a local KV store.

```sh
pnpm install --frozen-lockfile
pnpm run cf:dev
```

Open [the local site](http://localhost:8787/cheatsheets/). No environment file is required. For content and styling changes, `pnpm dev` starts [Astro alone](http://localhost:4321/cheatsheets/) without the quiz API.

## Contributing

Small fixes to examples, translations and broken links are welcome.

1. Edit the relevant file in [docs/cheatsheets](docs/cheatsheets/). Follow the [writing guide](docs/I18N.md) for examples, quizzes and new topics. Preserve existing URLs and quiz IDs.
2. Run `pnpm run lint`, `pnpm run typecheck` and `pnpm test`. The test command builds the site before checking pages, search indexes, links, client interactions and the Worker API.
3. Open a pull request describing the change and how you checked it. Include the affected topics and languages for content changes.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Project layout

| Path | Purpose |
| --- | --- |
| [docs/cheatsheets/](docs/cheatsheets/) | Markdown sources organized by language |
| [src/](src/) | Astro pages, components, translations and native TypeScript interactions |
| [shared/](shared/) | Locale and URL helpers shared by the site and Worker |
| [public/](public/) | Downloadable PDFs, fonts and other static assets |
| [scripts/pdf/](scripts/pdf/) | Standalone print layout, fonts and the Python print source |
| [worker/](worker/) | Cloudflare Worker for sessions and quizzes backed by KV |
| [tests/](tests/) | Site and client tests. API tests live alongside the Worker. |

## Regenerating the PDFs

[Ubuntu](https://labex.io/cheatsheets/ubuntu) and [Linux Commands](https://linux-commands.labex.io/) have separate PDFs in nine languages. English uses the root of [public/pdf/](public/pdf/), with each translation under its language code. Other topics share English downloads. The site serves these files directly. Only PDF maintainers need [uv](https://docs.astral.sh/uv/), which runs the renderer in an isolated Python environment.

```sh
uv run scripts/pdf/render.py git docker
uv run scripts/pdf/render.py
```

The first command updates two topics. The second updates every sheet with a `pdfUrl`. Add `--output /path/to/drafts` to preview a batch before replacing files. Review page breaks and links, then include the updated downloads with your changes.

The renderer reads headings, descriptions and fenced examples from the English Markdown. The [Python reference](https://labex.io/pythoncheatsheet/) is maintained in [its own repository](https://github.com/labex-labs/python-cheatsheet). Both editions use [one print source](scripts/pdf/python.md). The first page of the [nine-page guide](public/pdf/python-cheatsheet.pdf) doubles as a standalone reference. To update both downloads with the two repositories checked out side by side, run

```sh
uv run scripts/pdf/render.py python --one-page ../python-cheatsheet/public/labex-python-cheatsheet.pdf
```

### Ubuntu and Linux commands

To refresh all 18 downloads, point the renderer at a checkout of [Linux Commands](https://github.com/labex-labs/linux-cheatsheet) and a directory containing the Google Fonts variable TrueType files for [Noto Sans](https://github.com/google/fonts/tree/main/ofl/notosans), [SC](https://github.com/google/fonts/tree/main/ofl/notosanssc), [JP](https://github.com/google/fonts/tree/main/ofl/notosansjp) and [KR](https://github.com/google/fonts/tree/main/ofl/notosanskr). Name them `NotoSans.ttf`, `NotoSansSC.ttf`, `NotoSansJP.ttf` and `NotoSansKR.ttf`.

```sh
uv run scripts/pdf/render.py --linux-source ../linux-cheatsheet --fonts /path/to/fonts
```

To refresh just the Linux downloads, run

```sh
uv run scripts/pdf/render.py linux --linux-source ../linux-cheatsheet --fonts /path/to/fonts
```

The [Linux Commands PDF](public/pdf/linux-cheatsheet.pdf) uses the directory’s localized headings, command summaries and examples. Each command name links to its card on the Linux site. Keep the `linux-cheatsheet.pdf` filename reserved for these downloads. The [Ubuntu PDF](public/pdf/ubuntu-cheatsheet.pdf) uses each locale’s `ubuntu.md`. The website builds from the committed PDFs without either extra input.

## Configuration

Astro builds static pages, localized 404 pages, a sitemap and a search index for each language. The default search loads the current language's index on demand.

To override the defaults, copy [.env.example](.env.example) to `.env.local`. Treat these values as public. Keep private tokens out of the site build.

- `VITE_BASE_URL` sets the canonical host and defaults to `labex.io`.
- `VITE_GTAG` enables Google Analytics when set to a measurement ID.
- Set `VITE_DOCSEARCH_APP_ID`, `VITE_DOCSEARCH_INDEX_NAME` and `VITE_DOCSEARCH_API_KEY` together to use Algolia DocSearch. The key appears in public HTML and must be a search-only key.

## Build and preview

`pnpm build` generates the static site in `dist/`. The Worker mounts those assets at `/cheatsheets` and routes `/cheatsheets/api` to the Worker first. With a session cookie, even the local Worker can contact the LabEx identity service. Automated tests simulate that service.

Run `pnpm run cf:build` to package the site and Worker. Use `pnpm run cf:dry-run` to validate the package without publishing it. To deploy a fork, update the Worker name, routes and KV namespace in the [Worker configuration](worker/cloudflare.config.ts) to use your own resources.

## License

[MIT](LICENCE). The bundled fonts use the SIL Open Font License. See [DM Sans](public/fonts/dm-sans-OFL.txt), [IBM Plex Mono](scripts/pdf/ibmplexmono-OFL.txt) and [Newsreader](scripts/pdf/newsreader-OFL.txt).
