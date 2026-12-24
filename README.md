# LabEx Cheat Sheets

[Browse the cheat sheets](https://labex.io/cheatsheets/) · [Writing guide](docs/I18N.md) · [Contributing](#contributing)

Quick references for 38 developer topics in nine languages. Press `/` or
`Ctrl/Cmd + K` to search, then use the arrow keys and Enter to jump to a
section. Copy a single example or a complete code block, or select the
`#` beside a heading to share its link.

[![LabEx Cheat Sheets homepage with search and the Linux, DevOps and programming topic lists](docs/images/homepage.png)](https://labex.io/cheatsheets/)

## Run locally

Use Node.js 24 (see [.nvmrc](.nvmrc)) and pnpm 12. From the repository root,
install both workspaces and start the local Worker with local KV.

```sh
pnpm install --frozen-lockfile
pnpm run cf:dev
```

Open [the local site](http://localhost:8787/cheatsheets/). No environment
file is required. For content and styling changes, `pnpm dev` starts
[Astro alone](http://localhost:4321/cheatsheets/) without the quiz API.

## Contributing

Small fixes to examples, translations and broken links are welcome.

1. Edit the relevant file in [docs/cheatsheets](docs/cheatsheets/). Follow
   the [writing guide](docs/I18N.md) for examples, quizzes and new topics.
   Preserve existing URLs and quiz IDs.
2. Run `pnpm run lint`, `pnpm run typecheck` and `pnpm test`. The test
   command builds the site before checking pages, search indexes, links,
   client interactions and the Worker API.
3. Open a pull request describing the change and how you checked it.
   Include the affected topics and languages for content changes.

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

All locales share the English downloads in [public/pdf/](public/pdf/).
The site serves these files directly. Only PDF maintainers need
[uv](https://docs.astral.sh/uv/), which runs the renderer in an isolated
Python environment.

```sh
uv run scripts/pdf/render.py git docker
uv run scripts/pdf/render.py
```

The first command updates two topics. The second updates every sheet
with a `pdfUrl`. Add `--output /path/to/drafts` to preview a batch before
replacing files. Review page breaks and links, then include the updated
downloads with your changes.

The renderer reads headings, descriptions and fenced examples from the
English Markdown. The Python web page links to a separate reference, so
[its print source](scripts/pdf/python.md) lives with the renderer.

## Configuration

Astro builds static pages, localized 404 pages, a sitemap and a search
index for each language. The default search loads the current language's
index on demand.

To override the defaults, copy [.env.example](.env.example) to `.env.local`.
Treat these values as public. Keep private tokens out of the site build.

- `VITE_BASE_URL` sets the canonical host and defaults to `labex.io`.
- `VITE_GTAG` enables Google Analytics when set to a measurement ID.
- Set `VITE_DOCSEARCH_APP_ID`, `VITE_DOCSEARCH_INDEX_NAME` and
  `VITE_DOCSEARCH_API_KEY` together to use Algolia DocSearch. The key
  appears in public HTML and must be a search-only key.

## Build and deployment

`pnpm build` generates the static site in `dist/`. The [Worker configuration](worker/cloudflare.config.ts)
mounts those assets at `/cheatsheets` and routes `/cheatsheets/api` to the
Worker first. With a session cookie, even the local Worker can contact the
LabEx identity service. Automated tests simulate that service.

Maintainers can run `pnpm run cf:build` to package the site and Worker, or
`pnpm run cf:dry-run` to validate the package without uploading it. Forks
should configure their own Worker name, routes and KV namespace before
deploying. An authenticated `pnpm run deploy` builds and deploys both
the Worker and static assets.

In the upstream repository, pushes to `master` trigger Cloudflare Workers
Builds. It runs `pnpm run cf:build` from the repository root, then deploys
that build with `pnpm --dir worker exec cf deploy --prebuilt`. GitHub
Actions runs checks separately.

## License

[MIT](LICENCE). The bundled fonts use the SIL Open Font License.
See [DM Sans](public/fonts/dm-sans-OFL.txt),
[IBM Plex Mono](scripts/pdf/ibmplexmono-OFL.txt) and
[Newsreader](scripts/pdf/newsreader-OFL.txt).
