import MarkdownIt from 'markdown-it'
import anchor from 'markdown-it-anchor'
import prism from 'markdown-it-prism'
import Prism from 'prismjs'
import { parse } from 'yaml'
import { SITE_PATH, type Locale } from '../../shared/site'
import { href, route, translations } from './site'
import { references, type Reference, type ReferenceKind } from './reference'

Prism.languages.output = Prism.languages.plaintext
Prism.languages.notes = Prism.languages.plaintext
Prism.languages.redis = Prism.languages.bash || Prism.languages.plaintext

const md = new MarkdownIt().use(prism).use(anchor, {
  slugify(text: string) {
    // Keep existing bookmarks, including French ligatures and non-Latin headings.
    const slug = text.normalize('NFD').replace(/ß/g, 'ss').replace(/œ/gi, 'oe')
      .replace(/[^\w\s-]/g, '').trim().toLowerCase().replace(/[-_\s]+/g, '-').replace(/^-/, '')
    return slug || text.replace(/\s+/g, '-')
  },
})

md.renderer.rules.heading_close = (tokens, i, options, env, renderer) => {
  const close = renderer.renderToken(tokens, i, options)
  const id = tokens[i - 2]?.attrGet('id')
  if (!id || !['h2', 'h3'].includes(tokens[i].tag)) return close
  const aliases: string[] = tokens[i].meta?.aliases ?? []
  const targets = aliases.filter(name => name !== id).map(name =>
    `<span class="old-anchor" aria-hidden="true" id="${md.utils.escapeHtml(name)}"></span>`).join('')
  const label = translations(env.lang).tools.copyLink
  const title = tokens[i - 1].children?.map(child => child.content).join('') ?? ''
  return `${targets}<a class="permalink" href="#${md.utils.escapeHtml(id)}" aria-label="${md.utils.escapeHtml(label + ' · ' + title)}" title="${md.utils.escapeHtml(label)}"></a>${close}`
}

md.renderer.rules.link_open = (tokens, i, options, env, renderer) => {
  const link = tokens[i]
  const url = link.attrGet('href') ?? ''
  const local = url.match(/^\.\/([\w-]+)\.md(#[^ ]*)?$/)
  if (local) link.attrSet('href', href(env.lang, local[1]) + (local[2] ?? ''))
  else if (url.startsWith('https://labex.io/pythoncheatsheet/')) link.attrSet('href', url.slice('https://labex.io'.length))
  else if (/^https?:\/\//.test(url) && !url.startsWith('https://linux-commands.labex.io/')) {
    link.attrSet('target', '_blank')
    link.attrSet('rel', 'noopener noreferrer')
  }
  return renderer.renderToken(tokens, i, options)
}

// Reserve space for the toolbar in the initial HTML, including deep links.
const fence = md.renderer.rules.fence!
md.renderer.rules.fence = (tokens, i, options, env, renderer) => {
  const html = fence(tokens, i, options, env, renderer)
  const language = tokens[i].info.trim().split(/\s/)[0]
  const label = md.utils.escapeHtml(language || 'text')
  if (language === 'output') return `<details class="sample"><summary>${label}</summary>${html}</details>`
  const copy = md.utils.escapeHtml(translations(env.lang).codeBlock.copy)
  return `<div class="sample"><div class="sample-bar"><span>${label}</span><button type="button" class="code-block-copy-button" data-copy>${copy}</button></div>${html}</div>`
}

export interface Quiz {
  id: string
  question: string
  options: string[]
  correct: string
  explanation: string
}

function parseQuiz(block: string, lang: Locale): Quiz {
  const [id, ...lines] = block.trim().split('\n')
  const [question, choices, explanation, ...extra] = lines.join('\n').split(/\n\s*\n/)
  const options = choices?.split('\n').map(line => line.match(/^- \[([ x])\] (.+)$/)) ?? []
  if (!/^[\w-]+$/.test(id) || !question || !explanation || extra.length ||
      options.length !== 4 || options.some(option => !option) ||
      options.filter(option => option?.[1] === 'x').length !== 1) {
    throw new Error(`Invalid quiz in ${lang}: ${id}`)
  }
  return {
    id,
    question: md.renderInline(question, { lang }),
    options: options.map(option => md.renderInline(option![2], { lang })),
    correct: 'ABCD'[options.findIndex(option => option?.[1] === 'x')],
    explanation: md.renderInline(explanation, { lang }),
  }
}

interface Metadata {
  reference?: ReferenceKind
  title: string
  description: string
  pdfUrl?: string
  publishedTime?: string
}

// A standalone marker after a heading adds a one-line example to the quick reference.
// A block rule keeps markers inside fenced code blocks literal.
md.block.ruler.before('paragraph', 'quick', (state, start, _end, silent) => {
  const line = state.getLines(start, start + 1, state.blkIndent, false)
  // Keep bookmarks working when a published section is renamed or merged.
  const anchors = line.match(/^<!-- anchors: (.+) -->$/)
  if (anchors) {
    if (silent) return true
    const heading = state.tokens.at(state.tokens.at(-1)?.type === 'quick' ? -2 : -1)
    if (heading?.type !== 'heading_close') throw new Error('Expected anchors after a heading')
    heading.meta = { aliases: anchors[1].split(' ') }
    state.line = start + 1
    return true
  }
  const match = line.match(/^<!-- quick(?:\[([^\]]+)\])?: (.+) -->$/)
  if (!match) return false
  if (!silent) {
    const token = state.push('quick', '', 0)
    token.info = match[1] ?? ''
    token.content = match[2]
    state.line = start + 1
  }
  return true
})
md.renderer.rules.quick = () => ''

const sources = import.meta.glob<string>('../../docs/cheatsheets/*/*.md', { query: '?raw', import: 'default' })
function sourceFor(lang: Locale, topic: string) {
  return sources[`../../docs/cheatsheets/${lang}/${topic}.md`]()
}

// The directory only needs frontmatter, not another render of every sheet.
export async function directoryPdf(lang: Locale, topic: string) {
  if (topic === 'linux-commands') return SITE_PATH + '/pdf/' + route(lang, 'linux-cheatsheet.pdf')
  if (topic === 'python') return SITE_PATH + '/pdf/python-cheatsheet.pdf'
  return readHeader(await sourceFor(lang, topic)).meta.pdfUrl
}

export async function loadSheet(lang: Locale, topic: string, indexOnly = false) {
  return renderSheet(await sourceFor(lang, topic), lang, indexOnly)
}

function readHeader(source: string) {
  const header = source.replaceAll('\r\n', '\n').match(
    /^---\n([\s\S]*?)\n---\s+# (.+)\n\n> (.+)\n>\n> .+\n([\s\S]*)$/
  )
  if (!header) throw new Error('Expected frontmatter, a title and an introductory quote')
  const [, yaml, heading, intro, body] = header
  const meta: Metadata = parse(yaml)
  if (!meta.title || !meta.description) throw new Error(`Incomplete metadata for ${heading}`)

  return { meta, heading, intro, body }
}

export function renderSheet(source: string, lang: Locale, indexOnly = false) {
  const { meta, heading, intro, body } = readHeader(source)
  const sections: { id: string; title: string; level: string; example?: string; label?: string }[] = []
  const quick: { id: string; title: string; code: string }[] = []
  const used = new Set<string>()
  const blocks = body.split(/^:::quiz ([\s\S]*?)^:::[ \t]*$/gm).flatMap<string | Quiz | Reference>((section, index) => {
    if (index % 2) return parseQuiz(section, lang)
    if (/^:::quiz/m.test(section)) throw new Error(`Unclosed quiz in ${heading}`)
    const tokens = md.parse(section, { lang })
    for (const [i, token] of tokens.entries()) {
      if (token.type === 'quick') {
        const section = sections.at(-1)
        if (!section || section.level !== 'h3' || section.example || tokens[i - 1]?.type !== 'heading_close')
          throw new Error(`Expected one quick example immediately after an H3 in ${heading}`)
        section.example = token.content
        const title = token.info || section.title.split(/[:：]/)[0].trim() || section.title
        section.label = token.info
        quick.push({ id: section.id, title, code: token.content })
        continue
      }
      if (token.type !== 'heading_open') continue
      const slug = token.attrGet('id')!
      let id = slug
      for (let suffix = 1; used.has(id); suffix++) id = `${slug}-${suffix}`
      used.add(id)
      token.attrSet('id', id)
      const title = tokens[i + 1].children?.map(child => child.content).join('') ?? ''
      sections.push({ id, title, level: token.tag })
    }
    if (indexOnly) return []
    if (meta.reference) return references(md, tokens, lang, meta.reference)
    return md.renderer.render(tokens, md.options, { lang })
  })
  const toc = sections.filter(section => section.level === 'h2')
  const resource = intro.match(/^\[(.+)\]\((https:\/\/[^\s)]+)\)$/)
  return {
    meta, heading, blocks, toc, sections, quick,
    resource: resource ? { label: resource[1], url: resource[2] } : undefined,
  }
}
