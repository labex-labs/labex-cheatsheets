import type MarkdownIt from 'markdown-it'
import type { Locale } from '../../shared/site'

export type ReferenceKind = 'commands' | 'keys' | 'syntax' | 'guide'
type Token = ReturnType<MarkdownIt['parse']>[number]

export interface Reference {
  id: string
  heading: string
  columns: string[]
  rows: { code: string; task: string }[]
  notes?: { heading: string; items: string[] }[]
  example: boolean
  after: string
  pair?: 'start' | 'end'
}

function compact(block: Reference) {
  if (block.notes) return false
  if (block.rows.length === 0) return true
  if (block.rows.length === 1) return block.rows[0].code.length <= 40 && block.rows[0].task.length <= 85
  return !block.after && block.rows.every(row => row.code.length <= 28)
}

// Study notes are grouped by a caption, not executable snippets.
function notes(content: string) {
  const groups: NonNullable<Reference['notes']> = []
  for (const line of content.split('\n').map(s => s.trim()).filter(Boolean)) {
    if (line.startsWith('# ')) {
      groups.push({ heading: line.slice(2), items: [] })
    } else {
      if (!groups.length) groups.push({ heading: '', items: [] })
      groups.at(-1)!.items.push(line.replace(/^- /, ''))
    }
  }
  return groups
}

function readRows(table: Token[], kind: ReferenceKind, id: string) {
  const cells = table.filter(t => t.type === 'inline')
  const columns = cells.splice(0, 2).map(t => t.content)
  const rows: Reference['rows'] = []
  for (let j = 0; j < cells.length; j += 2) {
    const [snippet, label] = kind === 'syntax' ? [cells[j + 1], cells[j]] : [cells[j], cells[j + 1]]
    const code = snippet?.children?.[0]
    if (!label || snippet.children?.length !== 1 || code?.type !== 'code_inline')
      throw new Error(`Expected a two-column reference with inline code at ${id}`)
    rows.push({ code: code.content, task: label.content })
  }
  return { columns, rows }
}

// Split at headings only after Markdown has assigned the original anchor IDs.
export function references(md: MarkdownIt, tokens: Token[], lang: Locale, kind: ReferenceKind) {
  const render = (part: Token[]) => md.renderer.render(part, md.options, { lang })
  const blocks: (string | Reference)[] = []
  const starts = tokens.flatMap((token, i) => token.type === 'heading_open' ? [i] : [])
  if (starts[0] !== 0) starts.unshift(0)
  for (const [i, start] of starts.entries()) {
    const group = tokens.slice(start, starts[i + 1])
    const first = group.findIndex(t => t.type === 'table_open')
    // Keep comparison matrices with three or more columns as native Markdown tables.
    const headers = group.flatMap((t, i) => t.type === 'th_open' ? [group[i + 1].content] : [])
    if (headers.length === 3) {
      group[first].attrSet('class', 'comparison')
      group.filter(t => t.type === 'td_open').forEach((cell, i) => {
        if (i % 3) cell.attrSet('data-column', headers[i % 3])
      })
    }
    if (group[0]?.tag !== 'h3' || headers.length > 2) {
      blocks.push(render(group))
      continue
    }
    const id = group[0].attrGet('id')!
    const example = group.some(t => t.type === 'fence' && t.info !== 'notes')
    const block: Reference = { id, example, heading: '', columns: [], rows: [], after: '' }
    if (first >= 0) {
      const end = group.findIndex(t => t.type === 'table_close')
      Object.assign(block, readRows(group.slice(first, end), kind, lang + '#' + id))
      // Retain the command suffix for search and deep links, but avoid repeating it above a table.
      const title = group[1].children
      if (title?.[0]?.type === 'text' && /[:：]\s*$/.test(title[0].content) && title[1]?.type === 'code_inline') {
        title[0].content = title[0].content.replace(/\s*[:：]\s*$/, '')
        group[1].children = [title[0]]
      }
      block.heading = render(group.slice(0, first))
      block.after = render(group.slice(end + 1))
    } else {
      const fence = group.findIndex(t => t.type === 'fence')
      block.heading = render(fence < 0 ? group : group.slice(0, fence))
      if (fence >= 0 && group[fence].info === 'notes') {
        block.notes = notes(group[fence].content)
        block.after = render(group.slice(fence + 1))
      } else if (fence >= 0) {
        block.after = render(group.slice(fence))
      }
    }
    const previous = blocks.at(-1)
    if (previous && typeof previous !== 'string' && !previous.pair &&
        Math.abs(previous.rows.length - block.rows.length) <= 3 && compact(previous) && compact(block)) {
      previous.pair = 'start'
      block.pair = 'end'
    }
    blocks.push(block)
  }
  return blocks
}
