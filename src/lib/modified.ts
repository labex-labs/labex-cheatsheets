import { spawnSync } from 'node:child_process'
import type { Locale } from '../../shared/site'

// Read history once at build time. A shallow checkout's root is not an edit.
const history = spawnSync('git', [
  'log', '--min-parents=1', '--format=@%cI', '--name-only', '--', 'docs/cheatsheets',
], { encoding: 'utf8' })
const dates = new Map<string, string>()
if (history.status === 0) {
  let date = ''
  for (const line of history.stdout.split('\n')) {
    if (line.startsWith('@')) date = line.slice(1)
    else if (line.endsWith('.md') && !dates.has(line)) dates.set(line, date)
  }
}

export function modifiedTime(lang: Locale, topic: string) {
  return dates.get(`docs/cheatsheets/${lang}/${topic}.md`)
}
