import { readFileSync } from 'node:fs'
import { parseHTML } from 'linkedom'
import { afterEach, expect, it, vi } from 'vitest'
import { initSearch, searchIndex } from '../src/client/search'
import { initQuizzes } from '../src/client/quiz'
import { initCopy } from '../src/client/copy'

afterEach(() => { vi.unstubAllGlobals() })

function setup(signedIn: boolean) {
  const { document } = parseHTML(readFileSync('dist/zh/git.html', 'utf8'))
  const quiz = document.querySelector<HTMLElement>('[data-quiz]')!
  vi.stubGlobal('document', document)
  vi.stubGlobal('location', { pathname: '/cheatsheets/zh/git' })
  const request = vi.fn(async (path: string, init?: RequestInit) => {
    if (path.endsWith('/record')) expect(init?.method).toBe('POST')
    if (path.endsWith('/user/me')) {
      return signedIn ? Response.json({ user: { name: 'tester' } }) : new Response(null, { status: 401 })
    }
    if (path.includes('user-status')) return Response.json({ completed: false })
    return Response.json({ count: path.endsWith('/record') ? 4 : 3 })
  })
  vi.stubGlobal('fetch', request)
  initQuizzes(JSON.parse(document.body.dataset.messages!).quiz)
  return { document, quiz, request }
}

it('keeps anonymous quizzes locked while displaying public totals', async () => {
  const { quiz, request, document } = setup(false)
  expect(request.mock.calls.some(([path]) => path.includes('/stats'))).toBe(false)
  quiz.dispatchEvent(new document.defaultView!.Event('toggle'))
  quiz.dispatchEvent(new document.defaultView!.Event('toggle'))
  expect(request.mock.calls.filter(([path]) => path.includes('/stats'))).toHaveLength(1)
  await vi.waitFor(() => expect(quiz.querySelector('[data-count]')?.textContent).toContain('3'))
  expect(quiz.querySelector('button.choice')?.hasAttribute('disabled')).toBe(true)
  expect(quiz.querySelector('a')?.getAttribute('href')).toContain('rd=%2Fcheatsheets%2Fzh%2Fgit')
  expect(request.mock.calls.some(([path]) => path.includes('user-status'))).toBe(false)
})

it('reveals feedback and records one authenticated submission against the shared page', async () => {
  const { document, quiz, request } = setup(true)
  await vi.waitFor(() => expect(quiz.classList.contains('unlocked')).toBe(true))
  expect(document.querySelector('#profile')?.getAttribute('href')).toBe('https://labex.io/users/tester')
  const choice = quiz.querySelector<HTMLButtonElement>('.choice')!
  choice.click()
  choice.click()
  expect(quiz.querySelector('[data-answer]')?.hasAttribute('hidden')).toBe(false)
  expect(quiz.querySelector('.correct')?.getAttribute('value')).toBe(quiz.dataset.correct)
  await vi.waitFor(() => expect(quiz.querySelector('[data-count]')?.textContent).toContain('4'))
  const calls = request.mock.calls.filter(([path]) => path.endsWith('/record'))
  expect(calls).toHaveLength(1)
  expect(JSON.parse(String(calls[0][1]?.body))).toEqual({ quizId: quiz.dataset.quiz, pagePath: '/git' })
})

it('connects the menu, footer, theme, reader controls and copy button to a rendered article', async () => {
  const { document } = parseHTML(readFileSync('dist/zh/git.html', 'utf8'))
  document.querySelector('#docsearch')?.remove()
  vi.stubGlobal('document', document)
  vi.stubGlobal('location', { pathname: '/cheatsheets/zh/git' })
  vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }))
  const writeText = vi.fn(async () => {})
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  const setItem = vi.fn()
  vi.stubGlobal('localStorage', { setItem, getItem: () => null })
  const menu = Object.assign(document.querySelector('#menu')!, { showModal: vi.fn(), close: vi.fn() })
  await import('../src/client/site')

  const click = (selector: string) => document.querySelector<HTMLButtonElement>(selector)!.click()
  const directory = document.querySelectorAll<HTMLButtonElement>('.footer-columns button')
  expect(directory).toHaveLength(7)
  expect(Array.from(directory).every(button => !button.hidden && button.getAttribute('aria-expanded') === 'false')).toBe(true)
  directory[0].click()
  expect(directory[0].getAttribute('aria-expanded')).toBe('true')
  expect(directory[1].getAttribute('aria-expanded')).toBe('false')
  directory[0].click()
  expect(directory[0].getAttribute('aria-expanded')).toBe('false')

  const root = document.documentElement.classList
  const toc = document.querySelector<HTMLDetailsElement>('#mobile-toc')!
  toc.open = true
  click('#mobile-toc a')
  expect(toc.open).toBe(false)
  click('#open-menu')
  expect(menu.showModal).toHaveBeenCalledOnce()
  menu.close()
  click('header [data-theme]')
  expect(root.contains('dark')).toBe(true)
  expect(setItem).toHaveBeenCalledWith('labex-theme', 'dark')
  expect(document.querySelector('#reader-bar [data-theme]')?.getAttribute('aria-checked')).toBe('true')

  click('header [data-reader]')
  expect(root.contains('reading')).toBe(true)
  click('[data-size="1"]')
  expect(document.querySelector('article')?.style.getPropertyValue('--reading-size')).toBe('20px')
  expect(setItem).toHaveBeenCalledWith('labex-size', '2')
  click('#reader-bar [data-reader]')
  expect(root.contains('reading')).toBe(false)
  expect(document.getElementById('reader-bar')?.hidden).toBe(true)
  click('.quick [data-copy]')
  expect(writeText).toHaveBeenCalledWith('git status -sb')

  click('.code-block-copy-button')
  expect(writeText).toHaveBeenCalledWith(document.querySelector('pre > code')!.textContent)
})

it.each([
  ['git', 'git log --oneline | wc -l'],
  ['ubuntu', 'uname -a'],
  ['tmux', 'Ctrl+b %'],
  ['zh/react', 'const Welcome = ({ name }) => <h1>Hello, {name}!</h1>'],
  ['vim', 'Ctrl-w h'],
  ['vim', '`a'],
  ['javascript', 'const message = `Hello, ${user.name}!`'],
  ['javascript', "const phoneRegex = new RegExp('\\\\d{3}-\\\\d{3}-\\\\d{4}')"],
])('copies one %s row without labels, formatting or button text', async (topic, value) => {
  const { document } = parseHTML(readFileSync(`dist/${topic}.html`, 'utf8'))
  vi.stubGlobal('document', document)
  const writeText = vi.fn(async () => {})
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  initCopy(JSON.parse(document.body.dataset.messages!))
  const button = Array.from(document.querySelectorAll<HTMLButtonElement>('.reference td [data-copy]'))
    .find(item => item.getAttribute('aria-label')?.endsWith(' · ' + value))
  expect(button).toBeDefined()
  button!.click()
  expect(writeText).toHaveBeenCalledWith(value)
  await vi.waitFor(() => expect(button!.classList.contains('copied')).toBe(true))
})

it('finds topics, commands, and translated tasks without dropping punctuation', () => {
  const index = JSON.parse(readFileSync('dist/search/zh.json', 'utf8'))
  const first = (input: string) => searchIndex(index, input, '/cheatsheets/zh/devops')[0]?.url
  expect(first('  Git  ')).toBe('/cheatsheets/zh/git')
  expect(first('k8s')).toBe('/cheatsheets/zh/kubernetes')
  expect(first('Python 速查表')).toBe('/pythoncheatsheet/zh')
  expect(first('JS')).toBe('/cheatsheets/zh/javascript')
  expect(first('sql')).toBe('/cheatsheets/zh/database')
  expect(first('C++')).toBe('/cheatsheets/zh/cpp')
  expect(first('git STATUS')).toBe('/cheatsheets/zh/git#git-status')
  expect(first('docker ps -a')).toMatch(/^\/cheatsheets\/zh\/docker#/)
  expect(first('复制当前行')).toMatch(/^\/cheatsheets\/zh\/vim#/)
  expect(first('zzzzz-no-match')).toBeUndefined()
})

it('finds tmux by topic and jumps to commands written with hyphens', () => {
  const index = JSON.parse(readFileSync('dist/search/en.json', 'utf8'))
  const first = (query: string) => searchIndex(index, query, '/cheatsheets/')[0]?.url
  expect(first('python cheat sheet')).toBe('/pythoncheatsheet/')
  expect(first('tmux cheatsheet')).toBe('/cheatsheets/tmux')
  expect(first('tmux cheat sheet')).toBe('/cheatsheets/tmux')
  expect(first('tmux split-window')).toMatch(/^\/cheatsheets\/tmux#split-/)
  expect(first('tmux kill-session')).toMatch(/^\/cheatsheets\/tmux#.*kill/)
  expect(first('tmux --split-window')).toBeUndefined()
})

it('finds topic aliases, titles and copyable commands in localized indexes', () => {
  for (const lang of ['en', 'zh']) {
    const index = JSON.parse(readFileSync(`dist/search/${lang}.json`, 'utf8'))
    const base = lang === 'en' ? '/cheatsheets/' : '/cheatsheets/zh/'
    const first = (query: string) => searchIndex(index, query, base)[0]?.url
    for (const [query, slug] of Object.entries({
      'subnet mask': 'subnetting', 'CIDR': 'subnetting', 'regular expressions': 'regex',
      'nvim': 'neovim', 'pwsh': 'powershell', 'big o': 'big-o-notation', 'GFM': 'markdown',
      'claude code cheat sheet': 'claude-code', 'jq': 'jq',
    })) expect(first(query), query).toBe(base + slug)
    expect(first('nvim checkhealth')).toContain(base + 'neovim#')
    expect(first('cargo check')).toContain(base + 'rust#')
    if (lang === 'en') expect(first('powershell commands cheat sheet')).toBe(base + 'powershell')
  }
})

it('ranks localized topic titles ahead of sections in other sheets', () => {
  for (const [lang, query] of Object.entries({
    zh: '正则表达式', ja: '正規表現', ko: '정규 표현식',
    es: 'expresiones regulares', fr: 'expressions régulières', pt: 'expressões regulares',
  })) {
    const index = JSON.parse(readFileSync(`dist/search/${lang}.json`, 'utf8'))
    const base = `/cheatsheets/${lang}/`
    expect(searchIndex(index, query, base + 'neovim')[0]?.url, lang).toBe(base + 'regex')
  }
})

it('loads only the selected search language on demand, retries and navigates with Enter', async () => {
  const { document, Event } = parseHTML(readFileSync('dist/zh.html', 'utf8'))
  const dialog = Object.assign(document.querySelector('#search-dialog')!, { showModal: vi.fn(), close: vi.fn() })
  const request = vi.fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(new Response(readFileSync('dist/search/zh.json', 'utf8')))
  vi.stubGlobal('document', document)
  vi.stubGlobal('location', { pathname: '/cheatsheets/zh' })
  vi.stubGlobal('fetch', request)
  const tools = JSON.parse(document.body.dataset.messages!).tools
  initSearch(tools)
  const button = document.querySelector<HTMLButtonElement>('.hero-search')!
  expect(request).not.toHaveBeenCalled()
  button.click()
  await vi.waitFor(() => expect(dialog.querySelector('p')!.textContent).toBe(tools.error))
  button.click()
  await vi.waitFor(() => expect(dialog.querySelectorAll('a').length).toBeGreaterThan(0))
  expect(request).toHaveBeenCalledWith('/cheatsheets/search/zh.json')
  const input = dialog.querySelector('input')!
  input.value = 'git status'
  input.dispatchEvent(new Event('input'))
  const link = dialog.querySelector('a')!
  expect(link.getAttribute('href')).toBe('/cheatsheets/zh/git#git-status')
  Object.assign(link, { scrollIntoView: vi.fn() })
  const press = (key: string) => input.dispatchEvent(Object.assign(new Event('keydown'), { key }))
  press('ArrowDown')
  expect(link.hasAttribute('data-active')).toBe(true)
  press('Enter')
  expect(dialog.close).toHaveBeenCalledOnce()
  button.click()
  expect(request).toHaveBeenCalledTimes(2)
})

it('uses the current URL when native sharing is unavailable', async () => {
  const { document } = parseHTML(readFileSync('dist/zh/git.html', 'utf8'))
  const writeText = vi.fn(async () => {})
  const href = 'http://localhost:8787/cheatsheets/zh/git#git-status'
  vi.stubGlobal('document', document)
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  vi.stubGlobal('location', { href })
  const { initCopy } = await import('../src/client/copy')
  const labels = JSON.parse(document.body.dataset.messages!)
  initCopy(labels)
  const share = document.getElementById('share')!
  expect(share.getAttribute('aria-label')).toBe(labels.tools.copyLink)
  share.click()
  expect(writeText).toHaveBeenCalledWith(href)
  await vi.waitFor(() => expect(document.getElementById('feedback')!.textContent).toBe(labels.tools.link))
})

it('keeps generic Linux searches separate from Ubuntu searches', () => {
  for (const lang of ['en', 'zh', 'ja', 'ko', 'de', 'fr', 'ru', 'es', 'pt']) {
    const index = JSON.parse(readFileSync(`dist/search/${lang}.json`, 'utf8'))
    const first = (q: string) => searchIndex(index, q, '/cheatsheets/')[0]?.url
    for (const q of ['Linux', 'Linux cheat sheet', 'Linux commands cheat sheet', 'Linux command cheatsheet']) {
      expect(first(q), lang + ' ' + q).toBe('https://linux-commands.labex.io/' + (lang === 'en' ? '' : lang))
    }
    const ubuntu = '/cheatsheets/' + (lang === 'en' ? '' : lang + '/') + 'ubuntu'
    expect(first('Ubuntu')).toBe(ubuntu)
    expect(first('Ubuntu Netplan')).toContain(ubuntu + '#')
  }
})
