// @vitest-environment node
import { afterEach, expect, it, vi } from 'vitest'
import worker from './index'
import { SUPPORTED_LOCALES } from '../shared/site'

function fixture() {
  const data = new Map<string, string>()
  const assets = vi.fn(async () => new Response('static page'))
  const kv = {
    get: async (key: string) => data.get(key) ?? null,
    put: async (key: string, value: string) => { data.set(key, value) },
  }
  const env = { ASSETS: { fetch: assets }, PYTHONCHEATSHEET_QUIZ_KV: kv } as unknown as Env
  const request = (path: string, init?: RequestInit) =>
    worker.fetch(new Request('https://labex.io/cheatsheets' + path, init), env)
  return { request, assets, data }
}

afterEach(() => { vi.unstubAllGlobals() })

it('keeps pages on the asset binding and unknown API paths out of the HTML fallback', async () => {
  const { request, assets } = fixture()
  expect(await (await request('/zh/ubuntu')).text()).toBe('static page')
  const response = await request('/api/unknown')
  expect(response.status).toBe(404)
  expect(await response.json()).toEqual({ error: 'Not found' })
  expect(assets).toHaveBeenCalledTimes(1)
})

it('serves public stats from existing keys without a session', async () => {
  const { request, data } = fixture()
  data.set('quiz:/git:git-commit-1', '12')
  const response = await request('/api/quiz/stats?quizId=git-commit-1&pagePath=/zh/git')
  expect(await response.json()).toMatchObject({ pagePath: '/git', count: 12 })
  expect(response.headers.get('Cache-Control')).toContain('public')
  expect((await request('/api/quiz/stats')).status).toBe(400)
})

it('rejects anonymous requests before reading or writing private data', async () => {
  const { request, data } = fixture()
  expect((await request('/api/user/me')).status).toBe(401)
  expect((await request('/api/quiz/user-status')).status).toBe(401)
  expect((await request('/api/quiz/record', { method: 'POST' })).status).toBe(401)
  expect(data.size).toBe(0)
})

it('uses the authenticated identity and shares progress across translations', async () => {
  const { request, data } = fixture()
  const lookup = vi.fn(async () => Response.json({ user: { id: 42 } }))
  vi.stubGlobal('fetch', lookup)
  const headers = { Cookie: 'session=example' }
  const record = (body: string) => request('/api/quiz/record', { method: 'POST', body, headers })
  expect((await record('invalid')).status).toBe(400)
  const result = await record(JSON.stringify({ quizId: 'q', pagePath: '/es/git', userId: 7 }))
  expect(await result.json()).toMatchObject({ userId: 42, count: 1, completed: true })
  expect(data.get('user:42:quiz:/git:q')).toBe('1')
  expect(data.get('quiz:/git:q')).toBe('1')
  const status = await request('/api/quiz/user-status?quizId=q&pagePath=/ja/git', { headers })
  expect(await status.json()).toMatchObject({ userId: 42, completed: true })
  expect(status.headers.get('Cache-Control')).toContain('no-store')
  expect(lookup).toHaveBeenCalledTimes(1)
})

it.each(SUPPORTED_LOCALES)('permanently redirects legacy %s Python URLs in one hop', async lang => {
  const { request, assets } = fixture()
  const locale = lang === 'en' ? '' : lang
  const from = (locale ? '/' + locale : '') + '/python'
  const query = '?ref=old%20bookmark&topic=lists&topic=sets'
  for (const suffix of ['', '/', '.html', '/index.html']) {
    const response = await request(from + suffix + query)
    expect(response.status).toBe(301)
    expect(response.headers.get('Location')).toBe('https://labex.io/pythoncheatsheet/' + locale + query)
  }
  expect(assets).not.toHaveBeenCalled()
})

it.each(SUPPORTED_LOCALES)('redirects legacy %s Linux pages directly to their command directory', async lang => {
  const { request, assets } = fixture()
  const locale = lang === 'en' ? '' : lang
  const from = (locale ? '/' + locale : '') + '/linux'
  const query = '?ref=old%20bookmark&cmd=ls&cmd=cd'
  for (const suffix of ['', '/', '.html', '/index.html']) {
    const response = await request(from + suffix + query)
    expect(response.status).toBe(301)
    expect(response.headers.get('Location')).toBe('https://linux-commands.labex.io/' + locale + query)
  }
  expect(assets).not.toHaveBeenCalled()
})

it('keeps existing Linux quiz counts for translated Ubuntu pages', async () => {
  const { request, data } = fixture()
  data.set('quiz:/linux:linux-grep-1', '17')
  const response = await request('/api/quiz/stats?quizId=linux-grep-1&pagePath=/ja/ubuntu')
  expect(await response.json()).toMatchObject({ pagePath: '/ubuntu', count: 17 })
})

it('leaves PDFs and unrelated paths on the asset binding', async () => {
  const { request, assets } = fixture()
  const paths = [
    '/pdf/python-cheatsheet.pdf', '/python-other', '/python/other', '/xx/python',
    '/pdf/linux-cheatsheet.pdf', '/pdf/zh/linux-cheatsheet.pdf', '/linux-other', '/linux/other', '/xx/linux',
  ]
  for (const path of paths) {
    expect(await (await request(path)).text()).toBe('static page')
  }
  expect(assets).toHaveBeenCalledTimes(paths.length)
})
