import { readFileSync } from 'node:fs'
import { parseHTML } from 'linkedom'
import MarkdownIt from 'markdown-it'
import { expect, it } from 'vitest'
import { siteBaseUrl, SUPPORTED_LOCALES, withoutLocale } from '../shared/site'
import { topics } from '../src/lib/topics'

it('links every topic in the README to its public English page in directory order', () => {
  const readme = readFileSync('README.md', 'utf8')
  const { document } = parseHTML(new MarkdownIt().render(readme))
  const links = document.querySelectorAll('table a[href^="https://labex.io/"]')
  expect(Array.from(links, link => link.getAttribute('href')))
    .toEqual(topics.map(({ slug }) =>
      slug === 'python' ? 'https://labex.io/pythoncheatsheet/' : `${siteBaseUrl()}/${slug}`
    ))
})

it('mounts canonical and sitemap URLs under /cheatsheets exactly once', () => {
  expect(siteBaseUrl()).toBe('https://labex.io/cheatsheets')
  expect(siteBaseUrl('https://labex.io/cheatsheets/')).toBe(siteBaseUrl())
  expect(siteBaseUrl('example.com/preview')).toBe('https://example.com/preview/cheatsheets')
})

it.each(SUPPORTED_LOCALES)('shares quiz keys for %s without removing the topic', locale => {
  expect(withoutLocale(`/${locale}/git`)).toBe('/git')
  expect(withoutLocale(`/${locale}`)).toBe('/')
  expect(withoutLocale('/javascript')).toBe('/javascript')
})
