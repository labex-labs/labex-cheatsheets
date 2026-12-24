import { expect, it } from 'vitest'
import { siteBaseUrl, SUPPORTED_LOCALES, withoutLocale } from '../shared/site'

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
