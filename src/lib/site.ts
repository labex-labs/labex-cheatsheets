import { SITE_PATH, SUPPORTED_LOCALES, linuxUrl, pythonPath, siteBaseUrl, type Locale } from '../../shared/site'
import { topics } from './topics'
import type en from '../locales/en.json'

export type Messages = typeof en
const messages = import.meta.glob<Messages>('../locales/*.json', { eager: true, import: 'default' })
export const translations = (lang: Locale) => messages[`../locales/${lang}.json`]

// Slugs are relative to the mount point and never include a trailing slash.
export function route(lang: Locale, topic = '') {
  return [lang === 'en' ? '' : lang, topic].filter(Boolean).join('/')
}

const linkedTopics = new Map<string, (lang: Locale) => string>([
  ['python', pythonPath],
  ['linux-commands', linuxUrl],
])

export const href = (lang: Locale, topic = '') =>
  linkedTopics.get(topic)?.(lang) ?? `${SITE_PATH}/${route(lang, topic)}`

const base = siteBaseUrl(import.meta.env.VITE_BASE_URL).slice(0, -SITE_PATH.length)
export function canonical(lang: Locale, topic = '') {
  const url = href(lang, topic)
  return url.startsWith('/') ? base + url : url
}

const localSlugs = topics.map(item => item.slug).filter(slug => !linkedTopics.has(slug))
export const pages = SUPPORTED_LOCALES.flatMap(lang =>
  ['', ...localSlugs].map(topic => ({ lang, topic }))
)
