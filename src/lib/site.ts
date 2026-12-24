import { SITE_PATH, SUPPORTED_LOCALES, pythonPath, siteBaseUrl, type Locale } from '../../shared/site'
import { topics } from './topics'
import type en from '../locales/en.json'

export type Messages = typeof en
const messages = import.meta.glob<Messages>('../locales/*.json', { eager: true, import: 'default' })
export const translations = (lang: Locale) => messages[`../locales/${lang}.json`]

// Slugs are relative to the mount point and never include a trailing slash.
export function route(lang: Locale, topic = '') {
  return [lang === 'en' ? '' : lang, topic].filter(Boolean).join('/')
}

export const href = (lang: Locale, topic = '') =>
  topic === 'python' ? pythonPath(lang) : `${SITE_PATH}/${route(lang, topic)}`

const base = siteBaseUrl(import.meta.env.VITE_BASE_URL).slice(0, -SITE_PATH.length)
export const canonical = (lang: Locale, topic = '') => base + href(lang, topic)

const localSlugs = topics.map(item => item.slug).filter(slug => slug !== 'python')
export const pages = SUPPORTED_LOCALES.flatMap(lang =>
  ['', ...localSlugs].map(topic => ({ lang, topic }))
)
