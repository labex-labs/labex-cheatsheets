import { SITE_PATH, SUPPORTED_LOCALES, siteBaseUrl, type Locale } from '../../shared/site'
import { topics } from './topics'
import type en from '../locales/en.json'

export type Messages = typeof en
const messages = import.meta.glob<Messages>('../locales/*.json', { eager: true, import: 'default' })
export const translations = (lang: Locale) => messages[`../locales/${lang}.json`]

// Slugs are relative to the mount point and never include a trailing slash.
export function route(lang: Locale, topic = '') {
  return [lang === 'en' ? '' : lang, topic].filter(Boolean).join('/')
}

export const href = (lang: Locale, topic = '') => `${SITE_PATH}/${route(lang, topic)}`
const base = siteBaseUrl(import.meta.env.VITE_BASE_URL)
export const canonical = (lang: Locale, topic = '') => `${base}/${route(lang, topic)}`

export const pages = SUPPORTED_LOCALES.flatMap(lang =>
  ['', ...topics.map(item => item.slug)].map(topic => ({ lang, topic }))
)
