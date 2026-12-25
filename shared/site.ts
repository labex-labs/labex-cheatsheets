export const SITE_PATH = '/cheatsheets'
export const API_PATH = `${SITE_PATH}/api`
export const SUPPORTED_LOCALES = ['en', 'zh', 'es', 'fr', 'de', 'ja', 'ru', 'ko', 'pt'] as const
export type Locale = typeof SUPPORTED_LOCALES[number]

export const pythonPath = (lang: Locale) => '/pythoncheatsheet/' + (lang === 'en' ? '' : lang)

export const linuxUrl = (lang: Locale) => 'https://linux-commands.labex.io/' + (lang === 'en' ? '' : lang)

// Match only former topic pages. Downloads stay on the collection's asset binding.
export const topicRedirects = new Map<string, string>()
for (const lang of SUPPORTED_LOCALES) {
  const prefix = SITE_PATH + (lang === 'en' ? '' : '/' + lang)
  topicRedirects.set(prefix + '/python', pythonPath(lang))
  topicRedirects.set(prefix + '/linux', linuxUrl(lang))
}

// Accept a bare host or a URL that already includes the mount path.
export function siteBaseUrl(host = 'labex.io'): string {
  const url = new URL(host.includes('://') ? host : `https://${host || 'labex.io'}`)
  const prefix = url.pathname.replace(/\/$/, '')
  return url.origin + (prefix.endsWith(SITE_PATH) ? prefix : prefix + SITE_PATH)
}

// Keep existing KV keys shared by every translation of a quiz.
export function withoutLocale(path: string): string {
  const segments = path.split('/').filter(Boolean)
  return SUPPORTED_LOCALES.includes(segments[0] as Locale)
    ? '/' + segments.slice(1).join('/')
    : path
}
