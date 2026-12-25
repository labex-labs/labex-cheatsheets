import { SUPPORTED_LOCALES, type Locale } from '../../../shared/site'
import { loadSheet } from '../../lib/content'
import { topics } from '../../lib/topics'
import { href, translations } from '../../lib/site'

export function getStaticPaths() {
  return SUPPORTED_LOCALES.map(lang => ({ params: { lang } }))
}

export async function GET({ params }: { params: { lang: Locale } }) {
  const { lang } = params
  const ubuntu = await loadSheet(lang, 'ubuntu', true)
  const results = await Promise.all(topics.map(async ({ name, slug }) => {
    const url = href(lang, slug)
    if (slug === 'python') return { name, url, title: translations(lang).sidebar.python, sections: [] }
    if (slug === 'linux-commands') return { name, url, title: ubuntu.resource!.label, sections: [] }
    const sheet = slug === 'ubuntu' ? ubuntu : await loadSheet(lang, slug, true)
    return {
      name, url, title: sheet.heading,
      sections: sheet.sections.map(({ title, label, id, example }) =>
        [title, id, example ?? '', ...(label ? [label] : [])]),
    }
  }))
  return Response.json(results)
}
