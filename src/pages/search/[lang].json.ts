import { SUPPORTED_LOCALES, type Locale } from '../../../shared/site'
import { loadSheet } from '../../lib/content'
import { topics } from '../../lib/topics'
import { href } from '../../lib/site'

export function getStaticPaths() {
  return SUPPORTED_LOCALES.map(lang => ({ params: { lang } }))
}

export async function GET({ params }: { params: { lang: Locale } }) {
  const { lang } = params
  const results = await Promise.all(topics.map(async ({ name, slug }) => {
    const sheet = await loadSheet(lang, slug, true)
    return {
      name, url: href(lang, slug), title: sheet.heading,
      sections: sheet.sections.map(({ title, label, id, example }) =>
        [title, id, example ?? '', ...(label ? [label] : [])]),
    }
  }))
  return Response.json(results)
}
