import { readFileSync, existsSync } from 'node:fs'
import { expect, it } from 'vitest'
import { parseHTML } from 'linkedom'
import { groups, topics } from '../src/lib/topics'
import { pages, href, route, canonical, translations } from '../src/lib/site'
import { SITE_PATH, SUPPORTED_LOCALES } from '../shared/site'

it('preserves published anchors for ligatures, accented text and non-Latin headings', () => {
  const html = (path: string) => readFileSync('dist/' + path + '.html', 'utf8')
  expect(html('fr/kubernetes')).toContain('id="gestion-des-noeuds-kubectl-get-nodes"')
  expect(html('de/tmux')).toContain('id="bereiche-wechseln-vergrossern-und-schliessen"')
  expect(html('zh/ubuntu')).toContain('id="发行版与内核"')
})

it('serves every translated page, local reference, quiz and canonical URL', () => {
  const sitemap = readFileSync('dist/sitemap.xml', 'utf8')
  expect(sitemap).not.toMatch(/<(priority|changefreq)>/)
  const records = new Map(Array.from(sitemap.matchAll(/<url>\s*<loc>(.*?)<\/loc>([\s\S]*?)<\/url>/g),
    ([, url, rest]) => [url, rest.match(/<lastmod>(.*?)<\/lastmod>/)?.[1]]))
  expect(records.size).toBe(pages.length)
  expect(sitemap.match(/hreflang="x-default"/g)).toHaveLength(pages.length)
  expect(sitemap).not.toContain('/pythoncheatsheet/')
  expect(sitemap).not.toContain('linux-commands')
  expect(sitemap).not.toMatch(/\/cheatsheets\/(?:[a-z]{2}\/)?linux\b/)
  expect(sitemap).not.toMatch(/\/cheatsheets\/(?:[a-z]{2}\/)?python\b/)
  const downloads = new Map<string, string>()
  const anchors = new Map<string, Set<string>>()
  const links = new Set<string>()
  const quizKeys = new Map<string, string[]>()
  for (const { lang, topic } of pages) {
    const pathname = href(lang, topic)
    const python = '/pythoncheatsheet/' + (lang === 'en' ? '' : lang)
    const html = readFileSync(`dist/${route(lang, topic) || 'index'}.html`, 'utf8')
    const { document } = parseHTML(html)
    expect(document.documentElement.lang, pathname).toBe(lang)
    expect(document.querySelectorAll('h1'), pathname).toHaveLength(1)
    expect(document.querySelector('link[rel=canonical]')?.getAttribute('href')).toBe(canonical(lang, topic))
    const url = canonical(lang, topic)
    expect(records.has(url)).toBe(true)
    expect(document.querySelector('meta[name=keywords]')).toBeNull()
    const schema = Array.from(document.querySelectorAll('script[type="application/ld+json"]'),
      script => JSON.parse(script.textContent!))
    const crumbs = schema.find(item => item['@type'] === 'BreadcrumbList')
    const t = translations(lang)
    const description = document.querySelector('meta[name="description"]')?.getAttribute('content')
    const title = document.querySelector('title')?.textContent
    const summaries: Record<string, string> = t.seo.descriptions
    expect(description, pathname).toBe(topic ? summaries[topic] : t.home.description)
    expect(description, pathname).toContain('PDF')
    expect(schema[0]).toMatchObject({ name: title, description })
    expect(document.querySelector('meta[property="og:title"]')?.getAttribute('content')).toBe(title)
    if (!topic || topic === 'git') expect(title, pathname).toMatch(/2027.*PDF/)
    if (!topic) expect(document.querySelector('h1')?.textContent).toBe(t.home.title)
    const sections = Array.from(document.querySelectorAll('article h2'), el => '#' + el.id)
    const linksIn = (selector: string) => Array.from(document.querySelectorAll(selector), a => a.getAttribute('href'))
    const directory = topics.map(item => href(lang, item.slug))
    const root = 'https://linux-commands.labex.io/' + (lang === 'en' ? '' : lang)
    expect(directory.slice(0, 2)).toEqual([root, href(lang, 'ubuntu')])
    expect(directory).toContain(python)
    expect(linksIn('#sites nav a')).toEqual([href(lang), root, python])
    expect(linksIn('#sites a[aria-current="location"]')).toEqual([href(lang)])
    expect(linksIn('#sites a[target], a[href^="https://linux-commands.labex.io/"][target]')).toEqual([])
    expect(html.includes('pythoncheatsheet.org'), pathname).toBe(false)
    for (const link of linksIn('a[href^="/pythoncheatsheet/"]')) expect(link, pathname).toBe(python)
    for (const nav of topic ? ['aside nav', '#menu nav'] : ['#menu nav']) {
      expect(linksIn(`${nav} details a`), pathname).toEqual(directory)
      expect(document.querySelectorAll(`${nav} details[open]`), pathname).toHaveLength(topic ? 1 : 0)
      if (topic) expect(linksIn(`${nav} details[open] a[aria-current="page"]`)).toEqual([pathname])
    }
    if (sections.length > 1) {
      expect(linksIn('#mobile-toc a'), pathname).toEqual(sections)
      expect(document.querySelector('#mobile-toc summary')?.textContent?.trim()).toBe(t.common.contents)
    }
    if (topic) {
      expect(linksIn('#toc li a')).toEqual(sections)
      expect(linksIn('#toc .back-top')).toEqual(['#top'])
      expect(linksIn('.prose .permalink')).toEqual(
        Array.from(document.querySelectorAll('.prose h2, .prose h3'), el => '#' + el.id)
      )
      const pdf = document.querySelector('.article-tools a.pdf-download[download]')!
      expect(pdf.textContent).toContain(t.common.downloadPdf)
      expect(pdf.getAttribute('href'), pathname).toBe(downloads.get(pathname))
      expect(pdf.getAttribute('title')).toBe(lang === 'en' || topic === 'ubuntu' ? t.common.pdfHint : t.common.englishPdfHint)
      const article = schema.find(item => item['@type'] === 'Article')
      expect(article.articleSection).toBeTruthy()
      expect(article.headline).toBe(document.querySelector('h1')?.textContent?.trim())
      expect(article.dateModified).toBe(records.get(url))
      expect(document.querySelector('meta[property="article:modified_time"]')?.getAttribute('content')).toBe(records.get(url))
      expect(crumbs.itemListElement.map((item: { item: string }) => item.item)).toEqual([canonical(lang), url])
      expect(linksIn('article > nav a')).toEqual([href(lang)])
    } else {
      expect(crumbs).toBeUndefined()
      expect(linksIn('.opening a.feature-card')).toEqual(['https://labex.io/' + route(lang, 'learn')])
      expect(document.querySelector('.feature-card strong')?.textContent).toBe(t.home.feature.title)
      const icons = document.querySelectorAll('.path-cover img')
      expect(icons.length).toBeGreaterThan(1)
      for (const icon of icons) {
        const src = icon.getAttribute('src')!
        expect(src.startsWith(SITE_PATH + '/')).toBe(true)
        expect(existsSync('dist' + src.slice(SITE_PATH.length)), src).toBe(true)
      }
      expect(schema[0]['@type']).toBe('CollectionPage')
      expect(schema[0].mainEntity.itemListElement.map((entry: { url: string }) => entry.url))
        .toEqual(topics.map(item => canonical(lang, item.slug)))
      expect(document.querySelector('aside')).toBeNull()
      expect(linksIn('#directory ul a:not([download])')).toEqual(directory)
      const buttons = document.querySelectorAll('#directory a[download]')
      expect(buttons).toHaveLength(topics.length)
      buttons.forEach((button, i) => {
        const { name, slug } = topics[i]
        const pdf = button.getAttribute('href')!
        const language = ['linux-commands', 'ubuntu'].includes(slug) ? lang : 'en'
        expect(button.getAttribute('hreflang')).toBe(language)
        expect(button.getAttribute('aria-label')).toContain(name)
        expect(button.getAttribute('title')).toBe(language === lang ? t.common.pdfHint : t.common.englishPdfHint)
        if (slug === 'linux-commands') expect(pdf).toBe(SITE_PATH + '/pdf/' + route(lang, 'linux-cheatsheet.pdf'))
        if (slug === 'python') expect(pdf).toBe(SITE_PATH + '/pdf/python-cheatsheet.pdf')
        downloads.set(href(lang, slug), pdf)
      })
      expect(document.querySelector('.directory-heading span')?.textContent).toBe(String(topics.length))
      expect(schema[0].mainEntity.itemListElement[0].url).toBe(root)
      for (const group of groups) {
        expect(document.getElementById(group.id)?.textContent?.trim()).toBe(t.sidebar.categories[group.id])
      }
    }
    for (const locale of SUPPORTED_LOCALES) {
      expect(document.querySelector(`link[hreflang="${locale}"]`)?.getAttribute('href')).toBe(canonical(locale, topic))
    }
    const ids = Array.from(document.querySelectorAll('[id]'), el => el.id)
    anchors.set(pathname, new Set(ids))
    expect(new Set(ids).size, pathname).toBe(ids.length)

    for (const a of document.querySelectorAll('a[href]')) {
      const url = a.getAttribute('href')!
      if (url.startsWith('#')) links.add(pathname + url)
      else if (url.startsWith('/') && url !== python) links.add(url)
    }
    if (!topic) continue
    const source = readFileSync(`docs/cheatsheets/${lang}/${topic}.md`, 'utf8')
    for (const a of document.querySelectorAll('.prose a[href]')) {
      const dest = a.getAttribute('href')!
      if (dest.startsWith('https://linux-commands.labex.io/')) expect([root, root + '#network']).toContain(dest)
      if (dest === href(lang, 'ubuntu')) expect(a.textContent, pathname).toContain('Ubuntu')
    }
    if (topic === 'ubuntu') {
      expect(existsSync('dist/' + route(lang, 'linux.html'))).toBe(false)
      expect(url).toBe('https://labex.io/cheatsheets/' + route(lang, 'ubuntu'))
      expect(linksIn('a[rel=prev]')).toEqual([root])
      const linuxPdf = readFileSync('dist/pdf/' + route(lang, 'linux-cheatsheet.pdf'), 'latin1')
      expect(linuxPdf).toContain('/Subject (' + root + ')')
      if (lang === 'en') expect(linuxPdf).toContain('/Title (Linux Commands Cheat Sheet)')
      expect(linksIn('.article-tools a.practice')).toEqual([root])
      expect(linksIn('.article-tools a[download]')).toEqual(['/cheatsheets/pdf/' + route(lang, 'ubuntu-cheatsheet.pdf')])
      expect(document.querySelector('h1')?.textContent).toContain('Ubuntu')
      expect(html).not.toContain('&lt;!-- anchors:')
      for (const [, group] of source.matchAll(/^<!-- anchors: (.+) -->$/gm))
        for (const id of group.split(' ')) expect(document.getElementById(id), pathname + '#' + id).toBeTruthy()
    }
    if (source.includes('](https://labex.io/pythoncheatsheet/')) {
      expect(linksIn('.prose a'), pathname).toContain(python)
    }
    const examples = Array.from(source.matchAll(/^<!-- quick(?:\[.+?\])?: (.+) -->$/gm), m => m[1])
    expect(Array.from(document.querySelectorAll('.quick td code'), el => el.textContent), pathname).toEqual(examples)
    expect(document.querySelectorAll('.quick button[data-copy]')).toHaveLength(examples.length)
    expect(html).not.toContain('&lt;!-- quick')
    for (const link of linksIn('.quick th a')) expect(document.getElementById(link!.slice(1))?.tagName).toBe('H3')
    {
      expect(document.querySelector('.references .reference'), pathname).toBeTruthy()
      const tables = Array.from(document.querySelectorAll('.reference table'))
      expect(tables.length, pathname).toBe(source.match(/^\| --- \| --- \|$/gm)?.length ?? 0)
      expect(document.querySelectorAll('.reference .example pre').length, pathname)
        .toBe(document.querySelectorAll('.reference pre').length)
      expect(document.querySelectorAll('.reference .note-group').length > 0, pathname).toBe(source.includes('```notes'))
      for (const table of tables) {
        expect(table.getAttribute('aria-labelledby')).toBe(table.closest('.reference')?.querySelector('h3')?.id)
        expect(table.querySelectorAll('thead th[scope=col]')).toHaveLength(2)
        const rows = table.querySelectorAll('tbody tr').length
        expect(table.querySelectorAll('th[scope=row]')).toHaveLength(rows)
        expect(table.querySelectorAll('td [data-copy]')).toHaveLength(rows)
      }
      if (topic === 'vim' || topic === 'tmux') expect(document.querySelector('.reference kbd kbd')).toBeTruthy()
      if (topic === 'tmux') {
        const labels = Array.from(document.querySelectorAll('.comparison th'), th => th.textContent).slice(1)
        expect(labels).toHaveLength(2)
        for (const row of document.querySelectorAll('.comparison tbody tr')) {
          expect(Array.from(row.querySelectorAll('[data-column]'), cell => cell.getAttribute('data-column'))).toEqual(labels)
        }
      }
      if (topic === 'jenkins') {
        expect(document.querySelector('.note-group ol')).toBeTruthy()
        expect(Array.from(document.querySelectorAll('.note-group li')).some(item => /^\d+\. /.test(item.textContent!))).toBe(false)
      }
      if (topic === 'vim') expect(document.querySelector('.prose pre')).toBeNull()
      if (topic === 'javascript') expect(document.querySelector('.reference details.example pre')).toBeTruthy()
    }
    const quizIds = Array.from(source.matchAll(/^:::quiz (.+)$/gm), m => m[1])
    const quizzes = document.querySelectorAll('[data-quiz]')
    expect(Array.from(quizzes, el => el.getAttribute('data-quiz')), pathname).toEqual(quizIds)
    expect(new Set(quizIds).size, pathname).toBe(quizIds.length)
    const keys = Array.from(quizzes, el => [el.getAttribute('data-quiz'), el.getAttribute('data-correct')].join(':'))
    if (lang === 'en') quizKeys.set(topic, keys)
    else expect(keys, pathname).toEqual(quizKeys.get(topic))
    for (const quiz of quizzes) {
      expect(quiz.querySelectorAll('.choice'), pathname).toHaveLength(4)
      expect(quiz.querySelector('[data-answer]')?.hasAttribute('hidden')).toBe(true)
    }
  }
  for (const link of links) {
    const [path, fragment] = link.split('#')
    if (path.includes('/pdf/')) {
      expect(existsSync(path.replace('/cheatsheets/', 'dist/')), path).toBe(true)
    } else {
      expect(anchors.has(path), link).toBe(true)
      if (fragment) expect(anchors.get(path)?.has(decodeURIComponent(fragment)), link).toBe(true)
    }
  }
}, 60000)

it('links each practice button to the relevant learning path in the reader’s language', () => {
  const paths = {
    subnetting: 'networking', markdown: 'git', regex: 'python', gdb: 'c',
    vim: 'linux', neovim: 'linux', tmux: 'linux',
    conda: 'python', 'big-o-notation': 'python', 'claude-code': 'devops',
    powershell: 'shell', openssl: 'cybersecurity', rust: 'rust', jq: 'shell',
  }
  for (const [topic, path] of Object.entries(paths)) {
    for (const lang of SUPPORTED_LOCALES) {
      const file = route(lang, topic)
      const { document } = parseHTML(readFileSync(`dist/${file}.html`, 'utf8'))
      const button = document.querySelector('.article-tools a.practice')
      expect(button?.getAttribute('href'), file).toBe(`https://labex.io/${route(lang, 'learn/' + path)}`)
      expect(button?.textContent?.trim(), file).toBe(translations(lang).common.practice)
    }
  }
})

it('lists every IPv4 prefix with its contiguous subnet mask and total address count', () => {
  for (const lang of SUPPORTED_LOCALES) {
    const file = route(lang, 'subnetting')
    const { document } = parseHTML(readFileSync(`dist/${file}.html`, 'utf8'))
    const prefixes = new Set<number>()
    for (const row of document.querySelectorAll('.comparison tbody tr')) {
      const [cidr, mask, count] = Array.from(row.querySelectorAll('td'), cell => cell.textContent!)
      const bits = Number(cidr.slice(1))
      prefixes.add(bits)
      const binary = '1'.repeat(bits).padEnd(32, '0')
      expect(mask, file + cidr).toBe(binary.match(/.{8}/g)!.map(byte => parseInt(byte, 2)).join('.'))
      expect(Number(count), file + cidr).toBe(2 ** (32 - bits))
    }
    expect([...prefixes].sort((a, b) => a - b)).toEqual(Array.from({ length: 33 }, (_, i) => i))
  }
})

it('shares the localized header and the LabEx directory on home, article and error pages', () => {
  for (const lang of SUPPORTED_LOCALES) {
    const { footer } = translations(lang)
    for (const topic of ['', 'git', '404']) {
      const html = readFileSync(`dist/${route(lang, topic) || 'index'}.html`, 'utf8')
      const { document } = parseHTML(html)
      expect(document.querySelector('header .brand')?.closest('a')?.getAttribute('href')).toBe('https://labex.io/learn')
      expect(document.querySelector('header .site-name')?.getAttribute('href')).toBe(href(lang))
      expect(document.querySelectorAll('#languages a')).toHaveLength(SUPPORTED_LOCALES.length)
      const lab = (slug: string) => 'https://labex.io/' + route(lang, slug)
      const columns = document.querySelectorAll('#footer .footer-column')
      expect(Array.from(columns, column => column.children.length)).toEqual([1, 2, 2, 2])
      const sections = document.querySelectorAll('#footer section')
      const titles = [translations(lang).navbar.cheatsheets, footer.roadmaps, footer.paths, footer.courses,
        footer.playgrounds, 'Linux Journey', footer.resourcesAndSupport]
      expect(sections).toHaveLength(titles.length)
      sections.forEach((section, i) => {
        const heading = section.querySelector('h2')!
        const button = heading.querySelector('button')!
        expect(button.getAttribute('aria-label')).toBe(titles[i])
        expect(button.getAttribute('aria-controls')).toBe(section.querySelector('.footer-groups')?.id)
        expect(heading.textContent?.trim()).toBe(titles[i])
      })
      const links = document.querySelectorAll('#footer a')
      const urls = new Set(Array.from(links, link => link.getAttribute('href')!))
      expect(links).toHaveLength(201)
      const roadmapRoot = lang === 'zh' ? 'https://labex.io/zh/roadmaps' : 'https://labex.io/roadmaps'
      for (const url of [href(lang), roadmapRoot, lab('skilltrees'), lab('learn'), lab('linuxjourney'), lab('playgrounds')]) {
        expect(urls.has(url), url).toBe(false)
      }
      expect([...urls].filter(url => url.startsWith(roadmapRoot + '/'))).toHaveLength(12)
      expect(urls.size).toBe(links.length)
      expect(Array.from(links).every(link => link.textContent?.trim())).toBe(true)
      expect(document.querySelector('.footer-shortcuts')).toBeNull()
      expect(Array.from(document.querySelectorAll('.footer-columns a'), link => link.getAttribute('href'))).toEqual(expect.arrayContaining([
        href(lang, 'linux-commands'), 'https://labex.io' + href(lang, 'python'),
        lab('playgrounds/linux'), lab('free-labs'),
      ]))
      const current = document.querySelector('#footer a[aria-current="page"]')
      expect(current?.getAttribute('href')).toBe(topic && topic !== '404' ? href(lang, topic) : undefined)
      for (const { slug } of topics) {
        const url = href(lang, slug)
        expect(urls.has(slug === 'python' ? 'https://labex.io' + url : url), slug).toBe(true)
      }
      for (const [prefix, count] of Object.entries({ learn: 43, courses: 24, 'linuxjourney/courses': 34, playgrounds: 18 })) {
        expect([...urls].filter(url => url.startsWith(lab(prefix + '/')))).toHaveLength(count)
      }
      for (const slug of ['learn/go', 'courses/git-for-beginners', 'linuxjourney/courses/command-line',
        'playgrounds/archlinux', 'privacy', 'terms']) {
        expect(urls.has(lab(slug)), slug).toBe(true)
      }
      expect(urls.has('https://github.com/labex-labs/labex-cheatsheets')).toBe(true)
      expect(urls.has('#top')).toBe(true)
      const slogan = document.querySelector('footer .signoff h2')!
      expect(slogan.children).toHaveLength(0)
      expect(slogan.textContent).toBe(footer.slogan)
    }
  }
})

it('indexes every localized section and points each result at the rendered heading', () => {
  const examples = new Map<string, string[]>()
  for (const lang of SUPPORTED_LOCALES) {
    const index: { url: string; sections: [string, string, string][] }[] = JSON.parse(
      readFileSync(`dist/search/${lang}.json`, 'utf8')
    )
    expect(index.map(page => page.url)).toEqual(topics.map(item => href(lang, item.slug)))
    for (const [i, page] of index.entries()) {
      const slug = topics[i].slug
      if (slug === 'python' || slug === 'linux-commands') {
        const base = slug === 'python' ? '/pythoncheatsheet/' : 'https://linux-commands.labex.io/'
        expect(page.url).toBe(base + (lang === 'en' ? '' : lang))
        expect(page.sections).toEqual([])
        expect(existsSync(`dist/${route(lang, slug)}.html`)).toBe(false)
        continue
      }
      const html = readFileSync(`dist/${route(lang, slug)}.html`, 'utf8')
      const { document } = parseHTML(html)
      const ids = Array.from(document.querySelectorAll('.prose h2, .prose h3'), el => el.id)
      expect(page.sections.map(([, id]) => id), page.url).toEqual(ids)
      const snippets = page.sections.map(([, , code]) => code).filter(Boolean)
      if (lang === 'en') examples.set(slug, snippets)
      else expect(snippets, page.url).toEqual(examples.get(slug))
    }
  }
}, 60000)
