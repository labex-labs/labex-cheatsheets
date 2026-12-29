import { pages } from '../site'
import { topics } from '../topics'

export const cardTopics = pages.filter(page => page.lang === 'en').map(page => page.topic)

const symbols: Record<string, string> = {
  'c-programming': 'c', cpp: 'c-plusplus', golang: 'go', html: 'html-5', shell: 'bash-icon',
  'claude-code': 'claude-icon', docker: 'docker-icon', git: 'git-icon', matplotlib: 'matplotlib-icon',
  mongodb: 'mongodb-icon', mysql: 'mysql-icon', pandas: 'pandas-icon', rhel: 'redhat-icon',
}
const names: Record<string, string> = { database: 'SQL', shell: 'Bash', rhel: 'RHEL' }

export function cardData(topic: string) {
  if (!topic) return { kind: 'home' as const }
  const name = names[topic] ?? topics.find(item => item.slug === topic)!.name
  return { kind: 'topic' as const, name, icon: symbols[topic] ?? topic }
}

export type Card = ReturnType<typeof cardData>
