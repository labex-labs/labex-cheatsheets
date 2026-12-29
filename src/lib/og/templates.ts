import { cover, icon, title } from './drawing'
import type { Card } from './content'

// A stack of sheets stands in for topics without a compact logo.
function sheets() {
  return `<g transform="translate(858 198)">
    <rect width="218" height="264" rx="27" fill="#95c8aa" transform="rotate(-12 109 132)"/>
    <rect x="24" y="8" width="218" height="264" rx="27" fill="#ffda69" transform="rotate(11 133 140)"/>
    <rect x="11" y="4" width="218" height="264" rx="27" fill="#fff" stroke="#284b38" stroke-width="7"/>
    <path d="M56 71H137M56 123H183M56 164H183M56 205H138" stroke="#284b38" stroke-width="13" stroke-linecap="round"/>
  </g>`
}

export function render(card: Card, brand: string) {
  if (card.kind === 'home') {
    const marks = icon('git-icon', 812, 180, 150) + icon('python', 992, 228, 143) + icon('docker-icon', 836, 342, 184)
    return cover(brand, title(['Programming', 'Cheat Sheets'], '#ffdc66') + marks)
  }
  const tint = card.icon === 'git-icon' ? '#ff946f' : card.icon === 'docker-icon' ? '#83c6ff' : '#ffdc66'
  const mark = icon(card.icon, 843, 195, 286) || sheets()
  return cover(brand, title([card.name, 'Cheat Sheet'], tint) + mark)
}
