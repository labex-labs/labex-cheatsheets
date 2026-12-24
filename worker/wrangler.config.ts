import { defineWranglerConfig } from 'wrangler/experimental-config'

export default defineWranglerConfig({
  build: {
    command: 'pnpm run build',
    cwd: '..',
    watchDir: ['../shared', '../src', '../docs', '../public', '../astro.config.ts', '../tailwind.config.js'],
  },
  assetsDirectory: '../dist',
})
