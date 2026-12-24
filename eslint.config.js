import js from '@eslint/js'
import globals from 'globals'
import ts from 'typescript-eslint'

export default [
  { ignores: ['dist/', '.astro/', '**/.cloudflare/', '**/.wrangler/'] },
  js.configs.recommended,
  ...ts.configs.recommended,
  { files: ['*.js'], languageOptions: { globals: globals.node } },
]
