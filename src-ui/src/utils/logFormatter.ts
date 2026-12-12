// Markdown and terminal log preformatting with sanitized HTML output for the console view.

import { marked } from 'marked'
import DOMPurify from 'dompurify'
import { i18n } from '../i18n'

function escapeHtml(unsafe: string): string {
  return unsafe
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
}

marked.setOptions({
  breaks: true,
  gfm: true,
})

const customRenderer = new marked.Renderer()

customRenderer.code = function ({ text, lang }) {
  const displayLang = (lang || 'ini').toUpperCase()
  const safeCode = escapeHtml(text)
  const encodedCode = encodeURIComponent(text)
  const copyLabel = (i18n.global.t('console.copy') as string) || 'Copy'
  return `<div class="code-card my-2.5 rounded-lg overflow-hidden border border-zinc-200/90 dark:border-zinc-700/60 shadow-sm"><div class="code-card-header flex justify-between items-center px-3.5 py-1.5 bg-zinc-100/90 dark:bg-[#161922] border-b border-zinc-200/80 dark:border-zinc-700/60 text-[11px] font-mono select-none"><div class="flex items-center gap-1.5 text-zinc-600 dark:text-zinc-400 font-semibold"><span class="w-2 h-2 rounded-full bg-sky-500 dark:bg-sky-400 inline-block shadow-[0_0_6px_rgba(56,189,248,0.5)]"></span><span>${displayLang}</span></div><button type="button" class="copy-code-btn inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] text-zinc-600 dark:text-zinc-300 hover:text-sky-600 dark:hover:text-sky-400 bg-white/80 dark:bg-white/[0.06] hover:bg-zinc-200/70 dark:hover:bg-white/10 border border-zinc-200 dark:border-zinc-700/50 transition-all cursor-pointer select-none active:scale-95" data-code="${encodedCode}"><svg class="w-3.5 h-3.5 copy-icon pointer-events-none text-current" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/></svg><span class="copy-text pointer-events-none font-sans font-medium text-[11px]">${copyLabel}</span></button></div><pre class="!m-0 !p-3.5 !rounded-none !border-none !bg-[#0b0c11]"><code class="text-[12px] font-mono leading-relaxed text-emerald-400 select-text">${safeCode}</code></pre></div>`
}

marked.use({ renderer: customRenderer })

export function renderMarkdown(content: string): string {
  if (!content) return ''
  const rawHtml = marked.parse(content) as string
  return DOMPurify.sanitize(rawHtml, {
    ALLOWED_TAGS: [
      'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
      'p', 'b', 'i', 'strong', 'em', 'strike',
      'code', 'hr', 'br', 'ul', 'ol', 'li',
      'blockquote', 'pre', 'a', 'span', 'div',
      'button', 'svg', 'path',
    ],
    ALLOWED_ATTR: [
      'href', 'target', 'rel', 'class', 'style',
      'type', 'data-code', 'fill', 'stroke', 'viewBox',
      'stroke-width', 'stroke-linecap', 'stroke-linejoin', 'd',
    ],
  })
}

const REGEX_HASH = /\b([0-9a-fA-F]{8,16})\b/g
const REGEX_PATH = /(C:|D:|E:|F:|\/)?([\w\-\.\s\\]+\\[\w\-\.\s\\]+\.\w{3,4})/g

export function preformatLog(msg: string): string {
  let safeMsg = escapeHtml(msg)

  safeMsg = safeMsg.replace(/^\[INFO\]\s*/, '<span class="inline-flex bg-sky-500/10 text-sky-400 font-bold px-1.5 py-0.5 rounded text-[10px] border border-sky-500/20 mr-1.5 select-none tracking-wide">INFO</span>')
  safeMsg = safeMsg.replace(/^\[WARN\]\s*/, '<span class="inline-flex bg-amber-500/10 text-amber-400 font-bold px-1.5 py-0.5 rounded text-[10px] border border-amber-500/20 mr-1.5 select-none tracking-wide">WARN</span>')
  safeMsg = safeMsg.replace(/^\[ERROR\]\s*/, '<span class="inline-flex bg-rose-500/10 text-rose-400 font-bold px-1.5 py-0.5 rounded text-[10px] border border-rose-500/20 mr-1.5 select-none tracking-wide">ERROR</span>')
  safeMsg = safeMsg.replace(/^\[OK\]\s*/, '<span class="inline-flex bg-emerald-500/10 text-emerald-400 font-bold px-1.5 py-0.5 rounded text-[10px] border border-emerald-500/20 mr-1.5 select-none tracking-wide">SUCCESS</span>')
  safeMsg = safeMsg.replace(/^\[DEBUG\]\s*/, '<span class="inline-flex bg-zinc-500/10 text-zinc-400 font-bold px-1.5 py-0.5 rounded text-[10px] border border-zinc-500/20 mr-1.5 select-none tracking-wide">DEBUG</span>')

  safeMsg = safeMsg.replace(REGEX_HASH, '<span class="text-sky-300 font-bold">$1</span>')
  safeMsg = safeMsg.replace(REGEX_PATH, '<span class="text-zinc-400 underline decoration-zinc-600 underline-offset-2 break-all">$&</span>')

  safeMsg = safeMsg.replace(/`([^`]+)`/g, '<code class="bg-zinc-200/60 dark:bg-zinc-800 text-sky-600 dark:text-sky-300 px-1 py-0.5 rounded text-[11px] font-mono border border-zinc-300/50 dark:border-zinc-700/60">$1</code>')
  safeMsg = safeMsg.replace(/\*\*([^*]+)\*\*/g, '<strong class="font-bold text-zinc-900 dark:text-zinc-100">$1</strong>')

  return safeMsg
}
