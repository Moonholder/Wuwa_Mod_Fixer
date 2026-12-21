// src-ui/src/utils/wwmiLanguage.ts
// Lightweight CodeMirror 6 StreamLanguage + theme definitions for WWMI / 3DMigoto INI files.

import { HighlightStyle, StreamLanguage, syntaxHighlighting } from '@codemirror/language'
import type { Extension } from '@codemirror/state'
import { EditorView } from '@codemirror/view'
import { tags as t } from '@lezer/highlight'

interface WwmiStreamState {
  inSectionHeader: boolean
}

const KEYWORD_SET = new Set([
  'if',
  'else',
  'elif',
  'endif',
  'pre',
  'post',
  'global',
  'persist',
  'local',
  'run',
  'checktextureoverride',
  'handling',
  'match_priority',
  'allow_duplicate_hash',
  'type',
  'condition',
])

const PROPERTY_PREFIXES = [
  'ps-t',
  'ps-cb',
  'ps-u',
  'vs-t',
  'vs-cb',
  'cs-t',
  'cs-cb',
  'cs-u',
  'vb',
  'ib',
  'this',
  'hash',
  'filename',
  'format',
  'match_format',
  'match_dhash',
  'match_first_index',
  'match_index_count',
  'override_byte_stride',
  'override_vertex_count',
  'key',
  'back',
]

export const wwmiIniLanguage = StreamLanguage.define<WwmiStreamState>({
  name: 'wwmi-ini',
  languageData: {
    commentTokens: { line: ';' },
  },
  startState: () => ({ inSectionHeader: false }),
  token(stream) {
    if (stream.sol()) {
      stream.eatSpace()
      if (stream.peek() === ';') {
        stream.skipToEnd()
        return 'lineComment'
      }
      if (stream.peek() === '[') {
        stream.skipToEnd()
        return 'heading'
      }
    }

    if (stream.eatSpace()) {
      return null
    }

    if (stream.peek() === ';') {
      stream.skipToEnd()
      return 'lineComment'
    }

    if (stream.peek() === '"') {
      stream.next()
      while (!stream.eol()) {
        const ch = stream.next()
        if (ch === '\\') {
          stream.next()
        } else if (ch === '"') {
          break
        }
      }
      return 'string'
    }

    if (stream.peek() === '$') {
      stream.next()
      stream.eatWhile(/[\w\\.]/)
      return 'variableName'
    }

    if (stream.match(/^(==|!=|<=|>=|&&|\|\||[=<>+\-*/!,])/)) {
      return 'operator'
    }

    if (stream.match(/^[0-9a-fA-F]{8,16}\b/)) {
      return 'number'
    }

    if (stream.match(/^-?\d+(\.\d+)?\b/)) {
      return 'number'
    }

    if (stream.match(/^[\w\\.-]+/)) {
      const word = stream.current().toLowerCase()
      if (KEYWORD_SET.has(word)) {
        return 'keyword'
      }
      if (
        word.startsWith('resource') ||
        word.startsWith('commandlist') ||
        word.startsWith('filter') ||
        word.startsWith('customshader') ||
        word.startsWith('textureoverride')
      ) {
        return 'tagName'
      }
      if (PROPERTY_PREFIXES.some((p) => word === p || word.startsWith(p))) {
        return 'propertyName'
      }
      return 'name'
    }

    stream.next()
    return null
  },
})

const darkHighlight = HighlightStyle.define([
  { tag: t.lineComment, color: '#6b7280', fontStyle: 'italic' },
  { tag: t.heading, color: '#38bdf8', fontWeight: '700' },
  { tag: t.keyword, color: '#c084fc', fontWeight: '600' },
  { tag: t.variableName, color: '#fbbf24' },
  { tag: t.tagName, color: '#34d399', fontWeight: '500' },
  { tag: t.propertyName, color: '#93c5fd' },
  { tag: t.string, color: '#fda4af' },
  { tag: t.number, color: '#fb923c' },
  { tag: t.operator, color: '#94a3b8' },
])

const lightHighlight = HighlightStyle.define([
  { tag: t.lineComment, color: '#71717a', fontStyle: 'italic' },
  { tag: t.heading, color: '#0369a1', fontWeight: '700' },
  { tag: t.keyword, color: '#7e22ce', fontWeight: '600' },
  { tag: t.variableName, color: '#b45309' },
  { tag: t.tagName, color: '#047857', fontWeight: '500' },
  { tag: t.propertyName, color: '#1d4ed8' },
  { tag: t.string, color: '#be123c' },
  { tag: t.number, color: '#c2410c' },
  { tag: t.operator, color: '#64748b' },
])

const darkEditorChrome = EditorView.theme(
  {
    '&': {
      backgroundColor: '#09090b',
      color: '#e4e4e7',
      height: '100%',
      fontSize: '12.5px',
    },
    '.cm-content': {
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      caretColor: '#38bdf8',
      padding: '8px 0',
    },
    '.cm-gutters': {
      backgroundColor: '#111114',
      color: '#52525b',
      borderRight: '1px solid #27272a',
    },
    '.cm-activeLine': {
      backgroundColor: 'rgba(56, 189, 248, 0.07)',
    },
    '.cm-activeLineGutter': {
      backgroundColor: 'rgba(56, 189, 248, 0.12)',
      color: '#e4e4e7',
    },
    '&.cm-focused .cm-selectionBackground, ::selection': {
      backgroundColor: 'rgba(56, 189, 248, 0.25)',
    },
    '.cm-cursor': {
      borderLeftColor: '#38bdf8',
    },
    '.cm-lintRange-error': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'wavy',
      textDecorationColor: '#f87171',
      textUnderlineOffset: '3px',
      backgroundColor: 'rgba(248, 113, 113, 0.08)',
    },
    '.cm-lintRange-warning': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'wavy',
      textDecorationColor: '#fbbf24',
      textUnderlineOffset: '3px',
      backgroundColor: 'rgba(251, 191, 36, 0.06)',
    },
    '.cm-lintRange-info': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'dotted',
      textDecorationColor: '#38bdf8',
      textUnderlineOffset: '3px',
    },
    '.cm-tooltip': {
      backgroundColor: '#18181b',
      border: '1px solid #3f3f46',
      borderRadius: '8px',
      boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.5)',
      color: '#e4e4e7',
    },
    '.cm-tooltip-lint': {
      maxWidth: '460px',
      padding: '4px 0',
    },
    '.cm-diagnostic': {
      padding: '5px 10px',
      fontSize: '11.5px',
      lineHeight: '1.45',
    },
    '.cm-diagnostic-error': {
      borderLeft: '3px solid #f87171',
    },
    '.cm-diagnostic-warning': {
      borderLeft: '3px solid #fbbf24',
    },
    '.cm-diagnostic-info': {
      borderLeft: '3px solid #38bdf8',
    },
    '.cm-diagnosticSource': {
      color: '#71717a',
      fontSize: '10px',
      marginTop: '2px',
    },
    '.cm-diagnosticAction': {
      marginLeft: '0',
      marginTop: '4px',
      padding: '2px 8px',
      borderRadius: '5px',
      border: '1px solid rgba(56, 189, 248, 0.4)',
      backgroundColor: 'rgba(56, 189, 248, 0.14)',
      color: '#7dd3fc',
      fontSize: '10.5px',
      fontWeight: '600',
      cursor: 'pointer',
    },
    '.cm-diagnosticAction:hover': {
      backgroundColor: 'rgba(56, 189, 248, 0.25)',
    },
  },
  { dark: true }
)

const lightEditorChrome = EditorView.theme(
  {
    '&': {
      backgroundColor: '#fafafa',
      color: '#18181b',
      height: '100%',
      fontSize: '12.5px',
    },
    '.cm-content': {
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      caretColor: '#0284c7',
      padding: '8px 0',
    },
    '.cm-gutters': {
      backgroundColor: '#f4f4f5',
      color: '#71717a',
      borderRight: '1px solid #e4e4e7',
    },
    '.cm-activeLine': {
      backgroundColor: 'rgba(2, 132, 199, 0.06)',
    },
    '.cm-activeLineGutter': {
      backgroundColor: 'rgba(2, 132, 199, 0.1)',
      color: '#18181b',
    },
    '&.cm-focused .cm-selectionBackground, ::selection': {
      backgroundColor: 'rgba(2, 132, 199, 0.2)',
    },
    '.cm-cursor': {
      borderLeftColor: '#0284c7',
    },
    '.cm-lintRange-error': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'wavy',
      textDecorationColor: '#dc2626',
      textUnderlineOffset: '3px',
      backgroundColor: 'rgba(220, 38, 38, 0.06)',
    },
    '.cm-lintRange-warning': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'wavy',
      textDecorationColor: '#d97706',
      textUnderlineOffset: '3px',
      backgroundColor: 'rgba(217, 119, 6, 0.06)',
    },
    '.cm-lintRange-info': {
      backgroundImage: 'none',
      textDecorationLine: 'underline',
      textDecorationStyle: 'dotted',
      textDecorationColor: '#0284c7',
      textUnderlineOffset: '3px',
    },
    '.cm-tooltip': {
      backgroundColor: '#ffffff',
      border: '1px solid #d4d4d8',
      borderRadius: '8px',
      boxShadow: '0 8px 20px -4px rgba(0, 0, 0, 0.14)',
      color: '#18181b',
    },
    '.cm-tooltip-lint': {
      maxWidth: '460px',
      padding: '4px 0',
    },
    '.cm-diagnostic': {
      padding: '5px 10px',
      fontSize: '11.5px',
      lineHeight: '1.45',
    },
    '.cm-diagnostic-error': {
      borderLeft: '3px solid #dc2626',
    },
    '.cm-diagnostic-warning': {
      borderLeft: '3px solid #d97706',
    },
    '.cm-diagnostic-info': {
      borderLeft: '3px solid #0284c7',
    },
    '.cm-diagnosticSource': {
      color: '#71717a',
      fontSize: '10px',
      marginTop: '2px',
    },
    '.cm-diagnosticAction': {
      marginLeft: '0',
      marginTop: '4px',
      padding: '2px 8px',
      borderRadius: '5px',
      border: '1px solid rgba(2, 132, 199, 0.35)',
      backgroundColor: 'rgba(2, 132, 199, 0.1)',
      color: '#0369a1',
      fontSize: '10.5px',
      fontWeight: '600',
      cursor: 'pointer',
    },
    '.cm-diagnosticAction:hover': {
      backgroundColor: 'rgba(2, 132, 199, 0.18)',
    },
  },
  { dark: false }
)

export function buildWwmiThemeExtensions(isDark: boolean): Extension[] {
  return isDark
    ? [darkEditorChrome, syntaxHighlighting(darkHighlight)]
    : [lightEditorChrome, syntaxHighlighting(lightHighlight)]
}
