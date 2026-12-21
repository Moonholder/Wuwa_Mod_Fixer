// src-ui/src/utils/keybindRecorder.ts
// Translates browser KeyboardEvents into 3DMigoto / WWMI keybind notation (e.g. "ctrl k", "alt VK_F2", "VK_UP").

export const SPECIAL_3DMIGOTO_KEYS = [
  'VK_XBUTTON1',
  'VK_XBUTTON2',
  'VK_MBUTTON',
  'VK_TAB',
  'VK_SPACE',
  'VK_OEM_MINUS',
  'VK_OEM_PLUS',
  'VK_OEM_4',
  'VK_OEM_6',
  'VK_UP',
  'VK_DOWN',
  'VK_LEFT',
  'VK_RIGHT',
] as const

const MODIFIER_CODES = new Set([
  'ControlLeft',
  'ControlRight',
  'AltLeft',
  'AltRight',
  'ShiftLeft',
  'ShiftRight',
  'MetaLeft',
  'MetaRight',
])

const CODE_TO_MIGOTO: Record<string, string> = {
  Space: 'VK_SPACE',
  Enter: 'VK_RETURN',
  NumpadEnter: 'VK_RETURN',
  Tab: 'VK_TAB',
  Backspace: 'VK_BACK',
  Insert: 'VK_INSERT',
  Delete: 'VK_DELETE',
  Home: 'VK_HOME',
  End: 'VK_END',
  PageUp: 'VK_PRIOR',
  PageDown: 'VK_NEXT',
  ArrowUp: 'VK_UP',
  ArrowDown: 'VK_DOWN',
  ArrowLeft: 'VK_LEFT',
  ArrowRight: 'VK_RIGHT',
  Minus: '-',
  Equal: '=',
  BracketLeft: '[',
  BracketRight: ']',
  Backslash: '\\',
  Semicolon: ';',
  Quote: "'",
  Comma: ',',
  Period: '.',
  Slash: '/',
  Backquote: '`',
  NumpadMultiply: 'VK_MULTIPLY',
  NumpadAdd: 'VK_ADD',
  NumpadSubtract: 'VK_SUBTRACT',
  NumpadDecimal: 'VK_DECIMAL',
  NumpadDivide: 'VK_DIVIDE',
}

export function formatKeyboardEventTo3DMigoto(e: KeyboardEvent): string | null {
  if (MODIFIER_CODES.has(e.code)) {
    return null
  }
  if (e.code === 'Escape') {
    return null
  }

  let mainKey: string | null = null
  if (/^Key([A-Z])$/.test(e.code)) {
    mainKey = e.code.slice(3).toLowerCase()
  } else if (/^Digit([0-9])$/.test(e.code)) {
    mainKey = e.code.slice(5)
  } else if (/^Numpad([0-9])$/.test(e.code)) {
    mainKey = `VK_NUMPAD${e.code.slice(6)}`
  } else if (/^F([1-9]|1[0-2])$/.test(e.code)) {
    mainKey = e.code.toLowerCase()
  } else if (e.code in CODE_TO_MIGOTO) {
    mainKey = CODE_TO_MIGOTO[e.code]
  } else if (e.key && e.key.length === 1 && !/\s/.test(e.key)) {
    mainKey = e.key.toLowerCase()
  }

  if (!mainKey) {
    return null
  }

  const modifiers: string[] = []
  if (e.ctrlKey) modifiers.push('ctrl')
  if (e.altKey) modifiers.push('alt')
  if (e.shiftKey) modifiers.push('shift')

  return modifiers.length > 0 ? `${modifiers.join(' ')} ${mainKey}` : mainKey
}
