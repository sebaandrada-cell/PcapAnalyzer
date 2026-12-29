// Browser-side export helpers: download a file, read a rendered table, and
// rasterize a part of the page to PNG. Everything stays in the browser.
import { cellText } from './exportData'
import { inlineSvgStyles } from './svgStyles'

/** Elements inside a capture that are controls, not content, are left out of images. */
export const NO_EXPORT_CLASS = 'no-export'

export function downloadText(text: string, fileName: string, type = 'text/csv;charset=utf-8') {
  // The BOM makes Excel read the file as UTF-8 (accents, arrows).
  downloadBlob(new Blob([type.startsWith('text/csv') ? `﻿${text}` : text], { type }), fileName)
}

export function downloadBlob(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = fileName
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/**
 * Lays out, off screen, the tab panel or the folded section an element is in
 * when it is not on screen: a hidden block has no size to draw. Returns how to
 * put it back, or null when it was on screen already.
 */
function layOut(element: HTMLElement): (() => void) | null {
  const panel = element.closest<HTMLElement>('.tab-panel[hidden]')
  const undoPanel = panel && layOutPanel(panel)
  const fold = element.closest<HTMLElement>('.fold-body[hidden]')
  const undoFold = fold && layOutFold(fold)
  if (!undoPanel && !undoFold) return null
  return () => {
    undoFold?.()
    undoPanel?.()
  }
}

function layOutFold(fold: HTMLElement): () => void {
  const width = fold.parentElement?.clientWidth ?? document.documentElement.clientWidth
  fold.hidden = false
  fold.inert = true
  fold.style.cssText = `position:absolute;left:-30000px;top:0;width:${width}px`
  return () => {
    fold.style.cssText = ''
    fold.inert = false
    // The user may have opened it in the meantime.
    const toggle = fold.parentElement?.querySelector(':scope > .fold-title > button')
    fold.hidden = toggle?.getAttribute('aria-expanded') === 'false'
  }
}

function layOutPanel(panel: HTMLElement): () => void {
  const width = panel.parentElement?.clientWidth ?? document.documentElement.clientWidth
  panel.hidden = false
  panel.inert = true
  panel.style.cssText = `position:absolute;left:-30000px;top:0;width:${width}px`
  return () => {
    panel.style.cssText = ''
    panel.inert = false
    // The user may have opened this very tab in the meantime.
    const tab = document.getElementById(panel.getAttribute('aria-labelledby') ?? '')
    panel.hidden = tab?.getAttribute('aria-selected') !== 'true'
  }
}

/** Header and body rows of a rendered table, as the text the user sees. */
export function tableRows(table: HTMLTableElement): string[][] {
  const restore = layOut(table)
  try {
    return Array.from(table.rows).map((row) => Array.from(row.cells).map((cell) => cellText(cell.innerText)))
  } finally {
    restore?.()
  }
}

/** Render an element to PNG, on the page background, without its export controls. */
export async function downloadPng(element: HTMLElement, fileName: string) {
  const background = getComputedStyle(document.body).backgroundColor
  const restore = layOut(element)
  try {
    // The charts measure their box and draw a little after it appears.
    if (restore) await new Promise((done) => window.setTimeout(done, 400))
    await savePng(element, fileName, background)
  } finally {
    restore?.()
  }
}

async function savePng(element: HTMLElement, fileName: string, backgroundColor: string) {
  const { toBlob } = await import('html-to-image')
  // The minimalist look draws the title outside the block and gives it no margin.
  element.classList.add('exporting')
  const restore = inlineSvgStyles(element)
  let blob: Blob | null
  try {
    blob = await toBlob(element, {
      backgroundColor,
      pixelRatio: Math.min(2, Math.max(1, window.devicePixelRatio || 1)),
      // Very tall sections at 2x would exceed the browser canvas limit.
      ...(element.offsetHeight > 6000 ? { pixelRatio: 1 } : {}),
      filter: (node) => !(node instanceof HTMLElement && node.classList.contains(NO_EXPORT_CLASS)),
      style: { margin: '0' },
    })
  } finally {
    restore()
    element.classList.remove('exporting')
  }
  if (!blob) throw new Error('empty image')
  downloadBlob(blob, fileName)
}
