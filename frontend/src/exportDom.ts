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
 * Lays out the tab panel an element is in, off screen, when another tab is on
 * screen: a hidden block has no size to draw. Returns how to put it back.
 */
function layOut(element: HTMLElement): () => void {
  const panel = element.closest<HTMLElement>('.tab-panel[hidden]')
  if (!panel) return () => undefined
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
    restore()
  }
}

/** Render an element to PNG, on the page background, without its export controls. */
export async function downloadPng(element: HTMLElement, fileName: string) {
  const background = getComputedStyle(document.body).backgroundColor
  const restore = layOut(element)
  try {
    // The charts measure their box and draw a little after it appears.
    if (element.closest('.tab-panel')?.hasAttribute('inert')) await new Promise((done) => window.setTimeout(done, 400))
    await savePng(element, fileName, background)
  } finally {
    restore()
  }
}

async function savePng(element: HTMLElement, fileName: string, backgroundColor: string) {
  const { toBlob } = await import('html-to-image')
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
  }
  if (!blob) throw new Error('empty image')
  downloadBlob(blob, fileName)
}
