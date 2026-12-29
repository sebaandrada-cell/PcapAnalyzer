import assert from 'node:assert/strict'
import test from 'node:test'
import { inlineSvgStyles } from './svgStyles.ts'

function fakeNode(style: string | null) {
  const set: Record<string, string> = {}
  let attribute = style
  return {
    set,
    style: { setProperty: (name: string, value: string) => { set[name] = value; attribute = 'changed' } },
    getAttribute: () => attribute,
    setAttribute: (_name: string, value: string) => { attribute = value },
    removeAttribute: () => { attribute = null },
  }
}

test('the colours a class gives to an SVG shape are written on it and then removed', () => {
  const nodes = [fakeNode(null), fakeNode('opacity: 1')]
  const root = { querySelectorAll: () => nodes } as unknown as ParentNode
  const computed = { getPropertyValue: (name: string) => (name === 'stroke' ? 'rgb(208, 59, 59)' : '') }
  const restore = inlineSvgStyles(root, () => computed as unknown as CSSStyleDeclaration)
  assert.deepEqual(nodes.map((node) => node.set), [{ stroke: 'rgb(208, 59, 59)' }, { stroke: 'rgb(208, 59, 59)' }])
  restore()
  assert.deepEqual(nodes.map((node) => node.getAttribute()), [null, 'opacity: 1'])
})
