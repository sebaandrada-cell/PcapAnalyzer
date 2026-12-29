/** What the stylesheet can set on a shape or text inside an SVG. */
const SVG_PROPERTIES = [
  'fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-opacity', 'stroke-dasharray', 'stroke-linecap',
  'stroke-linejoin', 'opacity', 'display', 'visibility', 'font-family', 'font-size', 'font-weight', 'font-style',
  'letter-spacing', 'text-anchor', 'dominant-baseline',
]

/**
 * Writes the computed style of everything inside the SVGs on the elements
 * themselves. html-to-image copies an SVG as it is, with only the style of its
 * root, so colours that come from a class would turn black. Returns the undo.
 */
export function inlineSvgStyles(root: ParentNode, styleOf: (node: Element) => CSSStyleDeclaration = getComputedStyle) {
  const nodes = Array.from(root.querySelectorAll<SVGElement>('svg *')).filter((node) => node.style)
  // Read everything first: writing on a parent changes what its children inherit.
  const styles = nodes.map((node) => {
    const computed = styleOf(node)
    return SVG_PROPERTIES.map((name) => [name, computed.getPropertyValue(name)] as const)
  })
  const before = nodes.map((node) => node.getAttribute('style'))
  nodes.forEach((node, index) => {
    for (const [name, value] of styles[index]) if (value) node.style.setProperty(name, value)
  })
  return () => nodes.forEach((node, index) => {
    const style = before[index]
    if (style === null) node.removeAttribute('style')
    else node.setAttribute('style', style)
  })
}
