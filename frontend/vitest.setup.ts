import "@testing-library/jest-dom/vitest"

// Outside a browser the rolling numbers do not define their element, but still call it.
if ("customElements" in globalThis) {
  customElements.define("number-flow-react", class extends HTMLElement {
    willUpdate() {}
    didUpdate() {}
  })
}
