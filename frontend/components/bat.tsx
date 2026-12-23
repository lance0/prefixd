/**
 * The prefixd bat, for beside the name. At this size each of his dots is exactly two
 * pixels. His outline and eyes have the color of the text around him. `public/icon.svg`
 * has the same paths.
 */
export function Bat() {
  return (
    <svg viewBox="0 0 14 16" width={28} height={32} aria-hidden="true" className="shrink-0 [shape-rendering:crispEdges]">
      <path fill="currentColor" d="M1 0h1v1h1v1h1v1h6V2h1V1h1V0h1v1h1v13h-1v2h-2v-1H3v1H1v-2H0V1h1z" />
      <path fill="#4aa651" d="M1 1h1v1h1v1h1v1h6V3h1V2h1V1h1v13H1zM3 5v2h2V5zM9 5v2h2V5z" />
      <path fill="#2a6b31" d="M2 8h1v1h1V8h6v1h1V8h1v5h-2v-1H9v1H5v-1H4v1H2z" />
      <path fill="#cc272e" d="M5 10h4v2H5z" />
    </svg>
  )
}
