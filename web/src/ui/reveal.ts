/** Brings a form that just opened into view: below the edge, the button that opened it seems to do nothing. */
export function reveal(element: HTMLElement | null): void {
  element?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
}
