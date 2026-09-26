/** Normalize punctuation and API word boundaries without losing exact identifiers. */
export function normalizeSearch(value: string): string {
  const words = value.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  return `${value} ${words}`.normalize('NFKC').toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

/** Every query word must occur, in any order and across any indexed fields. */
export function matchesSearch(index: string, query: string): boolean {
  return normalizeSearch(query).split(/\s+/).filter(Boolean)
    .every(term => index.includes(term));
}
