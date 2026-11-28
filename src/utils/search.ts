/**
 * Shared 3-tier search normalization, build-time markdown body extraction,
 * and client-side ranking for TheCloud.Events.
 *
 * Tier 1 (q1): Title, description, CSP, service, tags, ATT&CK tactics & techniques
 * Tier 2 (q2 + f): Key Fields paths, Log Source text, and meaningful Sample Event JSON keys
 * Tier 3 (q3): Event, Security Context, and What to Investigate prose
 * Excluded: Synthetic Sample Event values, Sources URLs, and reviewNote boilerplate
 */

export interface SearchEventItem {
  t: string;       // Event title
  u: string;       // Event URL (/events/<slug>/)
  c: string;       // CSP (AWS | Azure | GCP)
  s: string;       // Service
  k: string[];     // ATT&CK technique IDs
  a: string[];     // ATT&CK tactic slugs
  q1: string;      // Tier 1 normalized metadata
  q2: string;      // Tier 2 normalized Log Source + Key Fields / JSON keys
  q3: string;      // Tier 3 normalized Event + Security Context + What to Investigate prose
  f: string[];     // Raw displayable field identifiers for match hints
}

export interface SearchTechItem {
  id: string;
  n: string;
  u: string;
  cnt: number;
  q: string;
}

export interface SearchPathItem {
  t: string;
  u: string;
  c: string;
  steps: number;
  q: string;
}

export interface SearchIndexPayload {
  events: SearchEventItem[];
  techs: SearchTechItem[];
  paths: SearchPathItem[];
}

export interface RankedEventHit {
  item: SearchEventItem;
  score: number;
  tier: 1 | 2 | 3;
  hint: string | null;
}

/** Normalize punctuation and CamelCase word boundaries without losing exact identifiers. */
export function normalizeSearch(value: string): string {
  const words = value.replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  return `${value} ${words}`
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim();
}

/** Normalize plain text keeping natural word order (for phrase bonuses) without CamelCase duplication. */
export function normalizePlain(value: string): string {
  return value
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim();
}

/** Deduplicate normalized tokens (keeps index compact while preserving CamelCase splits). */
export function dedupeNormalize(value: string): string {
  const tokens = normalizeSearch(value).split(/\s+/).filter(Boolean);
  return [...new Set(tokens)].join(' ');
}

/** Split a user query into normalized search terms (no CamelCase duplication). */
export function queryTerms(query: string): string[] {
  const raw = normalizePlain(query);
  if (!raw) return [];
  return [...new Set(raw.split(/\s+/).filter(Boolean))];
}

/** Word-prefix check avoids false positives like "rds" matching "records" or "data" matching "metadata". */
export function hasWordPrefix(haystack: string, term: string): boolean {
  if (!haystack || !term) return false;
  return haystack.startsWith(term) || haystack.includes(` ${term}`);
}

/** Backward-compatible matcher used by simple list filters (e.g. /techniques/). */
export function matchesSearch(index: string, query: string): boolean {
  const terms = queryTerms(query);
  if (terms.length === 0) return true;
  return terms.every(term => hasWordPrefix(index, term) || index.includes(term));
}

/**
 * Evaluate and score an event against a search query across all 3 tiers.
 * Returns null if not all query terms match.
 */
export function rankEventMatch(ev: SearchEventItem, query: string): RankedEventHit | null {
  const trimmed = query.trim();
  if (!trimmed) return null;

  const rawLower = trimmed.toLowerCase();
  const phrase = normalizePlain(trimmed);
  const terms = queryTerms(trimmed);
  if (terms.length === 0) return null;

  const titleLower = ev.t.toLowerCase();
  const fieldsLower = ev.f.map(f => f.toLowerCase());

  const inQ1 = (term: string) => hasWordPrefix(ev.q1, term) || (term.length >= 3 && titleLower.includes(term));
  const inQ2 = (term: string) =>
    hasWordPrefix(ev.q2, term) || (term.length >= 3 && fieldsLower.some(f => f.includes(term)));
  const inQ3 = (term: string) => hasWordPrefix(ev.q3, term);

  // Every query term must hit at least one tier (allows cross-tier queries like "aws mfa bypass")
  for (const term of terms) {
    if (!inQ1(term) && !inQ2(term) && !inQ3(term)) return null;
  }

  const allInQ1 = terms.every(inQ1);
  const allInQ1OrQ2 = allInQ1 || terms.every(t => inQ1(t) || inQ2(t));

  // Tier 1: Primary metadata (title, technique, service, description, tags)
  if (allInQ1) {
    let score = 650;
    if (titleLower === rawLower) score = 1000;
    else if (titleLower.startsWith(rawLower)) score = 920;
    else if (ev.k.some(id => id.toLowerCase() === rawLower)) score = 880;
    else if (rawLower.length >= 3 && titleLower.includes(rawLower)) score = 840;
    else if (phrase.includes(' ') && ev.q1.includes(phrase)) score = 740;
    return { item: ev, score, tier: 1, hint: null };
  }

  // Tier 2: Key Fields, Sample JSON keys, or Log Source
  if (allInQ1OrQ2) {
    const tier2Terms = terms.filter(t => !inQ1(t));
    // Prefer surfacing an exact matched field identifier if one matched a non-Tier-1 term
    const matchedField =
      ev.f.find(f => {
        const fl = f.toLowerCase();
        return fl === rawLower || (rawLower.length >= 3 && fl.includes(rawLower));
      }) ??
      ev.f.find(f => {
        const fn = normalizeSearch(f);
        return tier2Terms.some(t => hasWordPrefix(fn, t) || (t.length >= 3 && f.toLowerCase().includes(t)));
      });

    const isExactPhraseInQ2 = phrase.includes(' ') && ev.q2.includes(phrase);
    const score = isExactPhraseInQ2 ? 720 : matchedField ? 470 : 420;
    const hint = matchedField ? `field: ${matchedField}` : 'in Log Source';
    return { item: ev, score, tier: 2, hint };
  }

  // Tier 3: Event / Security Context / Investigation prose
  const isExactPhraseInQ3 = phrase.includes(' ') && ev.q3.includes(phrase);
  let score = isExactPhraseInQ3 ? 540 : 240;
  // Boost slightly when some terms also matched Tier 1 (e.g. "aws mfa bypass")
  const t1Hits = terms.filter(inQ1).length;
  score += t1Hits * 25;
  return { item: ev, score, tier: 3, hint: 'in Event Context' };
}

/** Fast boolean matcher across all 3 tiers (used by /explore/ live filtering). */
export function matchesEventTiered(
  ev: Pick<SearchEventItem, 't' | 'q1' | 'q2' | 'q3' | 'f'>,
  query: string
): boolean {
  const trimmed = query.trim();
  if (!trimmed) return true;
  const terms = queryTerms(trimmed);
  if (terms.length === 0) return true;
  const titleLower = ev.t.toLowerCase();
  const fieldsLower = ev.f.map(f => f.toLowerCase());
  return terms.every(
    term =>
      hasWordPrefix(ev.q1, term) ||
      hasWordPrefix(ev.q2, term) ||
      hasWordPrefix(ev.q3, term) ||
      (term.length >= 3 && titleLower.includes(term)) ||
      (term.length >= 3 && fieldsLower.some(f => f.includes(term)))
  );
}

/* ── Build-time Markdown Event Body Extractor ──────────────── */

const GENERIC_JSON_KEYS = new Set([
  'id', 'type', 'value', 'key', 'name', 'data', 'time', 'status', 'state',
  'result', 'code', 'message', 'action', 'items', 'list', 'count', 'index',
  'version', 'format', 'target', 'source', 'info', 'meta', 'metadata',
  'properties', 'details', 'attributes', 'tags', 'labels', 'scope', 'level',
  'category', 'description', 'displayName', 'enabled', 'disabled', 'true',
  'false', 'null', 'request', 'response', 'resource', 'resources', 'user',
  'users', 'role', 'roles', 'policy', 'group', 'project', 'region', 'event',
]);

function stripMarkdown(s: string): string {
  return s
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[*_`>#]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function getSection(body: string, heading: string): string {
  const re = new RegExp(`###\\s+${heading}\\s*\\n([\\s\\S]*?)(?=\\n###\\s+|$)`);
  return body.match(re)?.[1] ?? '';
}

function collectJsonKeys(val: unknown, out: Set<string>, parent = ''): void {
  if (!val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (const item of val) collectJsonKeys(item, out, parent);
    return;
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (!k.startsWith('@') && k.length >= 3 && !GENERIC_JSON_KEYS.has(k)) {
      out.add(k);
    }
    collectJsonKeys(v, out, k);
  }
}

export function extractEventBodySearch(body: string | undefined): {
  fields: string[];
  q2: string;
  q3: string;
} {
  if (!body) return { fields: [], q2: '', q3: '' };

  // 1. Key Fields table (first column backticked identifiers)
  const keyFieldsSec = getSection(body, 'Key Fields');
  const tableFields = [...keyFieldsSec.matchAll(/^\|\s*([^|\n]+)\|/gm)]
    .slice(2) // skip markdown table header + divider
    .flatMap(m => [...m[1].matchAll(/`([^`]+)`/g)].map(x => x[1]))
    .flatMap(s => s.split(/\s*,\s*|\s+and\s+/i))
    .map(s => s.trim())
    .filter(s => s.length >= 3 && !/\s/.test(s));

  // 2. Meaningful Sample Event JSON keys ONLY (never synthetic values!)
  const sampleSec = getSection(body, 'Sample Event');
  const jsonMatch = sampleSec.match(/```(?:json)?\s*\n([\s\S]*?)```/);
  const jsonKeys = new Set<string>();
  if (jsonMatch) {
    try {
      collectJsonKeys(JSON.parse(jsonMatch[1]), jsonKeys);
    } catch {
      // Ignore malformed samples
    }
  }

  const fields = [...new Set([...tableFields, ...jsonKeys])];

  // 3. Log Source (preserve natural word order so phrases like "data access" / "admin activity" match cleanly)
  const logSourcePlain = normalizePlain(stripMarkdown(getSection(body, 'Log Source')));
  const fieldsNorm = dedupeNormalize(fields.join(' '));
  const q2 = `${logSourcePlain} ${fieldsNorm}`.trim();

  // 4. Context prose: Event + Security Context + What to Investigate (exclude Sample Event, Sources, reviewNote)
  const rawContext = stripMarkdown(
    [
      getSection(body, 'Event'),
      getSection(body, 'Security Context'),
      getSection(body, 'What to Investigate'),
    ].join(' ')
  );
  // Keep plain phrase stream + CamelCase-split deduped tokens cleanly compact
  const plainContext = normalizePlain(rawContext);
  const splitExtras = dedupeNormalize(rawContext)
    .split(/\s+/)
    .filter(tok => tok && !hasWordPrefix(plainContext, tok));
  const q3 = splitExtras.length > 0 ? `${plainContext} ${splitExtras.join(' ')}` : plainContext;

  return { fields, q2, q3 };
}
