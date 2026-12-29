import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { techniques, tactics } from '../data/mitre';
import { dedupeNormalize, extractEventBodySearch, normalizePlain } from '../utils/search';

export const GET: APIRoute = async () => {
  const allEvents = await getCollection('events');

  const events = [...allEvents]
    .sort((a, b) => a.data.title.localeCompare(b.data.title))
    .map((ev) => {
      const primaryParts = [
        ev.data.title,
        ev.data.description,
        ev.data.csp,
        ev.data.service,
        ...(ev.data.tags ?? []),
        ...(ev.data.techniques ?? []).flatMap(id => [id, techniques[id]?.name ?? '']),
        ...ev.data.tactics.map(slug => tactics[slug]?.name ?? slug),
      ]
        .filter(Boolean)
        .join(' ');

      const primaryPlain = normalizePlain(primaryParts);
      const primarySplits = dedupeNormalize(primaryParts)
        .split(/\s+/)
        .filter(tok => tok && !(primaryPlain.startsWith(tok) || primaryPlain.includes(` ${tok}`)));
      const q1 = primarySplits.length > 0 ? `${primaryPlain} ${primarySplits.join(' ')}` : primaryPlain;

      const { fields, q2, q3 } = extractEventBodySearch(ev.body);

      return {
        t: ev.data.title,
        u: `/events/${ev.slug}/`,
        c: ev.data.csp ?? '',
        s: ev.data.service ?? '',
        k: ev.data.techniques ?? [],
        a: ev.data.tactics,
        q1,
        q2,
        q3,
        f: fields,
      };
    });

  const usedTechIds = [...new Set(allEvents.flatMap(ev => ev.data.techniques ?? []))].sort();
  const techs = usedTechIds.map((id) => ({
    id,
    n: techniques[id]?.name ?? id,
    u: `/tags/${id.toLowerCase().replace(/\./g, '-')}/`,
    cnt: allEvents.filter(ev => (ev.data.techniques ?? []).includes(id)).length,
    q: dedupeNormalize(`${id} ${techniques[id]?.name ?? ''}`),
  }));

  return new Response(JSON.stringify({ events, techs }), {
    headers: { 'Content-Type': 'application/json' },
  });
};
