import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';

/* ATT&CK Navigator layer export.
 *
 * One layer per provider plus a combined one, scoring each technique
 * by the number of catalog events that produce log evidence for it.
 * Load into https://mitre-attack.github.io/attack-navigator/ or any
 * tool that speaks the layer format.
 *
 * Layer format 4.5; attack version must match the mitre.ts dataset
 * (currently ATT&CK v19 — keep in sync when regenerating). */

const SITE = 'https://thecloud.events';
const ATTACK_VERSION = '19';
const SCOPES = ['combined', 'aws', 'azure', 'gcp'] as const;

export function getStaticPaths() {
  return SCOPES.map(scope => ({ params: { scope } }));
}

export const GET: APIRoute = async ({ params }) => {
  const scope = params.scope as (typeof SCOPES)[number];
  const all = await getCollection('events');
  const events = scope === 'combined'
    ? all
    : all.filter(e => e.data.csp.toLowerCase() === scope);

  type Ev = (typeof all)[number];
  const byTechnique = new Map<string, Ev[]>();
  for (const ev of events) {
    for (const tid of ev.data.techniques ?? []) {
      if (!byTechnique.has(tid)) byTechnique.set(tid, []);
      byTechnique.get(tid)!.push(ev);
    }
  }

  const techniqueEntries = [...byTechnique.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([tid, evs]) => {
      const sorted = [...evs].sort((a, b) => a.data.title.localeCompare(b.data.title));
      const names = sorted.map(e => `${e.data.csp} ${e.data.title}`);
      return {
        techniqueID: tid,
        score: evs.length,
        color: '',
        comment: `${evs.length} event${evs.length === 1 ? '' : 's'} in the catalog produce evidence for this technique: ${names.join(', ')}`,
        enabled: true,
        metadata: [],
        links: sorted.map(e => ({
          label: `${e.data.csp} ${e.data.title}`,
          url: `${SITE}/events/${e.slug}/`,
        })),
        showSubtechniques: false,
      };
    });

  const maxScore = Math.max(1, ...techniqueEntries.map(t => t.score));
  const scopeLabel = scope === 'combined' ? 'AWS + Azure + GCP' : scope.toUpperCase().replace('AZURE', 'Azure');

  const layer = {
    name: `TheCloud.Events — cloud log evidence (${scopeLabel})`,
    versions: {
      attack: ATTACK_VERSION,
      navigator: '5.1.0',
      layer: '4.5',
    },
    domain: 'enterprise-attack',
    description:
      `Techniques scored by how many cloud audit events in the TheCloud.Events catalog (${events.length} ${scopeLabel} events) produce log evidence for them. ` +
      `Each technique's links open the event pages with sample logs, analyst notes, and key fields. Generated from ${SITE}/.`,
    sorting: 0,
    layout: {
      layout: 'side',
      aggregateFunction: 'max',
      showID: true,
      showName: true,
      showAggregateScores: false,
      countUnscored: false,
    },
    hideDisabled: false,
    techniques: techniqueEntries,
    gradient: {
      colors: ['#ffffff', '#5c6b73'],
      minValue: 0,
      maxValue: maxScore,
    },
    legendItems: [
      { label: 'More catalog events produce evidence for this technique', color: '#5c6b73' },
    ],
    metadata: [
      { name: 'source', value: SITE },
      { name: 'scope', value: scopeLabel },
    ],
    links: [
      { label: 'TheCloud.Events', url: `${SITE}/` },
    ],
    showTacticRowBackground: false,
    tacticRowBackground: '#dddddd',
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false,
  };

  return new Response(JSON.stringify(layer, null, 2), {
    headers: { 'Content-Type': 'application/json' },
  });
};
