# Repository guidance

## Project

TheCloud.Events is a static cloud security event catalog mapping AWS, Azure,
and GCP events to MITRE ATT&CK tactics and techniques. The directory name is
historical; the configured site URL and current branding are `thecloud.events`.
The stack is Astro 5, Starlight, TypeScript with Astro's strict configuration,
and Markdown/MDX. Use npm and the committed `package-lock.json`.

## Commands and validation

- `npm ci`: install the locked dependencies.
- `npm run dev`: start the development server (`npm start` is an alias).
- `npm run build`: generate the static site in `dist/`; use this as the primary
  validation for code, configuration, and content changes.
- `npm run preview`: serve the built site for manual review.
- There are no configured test, lint, or standalone type-check scripts.
  Do not describe the build as a full TypeScript check.
- For UI changes, also check affected pages, filters, links, responsive layouts,
  and light/dark themes. Documentation-only guidance changes do not need a build.

## Repository map

- `astro.config.mjs`: site URL, Starlight integration, sidebar, fonts, redirects.
- `src/content.config.ts`: event frontmatter schema and docs collection setup.
- `src/content/events/*.md`: individual event records.
- `src/content/docs/`: home, the unified Explore page, and provider and tactic
  reference pages; MDX pages compose Astro components.
- `src/components/`: home console, reference-page event lists, and `CatalogExplorer.astro`
  (shared search and filters for Map and Event list views).
- `/explore/` is the main catalog entry point; `?view=list` selects the flat list.
  Legacy `/events/` and `/mitre-map/` index pages redirect to Explore while
  retaining query parameters. Keep event detail URLs intact.
- `src/pages/events/[slug].astro`: event detail pages and related events.
- `src/pages/tags/`: tag and technique index/detail routes.
- `src/pages/layers/[scope].json.ts`: static ATT&CK Navigator layer exports.
- `src/data/mitre.ts`: generated MITRE technique and tactic metadata.
- `src/styles/custom.css`: shared styling and theme variables.
- `src/assets/` and `public/`: bundled and directly served assets.
- `scripts/deploy.sh` and `infra/terraform/`: manual SSO fallback deploy script
  and Terraform IaC (S3/CloudFront OAC, Route 53, GitHub OIDC, visitor counter, budget).

## Editing content

- Review events in batches of ten, then report changes before the next batch,
  per the user's requested review cadence.

- Follow nearby event files and the schema in `src/content.config.ts`.
  Required fields are `title`, `description`, and `tactics` (a string array).
  Optional schema fields are `techniques`, `csp`, `service`, `tags`, and `reviewNote`.
- Record each content-review batch in `CONTENT_REVIEW_LOG.md`: affected events,
  substantive corrections, source references, validation performed, and unresolved
  questions. Distinguish documentation review from captured-log lab validation.
- Put review provenance in `reviewNote`; the event template renders it after
  mappings and related events, at the bottom of the page.
- Populate `csp` for catalog entries: some components assume it is present even
  though the schema marks it optional. Allowed values are `AWS`, `Azure`, `GCP`,
  `CSP`, and `Other`. Include the service when known.
- Use existing lowercase, provider-prefixed filenames. Filenames determine
  event slugs, so renames can change public URLs.
- Tactics use kebab-case slugs matching the tactic pages; techniques use ATT&CK
  IDs such as `T1685.002`. Check mappings against the repository's MITRE data.
- Follow existing body sections where relevant: Event, Security Context,
  Log Source, and Sample Event. Keep JSON samples valid and synthetic.
- Event detail pages render MITRE metadata from frontmatter; avoid duplicating
  generated mapping descriptions in event bodies.
- The repository uses the Stealth and Defense Impairment tactic split and has a
  redirect for the older Defense Evasion route. Keep content, navigation, and
  mapping behavior consistent when changing taxonomy.
- `src/data/mitre.ts` is marked auto-generated from `enterprise-attack.json`
  (Enterprise v19.1). Do not manually patch generated entries. No regeneration
  script is currently checked in; establish a reproducible generation process
  if updating this dataset.

## Implementation conventions

- Follow the formatting and patterns of the file being edited; avoid unrelated
  reformatting. Use Astro components and existing content collection APIs.
- Reuse shared theme variables and established provider colors. Keep component
  styles scoped unless the change intentionally affects the whole site.
- Preserve consistent tag/technique URL normalization across link producers and
  `src/pages/tags/[tag].astro`: lowercase, whitespace to hyphens, and periods
  to hyphens for technique IDs.
- Do not commit generated `dist/`, `.astro/`, dependencies, or credentials.

## Deployment

`npm run deploy` builds the site, syncs it to S3 using `--delete`, and invalidates
CloudFront. It defaults to the production `thecloud.events` bucket; it is not a
local validation command. Run it only when deployment is part of the user's
request. Configuration supports `BUCKET`, `AWS_REGION`, `DISTRIBUTION_ID`, and
the standard AWS credential chain (including `AWS_PROFILE`). Keep credentials
out of source files.
