# fantasticlogs.cloud — Claude Instructions

## Project Overview

Astro 5.6.1 + Starlight 0.35.3 documentation site that catalogs cloud security events categorized by MITRE ATT&CK tactics and techniques. Events are browsable as cards and filterable by CSP and tactic.

## Commands

```bash
npm run dev       # Start local dev server
npm run build     # Build for production
npm run preview   # Preview production build
```

## Tech Stack

- **Astro 5.6.1** + **Starlight 0.35.3**
- **No Tailwind** — uses Starlight CSS variables + scoped `<style>` blocks
- **TypeScript** in strict mode
- `sharp` for image optimization

## Project Structure

```
src/
├── components/
│   ├── FilteredEventsList.astro   # Main events page: filter pills + card grid
│   ├── EventsList.astro           # Reusable filtered list (accepts tactic/csp/tag props)
│   ├── MitreMatrix.astro          # Bestiary page: ATT&CK matrix (11 tactic columns, CSP chips)
│   └── EventOfTheDay.astro
├── content/
│   ├── config.ts                  # Event schema definition
│   ├── docs/                      # Starlight pages (.mdx/.md)
│   │   ├── index.mdx              # Home page
│   │   ├── bestiary.mdx           # MITRE matrix view (full-width, no TOC)
│   │   ├── events.mdx             # Events page (imports FilteredEventsList)
│   │   ├── whats-new.md
│   │   ├── csp/                   # aws.mdx, azure.mdx, gcp.mdx
│   │   └── tactics/               # One .mdx per MITRE tactic
│   └── events/                    # Event markdown files (one per event)
├── pages/
│   ├── events/[slug].astro        # Dynamic event detail pages
│   └── tags/
│       ├── index.astro            # Tag index
│       └── [tag].astro            # Dynamic tag/technique pages
└── styles/
    └── custom.css                 # Theme color overrides only
```

## Event Schema (`src/content/config.ts`)

```typescript
{
  title: string,            // Event name (e.g., "AssumeRole")
  description: string,      // Brief summary
  tactics: string[],        // MITRE ATT&CK tactics as kebab-case slugs (e.g., "initial-access")
  techniques?: string[],    // Optional T-codes (e.g., "T1078.004")
  csp: string,              // "AWS" | "Azure" | "GCP" | "CSP"
  service: string,          // Service name (e.g., "AWS - STS")
  tags: string[],           // Custom tags
}
```

Event files live in `src/content/events/` named with the pattern `{csp}-{eventname}.md` (e.g., `aws-assumerole.md`). 278 events total covering AWS, Azure, and GCP.

## MITRE ATT&CK Mapping Policy

**265 of 278 events are mapped.** 13 events intentionally remain as `tactics: []` — their adversarial use case is too indirect or ambiguous to map with confidence.

- Events may map to **multiple tactics** and **multiple techniques** — this is expected and encouraged.
- Use **high confidence** for mappings where the adversarial use is clear and direct.
- Use **medium confidence** for mappings where the connection is plausible but depends on context.
- Do **not** add a mapping just because it is technically possible — there must be a realistic adversarial scenario.
- When adding techniques, prefer sub-techniques (e.g. `T1562.007`) over parents (`T1562`) where specific enough.
- Do **not** add both a parent and its sub-technique (e.g. T1562 + T1562.007) — use the most specific one that applies.

**Common mapping patterns:**

| Event type | Tactics | Techniques |
|---|---|---|
| Security group / NACL / firewall modify | defense-evasion | T1562.007 |
| GuardDuty / monitoring disable | defense-evasion | T1562.001 |
| CloudTrail / log delete/stop | defense-evasion | T1562.008 |
| IAM policy attach/put/create | persistence, privilege-escalation | T1098 |
| Cloud account/user creation | persistence | T1136.003 |
| SSH key inject (metadata/keypair) | persistence, lateral-movement | T1098.004, T1021.004 |
| Service account key creation | persistence, credential-access | T1098.001 |
| Permission boundary deletion | privilege-escalation, defense-evasion | T1548, T1562 |
| Snapshot / disk / image access | collection, exfiltration | T1530, T1537 |
| Console login / AssumeRole | initial-access, privilege-escalation | T1078.004 |
| Serial console / SSM session | lateral-movement, execution | T1021, T1059 |
| Lambda / Cloud Function invocation | execution | T1648, T1059 |
| Automation / CloudFormation deploy | execution, persistence | T1072, T1059 |
| Destructive delete (DB, volume, etc.) | impact | T1485 |
| Instance stop/terminate | impact, defense-evasion | T1489/T1485, T1562 |
| Key/secret listing | credential-access, discovery | T1552, T1526 |

## Obsidian Vault — Source of Truth

All events originate from the Obsidian vault at:
`/home/kernelcaleb/Obsidian/Tantiss/002 - Projects/Fantastic Logs/Cloud Events/`

**Do not add information to event files that is not present in the vault.**

**Vault → Project field mapping:**

| Vault field | Project field | Notes |
|---|---|---|
| `EventName` | `title` | |
| `Short Description` | `description` + `### Event` body | |
| `CSP` (e.g. `[[AWS]]`) | `csp` (e.g. `"AWS"`) | Strip `[[` / `]]` |
| `Service` | `service` | Prefix with CSP: `"AWS - STS"` |
| `MITRE Tactics` | `tactics` | Kebab-case slugs; `[]` if empty |
| `MITRE Techniques` | `techniques` | Omit field entirely if empty |
| CSP + Service | `tags` | e.g. `["AWS", "STS"]` |
| `Log Source` | `### Log Source` body | |

**Vault property order** (all files must be uniform):
`tags` → `CSP` → `EventName` → `Event Source` → `Service` → `Category` → `Log Source` → `MITRE Tactics` → `MITRE Techniques` → `Short Description` → `FLC` → `FL.C tags`

## Event Page Template

Each event file body uses these sections in order:

```
### Event
### Security Context
### Log Source
### Sample Event
### References
### MITRE ATT&CK Mapping
```

See `src/content/events/abc-cloudevent.md` as the reference template.

## Sidebar / Navigation (`astro.config.mjs`)

The sidebar is manually configured in `astro.config.mjs`. When adding a new tactic page or CSP page, add it to the relevant sidebar section there.

**Supported MITRE tactics:**
`initial-access`, `execution`, `persistence`, `privilege-escalation`, `defense-evasion`, `credential-access`, `discovery`, `lateral-movement`, `collection`, `exfiltration`, `impact`

## Styling Conventions

- **Never use Tailwind.** All styles go in scoped `<style>` blocks or `src/styles/custom.css`.
- Use Starlight CSS variables (`--sl-color-*`, `--sl-font-*`, etc.) for theme-consistent colors.
- `src/styles/custom.css` is for global theme overrides only — keep it minimal.
- Filter pills use `border-radius: 9999px` and `aria-pressed` for active state.

### CSP Badge / Pill Colors

| CSP     | Background | Text  |
|---------|------------|-------|
| AWS     | `#fbbf24`  | black |
| Azure   | `#0078d4`  | white |
| GCP     | `#34a853`  | white |
| Generic | `#6b7280`  | white |

### Tag Colors

| Tag type  | Background          | Text  |
|-----------|---------------------|-------|
| Technique | `#8b5cf6` (purple)  | white |
| Regular   | `--sl-color-gray-5` | gray  |

## Starlight Gotchas

### `not-content` class
Add `class="not-content"` to the outermost container div of any component rendered inside an MDX file. Without it, Starlight's `.sl-markdown-content` CSS applies `margin-top: 1rem` to sibling elements, which causes the first flex child (e.g., first filter pill) to appear larger than the rest.

### TOC entries
The Starlight TOC is built from headings in the `.mdx` file only — headings inside Astro components are **not** picked up. Add `## Heading` directly in the MDX file to create TOC entries.

### Button font
Starlight's `reset.css` sets `font: inherit` on all buttons. Explicitly set `font-size` in your component's scoped styles if you need to control it.

### CSS layers
Starlight uses CSS layers (`@layer starlight.content`, etc.). Be aware of layer ordering when writing overrides. Unlayered CSS (e.g. injected via `head` frontmatter) wins over layered rules without needing `!important`.

### Full-width pages
To remove the content width cap on a single page only, use `head` frontmatter to inject a style into just that page's `<head>`:
```yaml
head:
  - tag: style
    content: '.sl-container { max-width: none; padding-inline: 2rem; }'
```
`.sl-container` is what holds `max-width: var(--sl-content-width)`. `.content-panel` is just the outer padding wrapper — targeting it alone does nothing for width.

### Disabling the TOC
Add `tableOfContents: false` to a page's frontmatter to remove the right-side TOC for that page only.

## Filter Logic (`FilteredEventsList.astro`)

- No active pills = show all events (intuitive default)
- **AND** logic between filter types: event must match selected CSP **and** selected tactic
- **OR** logic within the same filter type: event shown if it matches any selected tactic
- Active state tracked via `aria-pressed="true"` on pill buttons
- "Clear filters ×" button only appears when at least one filter is active
- Event count updates dynamically via client-side JS
