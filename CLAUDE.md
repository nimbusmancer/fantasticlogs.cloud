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
│   └── EventOfTheDay.astro
├── content/
│   ├── config.ts                  # Event schema definition
│   ├── docs/                      # Starlight pages (.mdx/.md)
│   │   ├── index.mdx              # Home page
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

Event files live in `src/content/events/` named with the pattern `{csp}-{eventname}.md` (e.g., `aws-assumerole.md`). ~278 events total covering AWS, Azure, and GCP.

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
Starlight uses CSS layers (`@layer starlight.content`, etc.). Be aware of layer ordering when writing overrides.

## Filter Logic (`FilteredEventsList.astro`)

- No active pills = show all events (intuitive default)
- **AND** logic between filter types: event must match selected CSP **and** selected tactic
- **OR** logic within the same filter type: event shown if it matches any selected tactic
- Active state tracked via `aria-pressed="true"` on pill buttons
- "Clear filters ×" button only appears when at least one filter is active
- Event count updates dynamically via client-side JS
