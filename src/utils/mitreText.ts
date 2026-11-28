/**
 * Clean STIX markdown links and inline <code> tags from auto-generated
 * MITRE ATT&CK descriptions so they never render as raw markup.
 */
export function cleanMitreDescription(text: string): string {
  return text
    .replace(/\[([^\]]+)\]\(https?:\/\/[^)]+\)/g, '$1')
    .replace(/<\/?code>/g, '`')
    .replace(/\s+/g, ' ')
    .trim();
}
