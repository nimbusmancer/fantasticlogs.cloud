export interface EventSeoInput {
  slug: string;
  title: string;
  description: string;
  csp?: string;
  service?: string;
  techniques?: string[];
  tactics?: string[];
}

export interface EventSeoResult {
  title: string;
  headline: string;
  description: string;
}

const SERVICE_CLEAN_MAP: Record<string, string> = {
  'CloudWatchLogs': 'CloudWatch Logs',
  'SecretsManager': 'Secrets Manager',
  'SecurityHub': 'Security Hub',
  'EC2InstanceConnect': 'EC2 Instance Connect',
  'Route53': 'Route 53',
  'WAFV2': 'WAF',
  'SignIn': 'Sign-In',
};

export function trimMetaDescription(raw: string, maxLen = 160): string {
  const clean = raw.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  const sliced = clean.slice(0, maxLen - 1);
  const lastBoundary = Math.max(sliced.lastIndexOf('. '), sliced.lastIndexOf('; '));
  if (lastBoundary >= Math.floor(maxLen * 0.65)) {
    return sliced.slice(0, lastBoundary + 1).trim();
  }
  return `${sliced.replace(/\s+\S*$/, '').replace(/[,:;—–-]+$/, '')}…`;
}

export function cleanServiceParts(csp?: string, service?: string): {
  shortLabel: string;
  fullLabel: string;
  bareService: string;
} {
  if (!csp && !service) {
    return { shortLabel: 'Cloud', fullLabel: 'Cloud', bareService: '' };
  }
  let bare = (service ?? '').trim();
  if (csp && bare.toLowerCase().startsWith(`${csp.toLowerCase()} - `)) {
    bare = bare.slice(csp.length + 3).trim();
  }
  if (SERVICE_CLEAN_MAP[bare]) {
    bare = SERVICE_CLEAN_MAP[bare];
  }

  if (!bare) {
    const c = csp ?? 'Cloud';
    return { shortLabel: c, fullLabel: c, bareService: '' };
  }

  // Avoid duplicate provider prefix like "Azure Azure Storage"
  const lowerBare = bare.toLowerCase();
  const lowerCsp = (csp ?? '').toLowerCase();
  let fullLabel =
    csp && !lowerBare.startsWith(`${lowerCsp} `) && lowerBare !== lowerCsp
      ? `${csp} ${bare}`
      : bare;

  let shortLabel = fullLabel;
  if (csp === 'Azure' && bare === 'Microsoft Entra ID') {
    shortLabel = 'Azure Entra ID';
    fullLabel = 'Azure Microsoft Entra ID';
  } else if (csp === 'Azure' && bare === 'Microsoft Defender for Cloud') {
    shortLabel = 'Azure Defender for Cloud';
    fullLabel = 'Azure Microsoft Defender for Cloud';
  } else if (csp === 'Azure' && bare === 'Microsoft Sentinel') {
    shortLabel = 'Azure Sentinel';
    fullLabel = 'Azure Microsoft Sentinel';
  }

  return { shortLabel, fullLabel, bareService: bare };
}

export function buildEventSeo(input: EventSeoInput): EventSeoResult {
  const { slug, title, description, csp, service, techniques = [] } = input;
  const { shortLabel, fullLabel, bareService } = cleanServiceParts(csp, service);
  const primaryTech = techniques[0];
  const isEksAudit = slug.startsWith('aws-eks-kube-audit');

  let contextLabel: string;
  if (csp === 'AWS') {
    if (isEksAudit) {
      contextLabel = 'AWS EKS Audit Event';
    } else if (bareService === 'CloudTrail') {
      contextLabel = 'AWS CloudTrail Event';
    } else {
      contextLabel = `${shortLabel} CloudTrail Event`;
    }
  } else if (csp === 'Azure') {
    if (bareService === 'Microsoft Entra ID') {
      contextLabel = 'Azure Entra ID Event';
    } else {
      contextLabel = `${shortLabel} Event`;
    }
  } else if (csp === 'GCP') {
    contextLabel = `${shortLabel} Audit Event`;
  } else {
    contextLabel = `${shortLabel} Security Event`;
  }

  const techSuffix = primaryTech ? ` (${primaryTech})` : '';
  const seoTitle = `${title} — ${contextLabel}${techSuffix}`;
  const headline = `${title} — ${contextLabel}`;

  const descContext =
    csp === 'AWS' && !isEksAudit && bareService !== 'CloudTrail'
      ? `${fullLabel} CloudTrail`
      : fullLabel;

  const baseDesc = description.replace(/\s+/g, ' ').trim();
  const baseWithPeriod = /[.!?]$/.test(baseDesc) ? baseDesc : `${baseDesc}.`;
  const lead = `${descContext} event ${title}${techSuffix}: ${baseWithPeriod}`;
  const suffix = ' Key log fields, investigation steps, and sample JSON.';

  const seoDescription =
    lead.length + suffix.length <= 160
      ? `${lead}${suffix}`
      : trimMetaDescription(lead, 160);

  return {
    title: seoTitle,
    headline,
    description: seoDescription,
  };
}

function formatCloudList(clouds: string[]): string {
  if (clouds.length === 0) return 'AWS, Azure & GCP';
  if (clouds.length === 1) return clouds[0];
  if (clouds.length === 2) return `${clouds[0]} & ${clouds[1]}`;
  return `${clouds.slice(0, -1).join(', ')} & ${clouds[clouds.length - 1]}`;
}

export function buildTagSeo(params: {
  tagName: string;
  isTechnique: boolean;
  techniqueName?: string;
  techniqueDesc?: string;
  events: Array<{ csp?: string }>;
}): { title: string; description: string } {
  const { tagName, isTechnique, techniqueName, events } = params;
  const order = ['AWS', 'Azure', 'GCP'];
  const counts = new Map<string, number>();
  for (const e of events) {
    if (e.csp) counts.set(e.csp, (counts.get(e.csp) ?? 0) + 1);
  }
  const presentClouds = order.filter((c) => (counts.get(c) ?? 0) > 0);
  const cloudList = formatCloudList(presentClouds);

  if (isTechnique && techniqueName) {
    const breakdown = presentClouds
      .map((c) => `${c} (${counts.get(c)})`)
      .join(', ');
    const title = `${tagName} ${techniqueName} — ${cloudList} Events`;
    const desc = breakdown
      ? `MITRE ATT&CK ${tagName} (${techniqueName}): ${events.length} mapped cloud audit events across ${breakdown}. Key fields, detection context, and sample logs.`
      : `MITRE ATT&CK ${tagName} (${techniqueName}): cloud security audit log events, key investigation fields, and sample JSON across AWS, Azure, and GCP.`;
    return {
      title,
      description: trimMetaDescription(desc, 160),
    };
  }

  // Provider-level tag (e.g., AWS, Azure, GCP)
  if (tagName === 'AWS') {
    return {
      title: 'AWS Security Events & CloudTrail Audit Logs',
      description: trimMetaDescription(
        `Browse ${events.length} AWS CloudTrail and security audit events mapped to MITRE ATT&CK with key log fields, investigation steps, and sample JSON logs.`,
        160
      ),
    };
  }
  if (tagName === 'Azure') {
    return {
      title: 'Azure & Microsoft Entra ID Security Events & Audit Logs',
      description: trimMetaDescription(
        `Browse ${events.length} Azure Activity Log, Entra ID, and resource audit events mapped to MITRE ATT&CK with key log fields and sample JSON logs.`,
        160
      ),
    };
  }
  if (tagName === 'GCP') {
    return {
      title: 'GCP Security Events & Cloud Audit Logs',
      description: trimMetaDescription(
        `Browse ${events.length} Google Cloud Audit Log security events mapped to MITRE ATT&CK with key log fields, investigation guides, and sample JSON logs.`,
        160
      ),
    };
  }

  // Single-cloud service/topic tag
  if (presentClouds.length === 1) {
    const csp = presentClouds[0];
    const lowerTag = tagName.toLowerCase();
    const hasProvider =
      lowerTag.startsWith(csp.toLowerCase()) ||
      lowerTag.startsWith('amazon') ||
      lowerTag.startsWith('google');

    let prefixName: string;
    if (csp === 'Azure' && tagName === 'Microsoft Entra ID') {
      prefixName = 'Microsoft Entra ID (Azure)';
    } else if (hasProvider) {
      prefixName = tagName;
    } else {
      prefixName = `${csp} ${tagName}`;
    }

    const title = `${prefixName} Security Events & Audit Logs`;
    const desc = `Browse ${events.length} ${prefixName} security audit events mapped to MITRE ATT&CK with key log fields, investigation steps, and sample JSON logs.`;
    return {
      title,
      description: trimMetaDescription(desc, 160),
    };
  }

  // Multi-cloud service/topic tag
  const title = `${tagName} Cloud Security Events (${cloudList})`;
  const desc = `Browse ${events.length} ${tagName} security audit events across ${cloudList} mapped to MITRE ATT&CK tactics, key log fields, and sample JSON logs.`;
  return {
    title,
    description: trimMetaDescription(desc, 160),
  };
}
