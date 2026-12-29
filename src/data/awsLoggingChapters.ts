export interface AwsLoggingChapter {
  num: string;
  slug: string;
  href: string;
  shortTitle: string;
  title: string;
  subtitle: string;
  summary: string;
  topics: string[];
}

export const AWS_LOGGING_CHAPTERS: AwsLoggingChapter[] = [
  {
    num: '01',
    slug: 'index',
    href: '/logging/aws/',
    shortTitle: 'Architecture & Matrix',
    title: 'AWS Logging Architecture & Master Telemetry Matrix',
    subtitle:
      'How AWS control-plane, data-plane, network, and workload telemetry fit together — plus Single-Account vs. Multi-Account AWS SRA design and the master default-on vs. opt-in table.',
    summary:
      'Single-Account hardening vs. Multi-Account AWS Security Reference Architecture (Management, Log Archive, Security Tooling), master 16-source default-on vs. opt-in matrix, and tiered enablement baselines.',
    topics: [
      'Single-Account vs. AWS SRA Multi-Account',
      '16-source Default-On vs. Opt-In Matrix',
      'Tiered Enablement Blueprint',
    ],
  },
  {
    num: '02',
    slug: 'cloudtrail',
    href: '/logging/aws/cloudtrail/',
    shortTitle: 'CloudTrail',
    title: 'AWS CloudTrail Deep Dive',
    subtitle:
      'Event History rate limits, Trails vs. Lake pricing, all four eventCategory types, Basic vs. Advanced selectors, KMS filtering, regional scattering, userIdentity polymorphism, and SHA-256 digest chains.',
    summary:
      'Event History LookupEvents caps (2 TPS, 1 attribute, 90d), Management readOnly blind spots, Data & Network Activity Events, Trails vs. Lake, userIdentity nuances, cost traps, and digest validation.',
    topics: [
      'Event History vs. Trails vs. Lake',
      'Management, Data, Insights & NetworkActivity',
      'userIdentity, Global Regions & Digest Chains',
    ],
  },
  {
    num: '03',
    slug: 'cloudwatch-logs',
    href: '/logging/aws/cloudwatch-logs/',
    shortTitle: 'CloudWatch Logs',
    title: 'Amazon CloudWatch Logs Forensics & Nuance',
    subtitle:
      'Ingestion limits and timestamp spoofing, Standard vs. Essentials vs. Delivery log classes, account-level retention overrides, deletion protection gaps, Vended Logs v2, Logs Insights blind spots, and agent risks.',
    summary:
      '@timestamp vs. @ingestionTime, Essentials breaking FilterLogEvents & SIEMs, account-level RETENTION_POLICY vs. PutRetentionPolicy(1), deletion protection gaps, CreateExportTask 12h lag, and CloudWatchAgentServerPolicy risk.',
    topics: [
      'Standard vs. Essentials vs. Delivery Classes',
      'Retention Overrides, Deletion Protection & Centralization',
      'Logs Insights creationTime Trap & Agent Policy Risk',
    ],
  },
  {
    num: '04',
    slug: 'storage-and-data-plane',
    href: '/logging/aws/storage-and-data-plane/',
    shortTitle: 'S3, Data & AI',
    title: 'S3, Storage, Databases, KMS, Secrets & Bedrock',
    subtitle:
      'Data-plane telemetry that stays dark by default: S3 Management vs. Data Events, Server Access Logging traps, Presigned URLs, Object Lock WORM, EBS Direct APIs, DynamoDB, KMS, Secrets Manager, RDS, and Bedrock.',
    summary:
      'S3 ListObjectsV2/HeadBucket Data Events, Server Access Logs vs. CloudTrail, Presigned URL attribution split, Object Lock Compliance WORM, EBS Direct APIs, KMS Bucket Key ARN collapse, RDS, and Bedrock payload logging.',
    topics: [
      'S3 Data Events, Server Access Logs & Presigned URLs',
      'Object Lock WORM, EBS Direct APIs & DynamoDB',
      'KMS, Secrets Manager, RDS & Bedrock',
    ],
  },
  {
    num: '05',
    slug: 'network-and-edge',
    href: '/logging/aws/network-and-edge/',
    shortTitle: 'Network & Edge',
    title: 'Network & Edge Telemetry (VPC, DNS, Edge & APIs)',
    subtitle:
      'VPC & Transit Gateway Flow Logs (v2–v11 and all 9 hard exclusions), Route 53 Resolver vs. Public Hosted Zones, ALB/NLB, CloudFront v2, AWS WAF, Network Firewall stateless blind spots, and API Gateway REST vs. HTTP.',
    summary:
      'VPC/TGW Flow Logs (SKIPDATA, ACK tcp-flags=0, v11 EKS fields, 9 exclusions), Route 53 Resolver vs. Public sampling, NLB TLS-only trap, CloudFront v2, WAF JA3/JA4, Network Firewall stateless bypass, and API Gateway.',
    topics: [
      'VPC & TGW Flow Logs (v2–v11 & 9 Exclusions)',
      'Route 53 Resolver vs. Public Hosted Zone DNS',
      'ALB/NLB, API Gateway, CloudFront, WAF & Network Firewall',
    ],
  },
  {
    num: '06',
    slug: 'identity-compute-and-security',
    href: '/logging/aws/identity-compute-and-security/',
    shortTitle: 'Identity, Compute & Sec',
    title: 'Identity, Compute, Containers & Security Telemetry',
    subtitle:
      'IAM Credential Report and Access Advisor caveats, GetSigninToken federation pivots, Identity Center correlation, IMDS metrics, SSM/Serial Console blind spots, EKS Pod Identity vs. IRSA, ECS Exec, GuardDuty, Config, and Security Lake.',
    summary:
      'IAM Credential Report 4h cache, GetSigninToken 12h session extension, Identity Center 5-source chain, IMDS MetadataNoToken, SSM port-forwarding blind spot, EKS Pod Identity vs. IRSA, GuardDuty, Config, and Security Lake OCSF.',
    topics: [
      'IAM Reports, GetSigninToken & Identity Center',
      'IMDS, SSM, Serial Console, EKS & ECS Exec',
      'GuardDuty, AWS Config & Amazon Security Lake',
    ],
  },
  {
    num: '07',
    slug: 'ir-and-anti-forensics',
    href: '/logging/aws/ir-and-anti-forensics/',
    shortTitle: 'Anti-Forensics & IR',
    title: 'Anti-Forensics, Rapid IR Collection & Athena Playbooks',
    subtitle:
      'How adversaries blind AWS logging, exact catalog events to alert on, no-SIEM CLI triage and digest verification, Multi-Account Organization Trail Athena Partition Projection DDL, preservation checklist, and AWS source index.',
    summary:
      'Defense-impairment alerting mapped to catalog events, lookup-events & validate-logs CLI, Multi-Account Org Trail Athena dual-table DDL, Logs Insights tamper hunts, preservation checklist, and official AWS doc bibliography.',
    topics: [
      'Anti-Forensics & Defense-Impairment Matrix',
      'Multi-Account Org Trail Athena Partition Projection',
      'Chain-of-Custody Playbook & Official AWS Sources',
    ],
  },
];

export function getAwsChapterNav(slug: string) {
  const index = AWS_LOGGING_CHAPTERS.findIndex((c) => c.slug === slug);
  if (index === -1) {
    throw new Error(`Unknown AWS logging chapter slug: ${slug}`);
  }
  return {
    current: AWS_LOGGING_CHAPTERS[index],
    prev: index > 0 ? AWS_LOGGING_CHAPTERS[index - 1] : null,
    next: index < AWS_LOGGING_CHAPTERS.length - 1 ? AWS_LOGGING_CHAPTERS[index + 1] : null,
    index,
    total: AWS_LOGGING_CHAPTERS.length,
  };
}
