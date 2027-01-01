# TheCloud.Events Roadmap

> **Mission:** Build the most accurate, practitioner-trusted, open cloud security event and logging reference for detection engineers and incident responders—grounded in verified documentation, real lab-captured logs, and documented public cloud breaches.

Last updated: December 31, 2026

---

## Current Baseline (Completed)

- **Catalog Coverage:** **411** cloud security event pages (`193` AWS, `129` Azure, `89` GCP) mapped to MITRE ATT&CK Enterprise v19.1, with full Round-2 forensic accuracy and log-schema audits merged ([PR #38](https://github.com/nimbusmancer/fantasticlogs.cloud/pull/38)–[PR #41](https://github.com/nimbusmancer/fantasticlogs.cloud/pull/41)).
- **Interactive Tooling:** Unified Explore catalog (Map + Event list), interactive path-annotated Log Inspector, multi-SIEM Quick Hunt starter queries (CloudTrail Lake, Logs Explorer, Sentinel KQL, Splunk, Sigma), and static ATT&CK Navigator layers (`dist/layers/*.json`).
- **Platform & Discoverability:** Static Astro 5 / Starlight build (**655** pages), hardened S3 + CloudFront OAC + Route 53 + GitHub OIDC deployment pipeline in Terraform, `$5`/month budget alerts, per-page SEO metadata/JSON-LD/sitemap, and lightweight serverless visitor/page-view telemetry.
- **Parked Work Ready to Resume:**
  - `draft/aws-logging-manual` (`d7903d7`): 7-chapter linear AWS Logging Field Manual held offline pending line-by-line accuracy review.
  - `feature/github-provider`: placeholder branch for adding GitHub Audit Logs as the next provider (to be re-cut cleanly off `main`).

---

## Guiding Principles

1. **Accuracy over velocity.** Never ship unverified field names, fabricated JSON wrappers, or vague logging assumptions. Separate documentation review from lab-captured validation transparently.
2. **Real breaches anchor attack paths.** Standalone generic attack paths stay retired; attack paths return only as chronological kill-chain walkthroughs tied to real, publicly documented cloud security incidents.
3. **Ephemeral, low-cost labs.** Run disposable sandbox environments for log capture and tear them down immediately to stay within minimal cloud spend.
4. **Preserve public URLs.** Keep existing `/events/<slug>/` routes stable so search rankings and external bookmarks never break.

---

## Phase 1 — Practitioner Trust & Depth (Up Next)

*Goal: Upgrade the existing 411-event foundation from "doc-audited synthetic" to "lab-verified" and ship the first FOR509-grade Cloud Logging Field Manual.*

### 1A. Methodical Lab-Captured Log Program (AWS, Azure, GCP)

- [ ] **Provenance schema & UI badge**
  - Extend `src/content.config.ts` with optional structured provenance fields (e.g., `sampleSource: 'synthetic' | 'lab-captured'`, `capturedDate`, `captureNotes`).
  - Render a clear **`Lab-Captured`** vs **`Synthetic`** badge in `src/pages/events/[slug].astro` and add a filter toggle in `CatalogExplorer.astro`.
  - Add a progress tracker script showing lab-capture completion by cloud (`0/193` AWS, `0/129` Azure, `0/89` GCP).
- [ ] **Sanitization & capture standard**
  - Document a repeatable capture + redaction workflow (and optional helper script) that deterministically replaces real account/subscription/tenant/project IDs, ARNs, IPs, emails, and secrets while preserving **exact raw field names, nesting, casing, wrappers, timestamps, and nulls**.
  - Define an explicit exemption label for destructive/unfeasible org-level events (e.g., `LeaveOrganization`, account closure, paid third-party enterprise-only tiers) so gaps remain transparent.
- [ ] **Wave 1 — Live-Traffic & High-Variance Priority (~25–30 events)**
  - Capture real logs first for every event currently driving organic search/AI hits (`aws-enableserialconsoleaccess`, `aws-deleteaccesskey`, `aws-getparameter`, `aws-enableregion`, `aws-getcalleridentity`, `azure-add-app-role-assignment-to-service-principal`, `azure-getblob`, `azure-entra-hybrid-sync-agent-change`, `gcp-iap-authorizeuser`) plus the highest-risk schema-quirk events (EC2 Query XML wrappers, S3 `DeleteObjects`/`PutObjectLockLegalHold`, Security Hub `BatchUpdateFindings`, EKS Access Entries, Entra `modifiedProperties`, GCP KMS/LRO/Eventarc).
- [ ] **Wave 2 — AWS Full Lab Capture (193 events)**
  - Execute service-by-service capture batches in a disposable AWS sandbox account (IAM/STS → S3/KMS → EC2/EBS/SSM → Lambda/ECS/EKS → CloudTrail/GuardDuty/SecurityHub/Config → RDS/DynamoDB/Bedrock), reviewing and shipping in clean service-scoped PRs.
- [ ] **Wave 3 — Azure Full Lab Capture (129 events)**
  - Execute service-by-service captures in a disposable Azure subscription + Entra ID dev tenant (Entra Audit/Sign-In/Graph → Activity Log `StartRequest`/`EndRequest` & async `202` → Key Vault/Storage/SQL → Compute/AKS/Arc → Sentinel/Defender/DevOps).
- [ ] **Wave 4 — GCP Full Lab Capture (89 events)**
  - Execute service-by-service captures in a disposable GCP sandbox project/org (IAM/WIF/Service Account Credentials → KMS/Secret Manager/Storage with `detailedAuditLoggingMode` → Compute/GKE/Cloud Run/Functions/Eventarc → VPC-SC/Org Policy/BigQuery/Cloud SQL → Workspace Admin Audit where feasible).

### 1B. AWS Logging Field Manual (Review & Publish)

- [ ] **Offline technical review of `draft/aws-logging-manual`**
  - Review all 7 linear chapters carefully against real AWS behavior and lab captures:
    1. Overview & Architecture (`/logging/aws/`)
    2. CloudTrail Deep Dive (`cloudtrail` — management vs. data events, read-only vs. write-only trails, Event History limits/throttling, CloudTrail Lake, Insights, `excludeManagementEventSources`)
    3. CloudWatch Logs (`cloudwatch-logs` — ingestion, retention, metric/subscription filters, Log Insights cost & blind spots)
    4. Storage & Data Plane (`storage-and-data-plane` — S3 Data Events vs. Server Access Logs, EBS Direct APIs, DynamoDB/RDS/EFS)
    5. Network & Edge (`network-and-edge` — VPC Flow Logs, Route 53 Resolver Query Logs, CloudFront, ALB/NLB, WAF, Network Firewall)
    6. Identity, Compute & Security (`identity-compute-and-security` — IAM/STS/Identity Center, SSM Session Manager/Run Command, EKS/ECS, GuardDuty/Security Hub/Config)
    7. IR & Anti-Forensics (`ir-and-anti-forensics` — realistic log-tampering/evasion paths, explicitly distinguishing unlogged-in-CloudTrail vs. logged-elsewhere)
  - Remove any overly rigid or unverified architecture opinions; verify every AWS doc citation.
  - Deep-link every referenced API directly to its `/events/aws-*` catalog page.
- [ ] **Publish AWS Logging Field Manual** to production via PR once review sign-off is complete.

---

## Phase 2 — Multi-Cloud Logging Manuals & Real-World Breaches

*Goal: Reach multi-cloud parity on logging field manuals and launch the Public Cloud Breaches section—giving practitioners real-world kill chains linked straight into our event catalog.*

### 2A. Azure & GCP Logging Field Manuals

- [ ] **Azure Logging Field Manual (`/logging/azure/`)**
  - Linear multi-chapter DFIR guide mirroring the AWS structure:
    - Entra ID telemetry (`AuditLogs`, `SigninLogs`, Non-Interactive/Service Principal/Managed Identity Sign-In logs, `MicrosoftGraphActivityLogs`, P1/P2 licensing & retention boundaries)
    - Azure Activity Log (Subscription vs. Management Group vs. non-exportable Tenant/Directory Activity; `StartRequest` vs. `EndRequest` `requestbody` behavior)
    - Azure Monitor Diagnostic Settings (`AzureDiagnostics` legacy vs. resource-specific tables, collection gaps, cost traps)
    - Storage, Key Vault, Compute/AKS/Arc, Networking (NSG/VNet Flow Logs, Firewall, Bastion), Defender for Cloud / Sentinel, and Azure anti-forensics.
- [ ] **GCP Logging Field Manual (`/logging/gcp/`)**
  - Linear multi-chapter DFIR guide mirroring the AWS structure:
    - Cloud Audit Logs (`activity`, `data_access`, `system_event`, `policy`), default-on vs. opt-in Data Access nuances (`iamcredentials` via `iam.googleapis.com`, BigQuery always-on, `detailedAuditLoggingMode`)
    - Log Router sinks, exclusion filters, log bucket locks, and org-level `_Required` vs. `_Default` retention
    - Compute/GKE/OS Login, Storage/KMS/Secret Manager, VPC Flow Logs/Firewall Rules Logging/VPC-SC, Google Workspace Admin Audit (`privateLogViewer`), and GCP anti-forensics.

### 2B. Public Cloud Security Breaches + Linked Attack Paths

- [ ] **Content model & page template (`/breaches/`)**
  - Define a `breaches` content collection in `src/content.config.ts` with structured metadata: affected CSP(s), date, threat actor/campaign (when publicly attributed), primary source citations (IR reports, CISA advisories, court filings), ATT&CK techniques, and ordered kill-chain stages.
  - Render an interactive **linked Attack Path timeline** inside each breach page where every stage maps directly to:
    - Exact `/events/*` catalog entries
    - Required log sources (linked to the relevant Logging Field Manual chapter)
    - Real-world blind spots (what would have been missed under default logging)
- [ ] **Initial Corpus — Wave 1 (5–8 Flagship Public Breaches)**
  - Start with curated incidents from [ramimac/aws-customer-security-incidents](https://github.com/ramimac/aws-customer-security-incidents) plus verified public Azure and GCP cloud breaches covering diverse patterns:
    - **AWS:** IMDS/SSRF → S3 collection (Capital One), CI/CD secret theft & IAM persistence (Codecov / CircleCI), S3/KMS cloud ransomware & backup destruction, Bedrock LLMjacking campaigns.
    - **Azure / Entra:** Token/signing-key & OAuth app abuse (Storm-0558, Midnight Blizzard), helpdesk/MFA reset → Entra/cloud lateral movement (Scattered Spider).
    - **GCP:** Compromised service-account key / metadata abuse → cryptojacking or storage/BigQuery exfiltration.
- [ ] **Bidirectional cross-linking**
  - Automatically surface *"Seen in Public Breaches"* references on individual `/events/[slug]` pages when an event appears in a documented incident.

---

## Phase 3 — Ecosystem & Provider Expansion

*Goal: Expand beyond IaaS into the highest-impact cloud-adjacent control planes where real cloud intrusions start and pivot.*

### 3A. GitHub Audit Log Provider (First New Provider)

- [ ] **Platform & schema support**
  - Cut a fresh branch off `main` (replacing stale `feature/github-provider`).
  - Add `GitHub` to the `csp` enum in `src/content.config.ts`, provider colors/badges, `/csp/github/` hub page, ATT&CK Navigator layer (`dist/layers/github.json`), and `src/utils/logInspector.ts` Quick Hunt support (GitHub Audit Log JSON, Splunk, Sentinel KQL, Sigma).
- [ ] **Initial 30–40 High-Signal GitHub Events (Lab-Captured from Day One)**
  - Identity & org persistence: `org.add_member`, `org.update_member`, `org.oauth_app_access_approved`, `personal_access_token.*`, `ssh_key.create`, `two_factor_authentication.*`.
  - CI/CD & supply-chain abuse: `workflows.*`, `environment.*`, `self_hosted_runner.*`, `protected_branch.destroy` / `branch_protection_rule.*`, `repo.access`, `repo.add_member`, `hook.create`, `secret_scanning.*`, `org.audit_log_export`.
- [ ] **GitHub Audit Logging Guide** covering Enterprise vs. Org audit log retention, API streaming/export limits, and Actions runner telemetry blind spots.

### 3B. Next Cloud-Adjacent Providers (Prioritized Queue)

Evaluate and sequence based on practitioner demand and breach overlap:

1. **Microsoft 365 / Unified Audit Log (UAL):** Exchange inbox rules, OAuth app mail access, eDiscovery abuse, SharePoint/OneDrive bulk downloads (natural companion to Entra ID).
2. **Okta System Log:** MFA factor enrollment/reset, super-admin role grants, IdP/federation manipulation, API token creation (primary upstream identity plane for AWS/Azure/GCP).
3. **Kubernetes Core Audit / Supply-Chain Control Planes:** Provider-agnostic K8s audit events and/or Terraform Cloud / CI-CD control-plane events.

### 3C. Standing Platform Maintenance

- [ ] Add a reproducible regeneration script for `src/data/mitre.ts` ahead of future MITRE ATT&CK releases (v20+).
- [ ] Track ongoing cloud API/schema drift during quarterly spot-checks and capture-wave PRs.

---

## Tracking Progress

| Workstream | Status | Target Phase |
| --- | --- | --- |
| Round-2 accuracy audit across all 411 events | **Done** (`PRs #38–#41`) | Baseline |
| Lab-capture provenance schema + sanitization standard | Planned | Phase 1A |
| Lab-captured logs — Wave 1 (Live-Traffic & High-Variance) | Planned | Phase 1A |
| AWS Logging Field Manual offline review & publish | **Draft ready** (`draft/aws-logging-manual`) | Phase 1B |
| Lab-captured logs — Waves 2–4 (AWS / Azure / GCP full) | Planned | Phase 1A (ongoing) |
| Azure & GCP Logging Field Manuals | Planned | Phase 2A |
| Public Cloud Security Breaches + linked Attack Paths | Planned | Phase 2B |
| GitHub Audit Log provider (30–40 events, lab-captured) | Planned | Phase 3A |
| M365 UAL & Okta System Log providers | Backlog | Phase 3B |
