---
title: DetachPolicy
description: "Detaches an AWS Organizations policy (such as an SCP or RCP) from an organization root, OU, or member account."
tactics:
  - defense-impairment
techniques:
  - T1484
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Detaches an AWS Organizations policy (`policyId` — such as a Service Control Policy [SCP], Resource Control Policy [RCP], declarative policy, or backup policy) from a specified `targetId` (an organization root `r-*`, organizational unit `ou-*`, or 12-digit member account ID). Detaching an SCP removes its guardrails from the target (and inherited child accounts when detached from a root or OU) without deleting the policy object itself.

### Security Context

Organizations commonly use SCPs and RCPs to block `cloudtrail:StopLogging`, `guardduty:DeleteDetector`, `organizations:LeaveOrganization`, unapproved AWS Regions, or external data exfiltration. An attacker with management-account or delegated-administrator access who calls `DetachPolicy` removes those preventative guardrails across entire OUs or target accounts (`T1484` — Domain or Tenant Policy Modification). Legitimate OU migrations and guardrail refactoring use the same API, so alert on every detachment and verify against approved governance tickets.

### Log Source

AWS CloudTrail management event with `eventSource: organizations.amazonaws.com` and `eventName: DetachPolicy`. AWS Organizations is a global service logged with `awsRegion: us-east-1` in the management (or delegated-admin) account; include `us-east-1` global-service events in collection. Check `errorCode` and `errorMessage`; `responseElements: null` alone does not prove failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.policyId` | Detached Organizations policy ID (`p-*`); resolve its name, type (`SERVICE_CONTROL_POLICY`, `RESOURCE_CONTROL_POLICY`), and JSON statements via `DescribePolicy`. |
| `requestParameters.targetId` | Affected root (`r-*`), OU (`ou-*`), or 12-digit member account ID. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Management/delegated-admin caller attribution. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global Organizations recording Region (`us-east-1`), admin account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `PolicyNotAttachedException` or `AccessDeniedException` from removed guardrails. |

### What to Investigate

1. Retrieve the detached policy's name, type, and JSON content (`DescribePolicy`) to identify which preventative guardrails were removed.
2. Enumerate every member account affected under `requestParameters.targetId` (especially when `targetId` is an `ou-*` or `r-*`).
3. Correlate nearby [UpdatePolicy](/events/aws-updatepolicy/), `DeletePolicy`, [LeaveOrganization](/events/aws-leaveorganization/), [RemoveAccountFromOrganization](/events/aws-removeaccountfromorganization/), or defense-impairment actions in the newly unprotected member accounts.
4. Re-attach the policy (`AttachPolicy`) immediately if unapproved, and audit any API actions that succeeded during the unprotected window.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` detaches SCP `p-guardrail01` from organizational unit `ou-abcd-12345678`. The record does not include the policy's JSON statements; recover them via `DescribePolicy`. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-org-session",
    "arn": "arn:aws:sts::555700070007:assumed-role/OrgAccessRole/draco-org-session",
    "accountId": "555700070007",
    "accessKeyId": "ASIAORGACCESSEXAMPL1",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAORGACCESSORG00723",
        "arn": "arn:aws:iam::555700070007:role/OrgAccessRole",
        "accountId": "555700070007",
        "userName": "OrgAccessRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T19:42:51Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:44:12Z",
  "eventSource": "organizations.amazonaws.com",
  "eventName": "DetachPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/organizations.detach-policy",
  "requestParameters": {
    "policyId": "p-guardrail01",
    "targetId": "ou-abcd-12345678"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000230",
  "eventID": "90000000-0000-4000-8000-000200000231",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555700070007",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "organizations.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DetachPolicy API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html)
- [Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Organizations CloudTrail logging](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
