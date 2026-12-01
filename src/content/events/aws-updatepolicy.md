---
title: UpdatePolicy
description: "Replaces the name, description, or JSON content of an AWS Organizations policy such as an SCP or RCP."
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

Updates an existing AWS Organizations policy (`policyId`), optionally replacing its entire JSON `content` document. Changes apply immediately to every organization root, OU, and member account where the policy is attached without generating a separate attach/detach event.

### Security Context

Rather than visibly detaching an SCP or RCP via `DetachPolicy`, an adversary can quietly edit `requestParameters.content` to add a `Condition` exemption for an attacker role (`ArnNotLike`) or remove `Deny` statements protecting CloudTrail, GuardDuty, KMS, or Region boundaries (`T1484` — Domain or Tenant Policy Modification). Legitimate governance updates use the same API, so diff the full `content` JSON against version-controlled policy definitions.

### Log Source

AWS CloudTrail management event with `eventSource: organizations.amazonaws.com` and `eventName: UpdatePolicy`. AWS Organizations is a global service logged with `awsRegion: us-east-1` in the management (or delegated-admin) account; include `us-east-1` global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.policyId` | Modified policy ID (`p-*`); resolve all roots, OUs, and accounts where it is attached. |
| `requestParameters.content` | Complete replacement JSON policy document; diff against prior version for removed `Deny` actions or added `ArnNotLike` / `PrincipalArn` exemptions. |
| `responseElements.policy.policySummary` | Policy name, type (`SERVICE_CONTROL_POLICY`, `RESOURCE_CONTROL_POLICY`), and ARN. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Management/delegated-admin caller attribution. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global Organizations recording Region (`us-east-1`), admin account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `MalformedPolicyDocumentException` or `AccessDeniedException` from applied policy edits. |

### What to Investigate

1. Diff `requestParameters.content` against Git/IaC policy baselines to spot removed `Deny` statements, weakened Region restrictions, or newly carved-out principal exemptions.
2. Enumerate every root, OU, and member account attached to `requestParameters.policyId` (`ListTargetsForPolicy`).
3. Correlate nearby [DetachPolicy](/events/aws-detachpolicy/) events and immediately monitor member accounts for actions previously blocked by the modified SCP/RCP (such as [StopLogging](/events/aws-stoplogging/), [EnableRegion](/events/aws-enableregion/), or [DeleteDetector](/events/aws-deletedetector/)).
4. Restore the approved policy document if unauthorized and audit activity during the weakened window.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` replaces SCP `p-guardrail01` with a permissive `Allow *` document, removing prior `Deny` guardrails without detaching the policy. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:44:45Z",
  "eventSource": "organizations.amazonaws.com",
  "eventName": "UpdatePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/organizations.update-policy",
  "requestParameters": {
    "policyId": "p-guardrail01",
    "content": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  },
  "responseElements": {
    "policy": {
      "policySummary": {
        "id": "p-guardrail01",
        "arn": "arn:aws:organizations::555700070007:policy/o-exampleorg/service_control_policy/p-guardrail01",
        "name": "SecurityGuardrailsSCP",
        "type": "SERVICE_CONTROL_POLICY",
        "awsManaged": false
      },
      "content": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000240",
  "eventID": "90000000-0000-4000-8000-000200000241",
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

- [UpdatePolicy API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_UpdatePolicy.html)
- [Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Organizations CloudTrail logging](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
