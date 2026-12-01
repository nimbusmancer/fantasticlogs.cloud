---
title: DetachRolePolicy
description: Detaches a managed policy from an IAM role without deleting the policy.
tactics:
  - privilege-escalation
  - persistence
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

Removes a managed-policy attachment from the named role. It does not delete the policy or an inline policy. Detaching an ordinary permissions policy is distinct from removing a permissions boundary.

### Security Context

Detaching an allowing managed policy from a legitimate or incident-response role can strip access (`T1531` — Account Access Removal), while detaching a restrictive explicit-deny managed policy can expand effective permissions where valid grants remain (`T1098` — Account Manipulation). Approved policy cleanup or replacement is common. Recover the active policy version and evaluate other controls before asserting escalation or loss of response capability.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DetachRolePolicy`. IAM is a global service logged with `awsRegion: us-east-1`; account for global-service event collection and retention rather than searching only a workload's Region.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.roleName` | Target identity, distinct from the caller. |
| `requestParameters.policyArn` | Managed policy; its name does not reveal statements or attachment type. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, global IAM recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm the change owner and inspect errors. Verify current attachments and any immediate replacement.
2. Recover the policy version in effect at the event time; distinguish removed allows from denies.
3. Evaluate the role's remaining permissions, permissions boundary, Organizations restrictions, and applicable resource policies.
4. Correlate with [AttachRolePolicy](/events/aws-attachrolepolicy/), [DeleteRolePolicy](/events/aws-deleterolepolicy/), [DeleteRolePermissionsBoundary](/events/aws-deleterolepermissionsboundary/), and subsequent activity to establish the actual access change.

### Sample Event

**Synthetic scenario.** Draco detaches a managed policy from `IncidentResponseRole` using a long-term IAM user access key. The policy name does not prove the role operated a particular security automation or that detachment disabled it. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2026-04-15T20:18:46Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DetachRolePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.detach-role-policy",
  "requestParameters": {
    "roleName": "IncidentResponseRole",
    "policyArn": "arn:aws:iam::555123456789:policy/IncidentResponseEnforcementPolicy"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100101100",
  "eventID": "90000000-0000-4000-8000-000100101101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [DetachRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachRolePolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [DeleteRolePermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePermissionsBoundary.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
