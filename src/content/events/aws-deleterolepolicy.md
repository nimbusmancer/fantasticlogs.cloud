---
title: DeleteRolePolicy
description: Deletes a named inline permissions policy from an IAM role.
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

Deletes an inline policy embedded in the named role. It does not delete the role, detach a managed policy, or modify the role's trust policy. The request contains the policy name, not its statements.

### Security Context

An attacker may remove an explicit deny guardrail to expand permissions when valid allows remain (`T1098` — Account Manipulation), or delete an allowing inline policy to revoke legitimate or incident-response role access (`T1531` — Account Access Removal). Approved policy replacement or cleanup is common. Assess permissions boundaries, session policies, Organizations controls, resource policies, and remaining denies before asserting escalation or lockout.

The mapping describes a possible adversarial use, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteRolePolicy`. IAM is a global service logged with `awsRegion: us-east-1`; review global-service event collection and retention rather than searching only a workload's Region. This audit record describes the request, not every downstream access outcome.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.roleName` | Target role; distinguish it from the caller. |
| `requestParameters.policyName` | Inline policy name, not evidence of its actual effect. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute and correlate the caller's activity. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, global IAM recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Check failures; a `null` response alone does not prove success. |

### What to Investigate

1. Confirm authorization and inspect errors; verify the inline policy's absence and any replacement.
2. Recover the policy document from retained configuration or infrastructure code, separating removed allows from denies.
3. Evaluate the target role's remaining effective permissions and who can assume it. A policy deletion does not change the trust relationship.
4. Correlate with [PutRolePolicy](/events/aws-putrolepolicy/), [AssumeRole](/events/aws-assumerole/), and later role-session activity to determine whether expanded access was actually used.

### Sample Event

**Synthetic scenario.** Draco requests deletion of `DenyDestructiveOps` from `OccamyPipelineRole` using a long-term IAM user access key. Its deny contents and the existence of other allowing policies are scenario assumptions, not facts encoded in the name. No error fields are shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:36:33Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteRolePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-role-policy",
  "requestParameters": {
    "roleName": "OccamyPipelineRole",
    "policyName": "DenyDestructiveOps"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011111000",
  "eventID": "90000000-0000-4000-8000-000011111001",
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

- [DeleteRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
