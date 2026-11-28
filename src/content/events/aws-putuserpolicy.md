---
title: PutUserPolicy
description: "Adds or replaces a named inline permissions policy on an IAM user."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

Adds or replaces a named inline permissions policy on an IAM user. Updating an existing policy name replaces its document. It does not create a managed policy or edit a permissions boundary.

### Security Context

An adversary could use this change to expand access for the target identity or maintain an unauthorized permission assignment. Normal provisioning and approved access changes use the same API. T1098 applies when account manipulation supports adversarial access; the event alone does not establish intent or continued authentication capability.

Effective access depends on the combined policy evaluation, including applicable boundaries, organization controls, session policies, and explicit denies. A broad Allow does not override these restrictions. Distinguish the calling identity from the target user. A policy change does not create credentials or prove that an attacker can still authenticate.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: PutUserPolicy`. Include IAM global-service events in your collection. Check `errorCode` and `errorMessage`; a recorded attempt is not necessarily a completed change, and `responseElements: null` alone does not establish failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and session context; compare with the target and approved automation. |
| `requestParameters.userName` | Target IAM user, interpreted with the account identity. |
| `requestParameters.policyName` | Name scoped to this target; compare the previous inline document. |
| `requestParameters.policyDocument` | Submitted permissions; retain raw data and decode an encoded representation before comparing statements. |
| `eventTime`, `recipientAccountId`, `requestID`, `eventID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context, not proof of identity or malicious intent. |
| `errorCode`, `errorMessage` | Failed requests must be distinguished from successful changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved change. Review failed attempts separately.
2. Compare the submitted inline document with the prior document, including Allow, Deny, conditions, actions, and resources. An update can remove a restriction as well as add a grant.
3. Distinguish the calling identity from the target user. A policy change does not create credentials or prove that an attacker can still authenticate. Evaluate the resulting access with other applicable policies; confirm whether any sensitive permission actually became usable.
4. Correlate [other policy changes](/events/aws-attachuserpolicy/) with subsequent API use by the affected identities. Separate persistence of the permission assignment from persistence of usable attacker credentials.

### Sample Event

**Synthetic suspicious scenario.** Draco submits an inline wildcard Allow to `draco`. This merits review, but the sample does not establish approval status, prior permissions, or successful use of expanded access.

This is an illustrative CloudTrail-shaped record. Exact field presence and policy-document serialization have not been verified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRAC0MALF0YBADGY",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRAC0MALF0YEXAMP5",
    "userName": "draco",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T18:51:02Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:36:18Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "PutUserPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "userName": "draco",
    "policyName": "draco-backdoor-policy",
    "policyDocument": "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110011010",
  "eventID": "90000000-0000-4000-8000-000110011011",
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

- [PutUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
