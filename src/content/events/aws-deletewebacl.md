---
title: DeleteWebACL
description: Deletes an unassociated AWS WAFv2 web ACL not managed by Firewall Manager.
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: AWS
service: AWS - WAFV2
tags: ["AWS", "WAFV2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Deletes a web ACL after it is disassociated from resources. This API requires `ManagedByFirewallManager` to be `false`. Check previous disassociation or CloudFront distribution updates to find when protection actually changed.

### Security Context

Unauthorized deletion can be part of cloud-firewall impairment, while approved migration or retirement is legitimate. The deleted ACL may already have been replaced. Do not infer that all application-layer protection disappeared or that a later request was accepted.

T1686.001 applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: wafv2.amazonaws.com` and `eventName: DeleteWebACL`. `REGIONAL`-scoped calls log in the resource's Region, whereas `CLOUDFRONT`-scoped calls log in `us-east-1`. Search regional Event history or retained management-event logs, accounting for collection scope and retention.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.name`, `requestParameters.id` | Web ACL identity. |
| `requestParameters.scope` | `REGIONAL` or `CLOUDFRONT`; account for the `us-east-1` endpoint for CloudFront. |
| `requestParameters.lockToken` | Optimistic-lock token; stale tokens reject the change. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the account, regional context, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection from an apparent completed request; verify actual state. |

### What to Investigate

1. Confirm approval and inspect association, Firewall Manager, and concurrency-related failures.
2. Recover historical associations and locate `DisassociateWebACL` or CloudFront `UpdateDistribution` operations.
3. Verify any replacement ACL, resource associations, and effective rules rather than relying on the deleted name.
4. Correlate with [DeleteRuleGroup](/events/aws-deleterulegroup/) and application/request evidence to establish the protection gap.

### Sample Event

**Synthetic scenario.** Draco requests deletion of a regional fictional web ACL assumed already disassociated and not managed by Firewall Manager, using a long-term IAM user access key. This single event does not establish an ALB's current protection. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:11:55Z",
  "eventSource": "wafv2.amazonaws.com",
  "eventName": "DeleteWebACL",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/wafv2.delete-web-acl",
  "requestParameters": {
    "name": "billywig-public-webacl",
    "scope": "REGIONAL",
    "id": "60000000-0000-4000-8000-000100001100",
    "lockToken": "b2c3d4e5-6789-01ab-cdef-2345678901bc"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100001010",
  "eventID": "90000000-0000-4000-8000-000100001011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "wafv2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [DeleteWebACL API](https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteWebACL.html)
- [WAFv2 CloudTrail logging](https://docs.aws.amazon.com/waf/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
