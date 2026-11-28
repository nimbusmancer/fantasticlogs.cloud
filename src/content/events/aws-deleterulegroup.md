---
title: DeleteRuleGroup
description: Deletes an AWS WAFv2 rule group identified by name, ID, and scope.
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

Deletes a WAFv2 rule group. Check web ACL references first: an in-use resource can produce `WAFAssociatedItemException`. A stale lock token can produce `WAFOptimisticLockException`. The request does not contain the deleted rules.

### Security Context

Unauthorized removal may be part of weakening web filtering; approved replacement or cleanup is also possible. Recover the actual rules and prior references. A group name does not prove rate limits or bot controls existed, and deletion may follow an earlier web ACL update that already removed protection.

T1686.001 applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: wafv2.amazonaws.com` and `eventName: DeleteRuleGroup`. `REGIONAL`-scoped calls log in the resource's Region, whereas `CLOUDFRONT`-scoped calls log in `us-east-1`. Search regional Event history or retained management-event logs, accounting for collection scope and retention.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.name`, `requestParameters.id` | Rule-group identity. |
| `requestParameters.scope` | `REGIONAL` or `CLOUDFRONT`; CloudFront scope uses `us-east-1`. |
| `requestParameters.lockToken` | Concurrency token, not proof that deletion succeeded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the account, regional context, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection from an apparent completed request; verify actual state. |

### What to Investigate

1. Confirm approval and inspect association, lock-token, and other errors.
2. Recover prior rules and web ACL references; inspect preceding `UpdateWebACL` changes.
3. Check scope and protected resource associations, including replacement controls.
4. Correlate with [DeleteWebACL](/events/aws-deletewebacl/) and request logs to assess actual impact; do not assume a specific attack would have been blocked.

### Sample Event

**Synthetic scenario.** Draco requests deletion of a regional fictional rule group assumed no longer referenced using a long-term IAM user access key. The event does not establish its contents or the time web filtering changed. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:08:42Z",
  "eventSource": "wafv2.amazonaws.com",
  "eventName": "DeleteRuleGroup",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/wafv2.delete-rule-group",
  "requestParameters": {
    "name": "billywig-public-ingress-rg",
    "scope": "REGIONAL",
    "id": "60000000-0000-4000-8000-000011111100",
    "lockToken": "a1b2c3d4-5678-90ab-cdef-1234567890ab"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011111010",
  "eventID": "90000000-0000-4000-8000-000011111011",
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

- [DeleteRuleGroup API](https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteRuleGroup.html)
- [Deleting referenced rule groups](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-group-deleting.html)
- [WAFv2 CloudTrail logging](https://docs.aws.amazon.com/waf/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
