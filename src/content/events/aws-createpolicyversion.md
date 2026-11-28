---
title: CreatePolicyVersion
description: "Creates a customer-managed policy version, optionally making it the operative version."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a new version of an existing customer-managed IAM policy. Setting `setAsDefault: true` makes the new document immediately operative for every attached user, group, role, or permissions boundary using that policy; a nondefault version does not replace the operative document. A managed policy holds at most five versions.

### Security Context

An unauthorized default-version change can silently escalate permissions for every identity attached to that managed policy—or relax a permissions boundary—without triggering any `Attach*Policy` event (`T1098.003`). Approved policy deployments use the same API routinely.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreatePolicyVersion`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Check `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; compare with approved IaC or IAM administrators. |
| `requestParameters.policyArn` | Managed policy being versioned; enumerate all attached users, roles, groups, and boundary consumers. |
| `requestParameters.policyDocument`, `requestParameters.setAsDefault` | Submitted policy statements and whether the new version became immediately active. |
| `responseElements.policyVersion` | Returned `versionId` and `isDefaultVersion` confirmation. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts (e.g., 5-version limit) from completed changes. |

### What to Investigate

1. Confirm the request outcome, calling identity, and approved change. Review failed attempts separately.
2. Diff `requestParameters.policyDocument` against the previously default version (`GetPolicyVersion`). Check Allow, Deny, conditions, and resources.
3. Confirm `setAsDefault` and correlate subsequent [SetDefaultPolicyVersion](/events/aws-setdefaultpolicyversion/) calls.
4. Enumerate all users, groups, roles, and boundary consumers attached to `requestParameters.policyArn` (`ListEntitiesForPolicy`) and trace subsequent privileged API calls.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates version `v2` of `OccamyPipelineLeastPrivilege` with a wildcard Allow and `setAsDefault: true`. The previous version and attached consumers are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T00:24:51Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreatePolicyVersion",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-policy-version",
  "requestParameters": {
    "policyArn": "arn:aws:iam::555123456789:policy/OccamyPipelineLeastPrivilege",
    "policyDocument": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}",
    "setAsDefault": true
  },
  "responseElements": {
    "policyVersion": {
      "versionId": "v2",
      "isDefaultVersion": true,
      "createDate": "Apr 16, 2026, 12:24:51 AM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010011000",
  "eventID": "90000000-0000-4000-8000-000010011001",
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

- [CreatePolicyVersion API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicyVersion.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Managed policy versioning](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
