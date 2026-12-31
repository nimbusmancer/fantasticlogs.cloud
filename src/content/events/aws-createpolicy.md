---
title: CreatePolicy
description: "Creates a customer-managed IAM policy with an initial default version."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a customer-managed IAM permissions policy and its initial default version (`v1`). Creating the policy does not attach it to any identity or assign it as a permissions boundary.

### Security Context

Creating a broadly permissive policy can stage unauthorized privilege expansion (`T1098.003`), though creation alone grants no permissions until attached. Normal infrastructure provisioning creates customer-managed policies routinely.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreatePolicy`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Check `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; compare with approved IaC or IAM administrators. |
| `requestParameters.policyName`, `requestParameters.path` | New policy name and optional path (defaults to `/`); correlate later attachments via the returned ARN. |
| `requestParameters.policyDocument` | Submitted JSON policy statements (check wildcard Actions/Resources, Conditions, and Denies). |
| `responseElements.policy.arn`, `responseElements.policy.policyId`, `responseElements.policy.defaultVersionId` | Returned ARN, `ANPA*` policy ID, and initial version (`v1`). |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from completed policy creation. |

### What to Investigate

1. Confirm the request outcome, calling identity, and approved change. Review failed attempts separately.
2. Parse `requestParameters.policyDocument` and compare it against approved infrastructure definitions.
3. Correlate [AttachUserPolicy](/events/aws-attachuserpolicy/), [AttachRolePolicy](/events/aws-attachrolepolicy/), [AttachGroupPolicy](/events/aws-attachgrouppolicy/), and boundary assignments using `responseElements.policy.arn`.
4. Determine effective resulting permissions across boundaries, SCPs, and explicit denies once attached.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates `OccamyPipelineDebugAccess` with a wildcard Allow (`Action: "*"`, `Resource: "*"`). Optional `requestParameters.path` is omitted from this synthetic request (defaulting to `responseElements.policy.path: "/"`), and `attachmentCount` is `0`; any later attachment or privileged use requires separate evidence. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T00:11:32Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreatePolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-policy",
  "requestParameters": {
    "policyName": "OccamyPipelineDebugAccess",
    "policyDocument": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  },
  "responseElements": {
    "policy": {
      "policyName": "OccamyPipelineDebugAccess",
      "policyId": "ANPA0CCAMYDEBUG666660",
      "arn": "arn:aws:iam::555123456789:policy/OccamyPipelineDebugAccess",
      "path": "/",
      "defaultVersionId": "v1",
      "attachmentCount": 0,
      "permissionsBoundaryUsageCount": 0,
      "isAttachable": true,
      "createDate": "Apr 16, 2026, 12:11:32 AM",
      "updateDate": "Apr 16, 2026, 12:11:32 AM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010010110",
  "eventID": "90000000-0000-4000-8000-000010010111",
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

- [CreatePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicy.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Managed policy versioning](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
