---
title: CreateRole
description: "Creates an IAM role with a trust policy and optional role settings."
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

Creates an IAM role and its trust policy (`assumeRolePolicyDocument`). Permissions policies are attached separately; an optional permissions boundary limits grants rather than conferring permissions. `maxSessionDuration` sets a session ceiling (up to 43,200 seconds / 12 hours).

### Security Context

Unauthorized role creation trusting an external AWS account or federated provider can establish persistent cross-account backdoor access (`T1098.003`). Approved workload and cross-account roles are routine. An account principal such as `arn:aws:iam::555666661337:root` delegates trust to that entire external account (not only its root user); callers there still need `sts:AssumeRole` permission and must satisfy trust conditions.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateRole`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Note that `requestParameters.assumeRolePolicyDocument` is typically JSON-escaped while `responseElements.role.assumeRolePolicyDocument` is URL-encoded. Check `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; compare with approved provisioning automation. |
| `requestParameters.roleName`, `requestParameters.assumeRolePolicyDocument` | New role name and trust principals, actions, and `Condition` blocks (watch for external accounts without `ExternalId`). |
| `requestParameters.permissionsBoundary`, `requestParameters.maxSessionDuration` | Optional boundary ceiling and maximum session length. |
| `responseElements.role.arn`, `responseElements.role.roleId` | Returned role ARN and stable `AROA*` ID for correlation. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from created roles. |

### What to Investigate

1. Confirm the request outcome, calling identity, and approved change. Review failed attempts separately.
2. Inspect every trust principal and condition against known partner/organization accounts.
3. Correlate [AttachRolePolicy](/events/aws-attachrolepolicy/) and [PutRolePolicy](/events/aws-putrolepolicy/) to establish what permissions the role actually gained.
4. Search for subsequent [AssumeRole](/events/aws-assumerole/) events targeting `responseElements.role.arn` and trace resulting role-session activity.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates `IncidentResponseSupport` trusting external account `555666661337` with a 12-hour maximum session duration; optional `requestParameters.permissionsBoundary` is omitted because no permissions boundary was supplied in this request. Attached permissions and any subsequent `AssumeRole` call require separate evidence. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T00:38:14Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateRole",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-role",
  "requestParameters": {
    "roleName": "IncidentResponseSupport",
    "description": "Cross-account incident response support role.",
    "assumeRolePolicyDocument": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::555666661337:root\"},\"Action\":\"sts:AssumeRole\"}]}",
    "maxSessionDuration": 43200
  },
  "responseElements": {
    "role": {
      "path": "/",
      "roleName": "IncidentResponseSupport",
      "roleId": "AROA0666BACKDOORROL23",
      "arn": "arn:aws:iam::555123456789:role/IncidentResponseSupport",
      "createDate": "Apr 16, 2026, 12:38:14 AM",
      "assumeRolePolicyDocument": "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22AWS%22%3A%22arn%3Aaws%3Aiam%3A%3A555666661337%3Aroot%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010011010",
  "eventID": "90000000-0000-4000-8000-000010011011",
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

- [CreateRole API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Account principals and trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
