---
title: PutInlinePolicyToPermissionSet
description: "Embeds or replaces a custom inline IAM policy on an IAM Identity Center permission set."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM Identity Center
tags: ["AWS", "IAM Identity Center", "SSO"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact sso.amazonaws.com field casing requires lab capture."
---

### Event

Attaches or replaces the custom JSON inline policy document (up to 32,768 characters) on an AWS IAM Identity Center permission set (`permissionSetArn`). If the permission set is already assigned to AWS accounts, updating the inline policy requires a subsequent `ProvisionPermissionSet` call before the updated permissions propagate to the `AWSReservedSSO_*` IAM roles in assigned member accounts.

### Security Context

Adding a permissive inline policy (such as `Action: "*"` / `Resource: "*"`) to a low-privilege permission set — such as `ReadOnly` or `Developer` — silently escalates every SSO user assigned to that permission set across every linked AWS account once provisioned (T1098.003 — Additional Cloud Roles). Platform engineering teams legitimately update custom permission sets via Terraform or console workflows, so diff the embedded JSON document against approved change records.

### Log Source

AWS CloudTrail management event with `eventSource: sso.amazonaws.com` and `eventName: PutInlinePolicyToPermissionSet`, logged in the **management or delegated administrator account** in the **home Region of the IAM Identity Center instance**. Inspect `requestParameters.inlinePolicy`, `errorCode`, and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceArn`, `requestParameters.permissionSetArn` | Target IAM Identity Center instance and permission set whose privileges changed. |
| `requestParameters.inlinePolicy` | Full replacement JSON policy document; parse and diff against the prior inline policy. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution in the management or delegated-admin account. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Identity Center home Region, admin account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ValidationException` or `AccessDeniedException` from applied policy updates. |

### What to Investigate

1. Parse `requestParameters.inlinePolicy` and compare with the prior inline policy and change tickets.
2. List all AWS accounts and principals currently using `requestParameters.permissionSetArn` (`ListAccountsForProvisionedPermissionSet` / `ListAccountAssignments`).
3. Search immediately after `eventTime` for `ProvisionPermissionSet` in the admin account and corresponding `PutRolePolicy` calls by `AWSServiceRoleForSSO` in member accounts.
4. Correlate [AttachManagedPolicyToPermissionSet](/events/aws-attachmanagedpolicytopermissionset/) and [CreateAccountAssignment](/events/aws-createaccountassignment/) calls by the same caller.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` embeds a wildcard inline `Allow` policy into an existing IAM Identity Center permission set. The change does not take effect in member accounts until `ProvisionPermissionSet` completes. Exact `sso.amazonaws.com` parameter casing remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-sso-admin",
    "arn": "arn:aws:sts::555700070007:assumed-role/OrgAccessRole/draco-sso-admin",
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
  "eventTime": "2026-04-15T19:51:09Z",
  "eventSource": "sso.amazonaws.com",
  "eventName": "PutInlinePolicyToPermissionSet",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sso-admin.put-inline-policy-to-permission-set",
  "requestParameters": {
    "instanceArn": "arn:aws:sso:::instance/ssoins-72230123456789ab",
    "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-72230123456789ab/ps-0123456789abcdef",
    "inlinePolicy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000210",
  "eventID": "90000000-0000-4000-8000-000200000211",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555700070007",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sso.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [PutInlinePolicyToPermissionSet API](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PutInlinePolicyToPermissionSet.html)
- [Logging IAM Identity Center API calls with CloudTrail](https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
