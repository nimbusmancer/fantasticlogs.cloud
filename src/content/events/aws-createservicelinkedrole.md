---
title: CreateServiceLinkedRole
description: "Creates an IAM role linked to a specific AWS service."
tactics:
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates an IAM service-linked role with AWS-defined trust and managed permissions. The linked service controls its policies and deletion prerequisites; the caller cannot customize the trust policy or directly assume the role.

### Security Context

Service-linked role creation is routine when onboarding AWS services. Although service-linked roles are exempt from AWS Organizations SCPs, that exemption applies only to actions performed by the linked service—not arbitrary caller actions. `T1098.003` applies only where an unauthorized service-onboarding workflow is leveraged for broader access.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateServiceLinkedRole`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Inspect `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Actual logged caller (`IAMUser`, `AssumedRole`, or delegated `AWSService`). |
| `requestParameters.aWSServiceName` | Linked AWS service principal (AWS IAM CloudTrail uses `aWSServiceName` casing). |
| `responseElements.role.arn`, `responseElements.role.path` | Created service-linked role ARN under `/aws-service-role/<service>/`. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts (or already-existing role) from created roles. |

### What to Investigate

1. Confirm the outcome and match the caller, target service, and timing to an approved service enablement.
2. Inspect the linked service's documented role permissions and verify whether onboarding that service was authorized in the account.
3. Correlate adjacent service-enablement events in the same time window.

### Sample Event

**Synthetic scenario.** An IAM user (`hermione`), authenticated via an MFA-verified temporary IAM user session (`ASIA` key with `sessionContext`), directly creates `AWSServiceRoleForAmazonGuardDuty`. Exact CloudTrail field presence has not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "ASIAHERMIONEEXAMPL23",
    "userName": "hermione",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T13:42:11Z",
        "mfaAuthenticated": "true"
      }
    }
  },
  "eventTime": "2026-04-15T14:22:46Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateServiceLinkedRole",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-service-linked-role",
  "requestParameters": {
    "aWSServiceName": "guardduty.amazonaws.com",
    "description": "Service-linked role for GuardDuty"
  },
  "responseElements": {
    "role": {
      "path": "/aws-service-role/guardduty.amazonaws.com/",
      "roleName": "AWSServiceRoleForAmazonGuardDuty",
      "roleId": "AROAGUARDDUTYSLR00001",
      "arn": "arn:aws:iam::555123456789:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty",
      "createDate": "Apr 15, 2026, 2:22:46 PM",
      "assumeRolePolicyDocument": "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22guardduty.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010011110",
  "eventID": "90000000-0000-4000-8000-000010011111",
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

- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceLinkedRole.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html)
- [Related AWS guidance](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
