---
title: AddRoleToInstanceProfile
description: "Adds one IAM role to an existing instance profile."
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

Adds a role to an instance profile. A profile holds only one role; replacing that role requires removing the existing role first. This API does not itself associate the profile with an EC2 instance. The caller needs iam:PassRole on the role, and changes are subject to propagation delay.

### Security Context

Unauthorized role assignment can expand the access available to workloads using a profile. Approved provisioning is routine. T1098 is contextual to permission manipulation; the event does not prove credential use, an invisible runtime change, or administrator access.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: AddRoleToInstanceProfile`. Check errorCode and errorMessage before treating an attempt as successful; responseElements: null alone does not indicate failure. Include IAM global-service events in collection.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceProfileName` | Profile being modified; find all consuming instances. |
| `requestParameters.roleName` | Role being added; inspect trust and permissions. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |

### What to Investigate

1. Confirm the outcome and match the caller, target, and timing to an approved workflow. Review failed attempts separately.
2. Recover prior profile contents and any RemoveRoleFromInstanceProfile operation. Do not interpret an add as an atomic swap.
3. Resolve consuming instances, role trust for EC2, permissions, boundaries, and other applicable controls. Verify propagation and workload impact.
4. Correlate [AssociateIamInstanceProfile](/events/aws-associateiaminstanceprofile/) and downstream role-session activity; a profile change alone does not prove host compromise.

### Sample Event

**Synthetic scenario.** Draco adds GraphornAdminRole to OccamyPipelineInstanceProfile. The record does not show a prior role, a consuming instance, or the role’s actual permissions.

Exact CloudTrail nesting, field presence, redaction, and timestamp formatting remain unverified against captured logs. Credential/token placeholders and metadata placeholders are illustrative, not usable credentials or complete provider metadata.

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
  "eventTime": "2026-04-15T19:55:46Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AddRoleToInstanceProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "instanceProfileName": "OccamyPipelineInstanceProfile",
    "roleName": "GraphornAdminRole"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000001100110",
  "eventID": "90000000-0000-4000-8000-000001100111",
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

- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AddRoleToInstanceProfile.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
