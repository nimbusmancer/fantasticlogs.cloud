---
title: AddRoleToInstanceProfile
description: "Adds one IAM role to an existing instance profile."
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

Adds an IAM role to an existing instance profile. An instance profile can contain at most one role; replacing an existing role requires calling `RemoveRoleFromInstanceProfile` first. This API does not itself attach the profile to an EC2 instance. The caller requires `iam:PassRole` on the target role, and changes propagate asynchronously.

### Security Context

Unauthorized role assignment can expand the IAM permissions reachable from EC2 workloads using that instance profile (`T1098.003`). Approved infrastructure provisioning uses the same API routinely. The event alone does not prove credential retrieval via IMDS, an active host association, or administrator privileges.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: AddRoleToInstanceProfile`. IAM is a global service logged in `us-east-1`; ensure global-service events are enabled in your trail. Check `errorCode` and `errorMessage` before treating an attempt as successful (`responseElements: null` is normal on success).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; compare against approved provisioning workflows. |
| `requestParameters.instanceProfileName` | Profile being modified; identify all EC2 instances currently using it. |
| `requestParameters.roleName` | Role being added; inspect its trust policy and effective permissions. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; client-supplied user agents are not proof of tooling or intent. |
| `errorCode`, `errorMessage` | Distinguish denied attempts from completed profile changes. |

### What to Investigate

1. Confirm the outcome and match the caller, target profile, and timing to an approved change. Review failed attempts separately.
2. Recover prior profile contents and check for a preceding `RemoveRoleFromInstanceProfile` call; adding a role is not an atomic swap.
3. Resolve all EC2 instances referencing the profile, plus the role's EC2 trust policy, permissions, permissions boundaries, and SCPs.
4. Correlate [AssociateIamInstanceProfile](/events/aws-associateiaminstanceprofile/), [ReplaceIamInstanceProfileAssociation](/events/aws-replaceiaminstanceprofileassociation/), and downstream role-session activity; a profile change alone does not prove host compromise.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) adds `GraphornAdminRole` to `OccamyPipelineInstanceProfile`. The record does not show any prior role, consuming EC2 instances, or the role's actual permissions. Exact CloudTrail field presence has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:55:46Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AddRoleToInstanceProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.add-role-to-instance-profile",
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
- [IAM PassRole guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [IAM roles for Amazon EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
