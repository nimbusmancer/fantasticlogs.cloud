---
title: ReplaceIamInstanceProfileAssociation
description: "Replaces the instance profile associated with a running EC2 instance."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Replaces the IAM instance profile on a running EC2 instance without first disassociating the old profile. The request identifies the existing association (`associationId`), which must be resolved to an instance. The profile contains an IAM role, which is distinct from the profile itself; `iam:PassRole` authorization applies to that role ARN, not the instance-profile ARN.

### Security Context

An attacker with workload access can exploit an unauthorized role swap (`iam:PassRole`) to obtain higher-privileged temporary credentials via IMDS (`T1548.005` — Temporary Elevated Cloud Access, matching AWS `AssociateIamInstanceProfile`, Azure `userAssignedIdentities/assign/action`, and GCP `compute.instances.setServiceAccount`). Approved application role updates also use this API. Effective permissions, EC2 trust, metadata access, and actual credential use must be established; a profile name alone does not prove administrator access.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ReplaceIamInstanceProfileAssociation`. Check `errorCode` and `errorMessage` before treating an attempt as successful; `state: associating` indicates acceptance rather than completed propagation. Like `AssociateIamInstanceProfile`, CloudTrail wraps this EC2 Query API payload under `requestParameters.ReplaceIamInstanceProfileAssociationRequest` (PascalCase child keys `AssociationId` and `IamInstanceProfile.Arn` or `.Name`) and `responseElements.ReplaceIamInstanceProfileAssociationResponse` (`xmlns`, `requestId`, and `iamInstanceProfileAssociation`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.ReplaceIamInstanceProfileAssociationRequest.AssociationId`, `requestParameters.ReplaceIamInstanceProfileAssociationRequest.IamInstanceProfile` | Existing association ID (`iip-assoc-*`) and requested replacement instance profile `Arn` or `Name` (under the EC2 Query XML wrapper with PascalCase keys). |
| `responseElements.ReplaceIamInstanceProfileAssociationResponse.iamInstanceProfileAssociation` | New `associationId`, resolved `instanceId`, profile ARN/ID, and `state` (`associating`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `UnauthorizedOperation` or `iam:PassRole` denials from accepted swaps. |

### What to Investigate

1. Confirm the outcome and match the caller, target instance, and timing to an approved workflow. Review failed attempts separately.
2. Resolve the instance and previous profile, and compare the new role's trust and effective permissions with the approved workload definition.
3. Confirm the association reaches `associated`. Check IMDS configuration and host access separately; the API event does not show credential retrieval.
4. Correlate [AssociateIamInstanceProfile](/events/aws-associateiaminstanceprofile/), [AddRoleToInstanceProfile](/events/aws-addroletoinstanceprofile/), inline `iam:PassRole` policy scope ([PassRole](/events/aws-passrole/)), and subsequent `AssumedRole` activity by the new role (with the `instanceId` as the session-name suffix in `userIdentity.arn`).

### Sample Event

**Synthetic scenario.** Draco replaces an existing instance profile association with `GraphornAdminRole` using a long-term IAM user access key. The illustrative response is still `associating`; neither shell access nor use of elevated credentials is shown. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:48:33Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ReplaceIamInstanceProfileAssociation",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.replace-iam-instance-profile-association",
  "requestParameters": {
    "ReplaceIamInstanceProfileAssociationRequest": {
      "AssociationId": "iip-assoc-0123456789abcdef0",
      "IamInstanceProfile": {
        "Arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminRole"
      }
    }
  },
  "responseElements": {
    "ReplaceIamInstanceProfileAssociationResponse": {
      "xmlns": "http://ec2.amazonaws.com/doc/2016-11-15/",
      "requestId": "90000000-0000-4000-8000-000110011110",
      "iamInstanceProfileAssociation": {
        "associationId": "iip-assoc-0fedcba9876543210",
        "instanceId": "i-0123456789abcdef0",
        "iamInstanceProfile": {
          "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminRole",
          "id": "AIPAGRAPH0RN1NSTPR0F1"
        },
        "state": "associating",
        "timestamp": "2026-04-15T19:48:33Z"
      }
    }
  },
  "requestID": "90000000-0000-4000-8000-000110011110",
  "eventID": "90000000-0000-4000-8000-000110011111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ReplaceIamInstanceProfileAssociation API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ReplaceIamInstanceProfileAssociation.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [Granting permissions to pass a role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [IAM roles for Amazon EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
