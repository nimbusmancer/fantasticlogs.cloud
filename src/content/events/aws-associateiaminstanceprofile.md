---
title: AssociateIamInstanceProfile
description: "Associates an instance profile with a running or stopped EC2 instance."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; EC2 request/response wrapper nesting awaits lab capture."
---

### Event

Associates an IAM instance profile with a running or stopped EC2 instance that does not currently have one. An instance can hold only one profile; replacing an existing association uses `ReplaceIamInstanceProfileAssociation`. The profile wraps an IAM role, and `iam:PassRole` authorization applies to that role ARN rather than the instance profile ARN.

### Security Context

An attacker with code execution or shell access on an EC2 instance can exploit an unauthorized profile association (`iam:PassRole`) to retrieve temporary IAM role credentials from the Instance Metadata Service (IMDS) (`T1548.005` — Temporary Elevated Cloud Access, matching Azure `userAssignedIdentities/assign/action` and GCP `compute.instances.setServiceAccount`). Approved application deployments use this API routinely. Effective permissions, EC2 trust policy, IMDS access, and actual credential use must be verified separately; a profile name does not prove administrator access.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: AssociateIamInstanceProfile`. Check `errorCode` and `errorMessage` before treating an attempt as successful; `responseElements: null` alone does not indicate failure. Verify exact EC2 `requestParameters`/`responseElements` wrapper nesting (for example, `AssociateIamInstanceProfileRequest` vs. unwrapped fields) against a captured log in your environment.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential/session context; compare against approved deployment tooling. |
| `requestParameters.instanceId`, `requestParameters.iamInstanceProfile` | Target EC2 instance and requested profile ARN/name (check whether wrapped under `AssociateIamInstanceProfileRequest` in captured logs). |
| `responseElements.iamInstanceProfileAssociation` | Association ID (`iip-assoc-*`), instance, profile ID/ARN, and lifecycle `state` (`associating` is not final completion). |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from accepted association requests. |

### What to Investigate

1. Confirm the outcome and match the caller, target instance, and timing to an approved workflow. Review failed attempts separately.
2. Resolve the target instance and compare the attached role's trust policy and effective permissions against the approved workload definition.
3. Confirm the association reached `associated` state. Check IMDS configuration (IMDSv2 hop limit / enabled state) and host access separately; this API record does not prove credential retrieval.
4. Correlate [AddRoleToInstanceProfile](/events/aws-addroletoinstanceprofile/), [ReplaceIamInstanceProfileAssociation](/events/aws-replaceiaminstanceprofileassociation/), and subsequent CloudTrail activity attributed to the instance role (`AssumedRole` session named after the instance ID).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) requests associating `GraphornAdminInstanceProfile` with `i-0123456789abcdef0`. The illustrative response shows `state: "associating"`; neither host access nor retrieval of elevated credentials is shown. Exact EC2 CloudTrail wrapper nesting (`AssociateIamInstanceProfileRequest` / `AssociateIamInstanceProfileResponse`) remains unverified against a lab capture.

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
  "eventTime": "2026-04-15T20:27:09Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "AssociateIamInstanceProfile",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.associate-iam-instance-profile",
  "requestParameters": {
    "iamInstanceProfile": {
      "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile"
    },
    "instanceId": "i-0123456789abcdef0"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000001101100",
    "iamInstanceProfileAssociation": {
      "associationId": "iip-assoc-0666666666666666f",
      "instanceId": "i-0123456789abcdef0",
      "iamInstanceProfile": {
        "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile",
        "id": "AIPAGRAPHORNADMINPR23"
      },
      "state": "associating"
    }
  },
  "requestID": "90000000-0000-4000-8000-000001101100",
  "eventID": "90000000-0000-4000-8000-000001101101",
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

- [Operation documentation](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateIamInstanceProfile.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [IAM PassRole guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [IAM roles for Amazon EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
