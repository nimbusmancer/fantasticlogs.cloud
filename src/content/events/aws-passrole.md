---
title: PassRole
description: "An IAM permission checked when a caller assigns a role to an AWS service; not a standalone CloudTrail API event."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Synthetic host-service RunInstances illustration; iam:PassRole has no standalone CloudTrail event."
---

### Event

`iam:PassRole` is an authorization check, not a callable API or standalone CloudTrail event. Investigate the underlying AWS service API that accepts a role or instance profile — such as EC2 `RunInstances`, Lambda `CreateFunction20150331` / `UpdateFunctionConfiguration20150331v2`, CloudFormation `CreateStack`, Glue `CreateDevEndpoint`, or ECS `RegisterTaskDefinition`. Passing a role requires both the service-operation permission and `iam:PassRole` on the target role (plus compatible role trust); `iam:PassRole` alone neither assumes the role nor returns credentials. The passed role must reside in the same account as the receiving service.

### Security Context

Abuse can enable privilege escalation (`T1548.005` — Temporary Elevated Cloud Access, matching GCP `iam.serviceAccounts.actAs` and Azure `userAssignedIdentities/assign/action`) when a caller can attach a more privileged role to an AWS service and control code, commands, or infrastructure executed by that service. Normal deployment uses the same permission. The underlying service event does not establish a universal MFA bypass or direct credential retrieval without corroborating workload activity.

### Log Source

There is **no** `PassRole` CloudTrail event (`eventName: PassRole` does not exist). Hunt on the underlying service management events that consume a role; this illustrative sample shows `eventSource: ec2.amazonaws.com` and `eventName: RunInstances` with `requestParameters.iamInstanceProfile`. Check `errorCode` and `errorMessage` (for example, `UnauthorizedOperation` or `AccessDenied` citing `iam:PassRole`) before treating an attempt as successful.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName`, `eventSource` | Underlying AWS service operation that triggered the `iam:PassRole` check (here `ec2.amazonaws.com` `RunInstances`). |
| `requestParameters.iamInstanceProfile` | Requested instance profile—accepts **either** `arn` or `name` (mutually exclusive in `RunInstances`; SIEM rules must inspect both keys), or `role`/`roleArn` on other services; resolve the contained IAM role ARN. |
| `responseElements.instancesSet` | Created instance identifiers and launch state, not evidence of role credential use. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, service Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Failed `iam:PassRole` checks appear as access denials on the host service API. |

### What to Investigate

1. Confirm the outcome and match the caller, target service, passed role, and timing to an approved deployment workflow. Review denied attempts separately.
2. Inspect the caller's `iam:PassRole` scope, including whether `iam:PassedToService` conditions or resource ARN restrictions limit which roles can be passed.
3. Review the passed role's trust policy and effective permissions, and determine whether the caller can execute code or read IMDS/runtime credentials inside the receiving workload.
4. Correlate downstream role-session actions (`AssumedRole`) and compare [AssociateIamInstanceProfile](/events/aws-associateiaminstanceprofile/), [ReplaceIamInstanceProfileAssociation](/events/aws-replaceiaminstanceprofileassociation/), and [CreateStack](/events/aws-createstack/) records.

### Sample Event

**Synthetic scenario.** Draco launches an EC2 instance with `GraphornAdminInstanceProfile` (specified by `arn`—EC2 `IamInstanceProfileSpecification` rejects supplying both `arn` and `name` simultaneously) using a long-term IAM user access key, which triggers an underlying `iam:PassRole` authorization check by EC2. The response shows a `pending` instance, not SSH access, IMDS retrieval, or demonstrated administrator permissions. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T23:03:11Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "RunInstances",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.run-instances",
  "requestParameters": {
    "instancesSet": {
      "items": [
        {
          "imageId": "ami-0123456789abcdef0",
          "minCount": 1,
          "maxCount": 1
        }
      ]
    },
    "instanceType": "t3.medium",
    "iamInstanceProfile": {
      "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile"
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101011010",
    "instancesSet": {
      "items": [
        {
          "instanceId": "i-0fedcba9876543210",
          "imageId": "ami-0123456789abcdef0",
          "instanceState": {
            "code": 0,
            "name": "pending"
          },
          "instanceType": "t3.medium",
          "iamInstanceProfile": {
            "arn": "arn:aws:iam::555123456789:instance-profile/GraphornAdminInstanceProfile",
            "id": "AIPAGRAPHORNINSTPR023"
          }
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000101011010",
  "eventID": "90000000-0000-4000-8000-000101011011",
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

- [Granting a user permissions to pass a role to an AWS service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [IAM roles for Amazon EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
