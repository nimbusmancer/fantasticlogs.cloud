---
title: CreateStack
description: "Requests provisioning of a CloudFormation stack from a template."
tactics:
  - execution
  - privilege-escalation
techniques:
  - T1072
  - T1548.005
csp: AWS
service: AWS - CloudFormation
tags: ["AWS", "CloudFormation"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; not lab-captured."
---

### Event

Starts asynchronous provisioning of an AWS CloudFormation stack from a template (`templateURL` or inline `templateBody`). `CAPABILITY_NAMED_IAM` acknowledges creation of named IAM resources rather than granting permissions. When `roleARN` is supplied (`iam:PassRole`), CloudFormation executes under that service role; otherwise it acts using the caller's credentials. A returned `stackId` indicates creation started, not `CREATE_COMPLETE`.

### Security Context

Unauthorized CloudFormation deployment can abuse infrastructure-as-code orchestration (`T1072`) to deploy backdoors, IAM roles, or compute workloads, and passing a higher-privileged CloudFormation service role via `roleARN` (`iam:PassRole`) enables privilege escalation (`T1548.005`). Legitimate CI/CD deployments generate the same event routinely; inspect the actual template and passed role before drawing conclusions.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: cloudformation.amazonaws.com` and `eventName: CreateStack`. Large `templateBody` payloads may be omitted or truncated in CloudTrail (`templateURL` points to an S3 object that should be preserved separately). Inspect `errorCode`/`errorMessage` and downstream resource-creation events invoked by CloudFormation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.stackName`, `requestParameters.templateURL`, `requestParameters.templateBody` | Stack name and template location or inline body. |
| `requestParameters.roleARN`, `requestParameters.capabilities`, `requestParameters.onFailure` | Passed CloudFormation service role, IAM capability flags, and failure handling (`DO_NOTHING` retains partial resources). |
| `responseElements.stackId` | Stack ARN for correlating `DescribeStackEvents` and `GetTemplate`. |
| `userIdentity`, `eventTime`, `awsRegion`, `eventID`, `requestID` | Caller/credential context, timeline, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from started stack deployments. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, stack name, and timing with approved IaC pipelines.
2. Retrieve the template via `GetTemplate` (or S3 object version at `templateURL`) and review all declared resources, especially IAM roles/policies and Lambda/EC2 resources.
3. Inspect `requestParameters.roleARN` (see [PassRole](/events/aws-passrole/)) and trace child CloudTrail events made by `cloudformation.amazonaws.com` (`invokedBy`).
4. Verify final stack status (`CREATE_COMPLETE` vs. `CREATE_FAILED` with `DO_NOTHING` leaving orphaned resources).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) calls `CreateStack` referencing an external S3 template with `CAPABILITY_NAMED_IAM` and `onFailure: "DO_NOTHING"`. Template contents and final provisioning status are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T01:18:42Z",
  "eventSource": "cloudformation.amazonaws.com",
  "eventName": "CreateStack",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudformation.create-stack",
  "requestParameters": {
    "stackName": "OccamyMonitoringEnhancement",
    "templateURL": "https://s3.amazonaws.com/draco-exfil-bucket-666/templates/monitoring-666.yaml",
    "capabilities": [
      "CAPABILITY_NAMED_IAM"
    ],
    "onFailure": "DO_NOTHING"
  },
  "responseElements": {
    "stackId": "arn:aws:cloudformation:us-east-1:555123456789:stack/OccamyMonitoringEnhancement/66666666-0000-4000-8000-001010011010"
  },
  "requestID": "90000000-0000-4000-8000-000010100010",
  "eventID": "90000000-0000-4000-8000-000010100011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "cloudformation.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateStack API](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html)
- [Logging AWS CloudFormation API calls with CloudTrail](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
