---
title: DeleteFlowLogs
description: Deletes selected VPC Flow Log configurations without deleting their previously delivered log data.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Documentation reviewed: September 29, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

`DeleteFlowLogs` requests deletion of one or more flow-log configurations. Inspect the response's unsuccessful items: a request can include flow logs that could not be deleted. A dry-run permission check is not a deletion. [AWS API reference](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html).

### Security Context

Unexpected removal can reduce network evidence for the resources covered by those configurations. Recover the resource scope and destination for each flow-log ID before judging the impact.

**Legitimate uses:** retiring a resource or replacing a flow log to change its configuration or record format. Look for the approved replacement and compare its coverage. [Flow-log limitations](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html).

**Mapping rationale:** malicious removal of network-log collection fits [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/). Deletion alone does not show that subsequent network activity was malicious.

### Log Source

Search CloudTrail management events for `eventSource: ec2.amazonaws.com` and `eventName: DeleteFlowLogs`. The CloudTrail API record and the traffic records produced by VPC Flow Logs are different evidence sources; retain write management events to investigate the configuration change.

**Collection boundary:** deletion does not remove existing destination data or the destination resource, and collection can take several minutes to stop. [Deletion behavior](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-flow-logs.html).

VPC Flow Logs already exclude traffic to and from the instance metadata address `169.254.169.254`. Do not claim that deleting a flow log newly hides metadata requests, or that it removes every possible network evidence source. [Traffic exclusions](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html).

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters` | Extract every requested flow-log ID; verify the nesting in your collected records rather than assuming one universal serialization. |
| `responseElements` | Inspect unsuccessful items and reconcile the outcome for each requested ID. |
| `errorCode` and `errorMessage` | Separate denied requests and dry-run results from actual deletion. |
| `userIdentity.arn` and `userIdentity.sessionContext` | Identify the actor and any role session. |
| `eventTime`, `awsRegion`, and `recipientAccountId` | Establish where and when to recover configuration and traffic evidence. |

### What to Investigate

1. Resolve the flow-log IDs to their VPC, subnet, or network-interface scope using prior inventory or deployment records. The deletion request alone does not identify all affected traffic.
2. Check each result and the current inventory. Compare any replacement configuration's resource scope, traffic selection, format, and destination.
3. Preserve existing destination records and determine when delivery actually stopped. Check overlapping flow-log configurations and independent network telemetry before estimating a gap.
4. Trace the caller and correlate other visibility changes, such as [StopLogging](/events/aws-stoplogging/) or [UpdateTrail](/events/aws-updatetrail/). Investigate relevant resource activity during the gap without claiming absent telemetry proves no activity occurred.

### Sample Event

**Synthetic scenario — removed network collection.** Draco requests deletion of `fl-0123456789abcdef0`. The resource scope and destination must be resolved separately. This example retains an illustrative EC2 Query-style request/response wrapper; exact CloudTrail nesting and the representation of an empty unsuccessful result require validation against a captured event.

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
        "creationDate": "2026-04-15T19:02:11Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:09:51Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteFlowLogs",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/1.18.147 Python/3.7.10 Linux/5.4.0-1045-aws botocore/1.18.6",
  "requestParameters": {
    "DeleteFlowLogsRequest": {
      "FlowLogId": {
        "tag": 1,
        "content": "fl-0123456789abcdef0"
      }
    }
  },
  "responseElements": {
    "DeleteFlowLogsResponse": {
      "xmlns": "http://ec2.amazonaws.com/doc/2016-11-15/",
      "unsuccessful": ""
    }
  },
  "requestID": "90000000-0000-4000-8000-000011100010",
  "eventID": "90000000-0000-4000-8000-000011100011",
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

- [DeleteFlowLogs API and partial failures](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html)
- [Deleting flow logs and retained destination data](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-flow-logs.html)
- [Flow-log limitations and traffic exclusions](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)
