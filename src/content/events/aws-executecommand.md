---
title: ExecuteCommand
description: "Executes an interactive command inside a running Amazon ECS container via ECS Exec (SSM)."
tactics:
  - execution
techniques:
  - T1609
csp: AWS
service: AWS - ECS
tags: ["AWS", "ECS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; responseElements.session redaction requires lab capture."
---

### Event

Runs an interactive command (commonly `/bin/sh` or `/bin/bash`) inside a running Amazon ECS task container on EC2 or AWS Fargate using ECS Exec (backed by AWS Systems Manager Session Manager). Requires `enableExecuteCommand: true` on the task/service, SSM agent prerequisites inside the task, and `ecs:ExecuteCommand` authorization.

### Security Context

ECS Exec lets an adversary with `ecs:ExecuteCommand` jump straight into running production containers without SSH or inbound network exposure — accessing application memory, environment secrets, and the task's IAM role credentials via `169.254.170.2` (`T1609` — Container Administration Command, matching AKS and GKE `pods/exec`). Developers also use ECS Exec for debugging in non-production clusters, so alert tightly on production ECS clusters and unexpected callers.

### Log Source

AWS CloudTrail management event with `eventSource: ecs.amazonaws.com` and `eventName: ExecuteCommand`. CloudTrail logs the initial `requestParameters.command` (for example, `/bin/sh`), but interactive commands typed inside the shell are **not** captured in CloudTrail — they require ECS Exec session logging to CloudWatch Logs or S3 configured on the cluster. Check `errorCode`, `errorMessage`, and `responseElements.session.sessionId`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.cluster`, `requestParameters.task`, `requestParameters.container` | Target ECS cluster, running task ID/ARN, and container name. |
| `requestParameters.command`, `requestParameters.interactive` | Initial command launched (for example, `/bin/sh`); interactive keystrokes require cluster session logging. |
| `responseElements.session.sessionId` | Underlying SSM session ID for correlating CloudWatch/S3 ECS Exec transcripts and `ssm:StartSession`. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish break-glass SREs from unauthorized users or compromised pipelines. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, ECS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `InvalidParameterException` (ECS Exec disabled) or `AccessDeniedException` from active shells. |

### What to Investigate

1. Confirm approval and verify whether `ExecuteCommand` is normally permitted on `requestParameters.cluster`.
2. Correlate `responseElements.session.sessionId` with the cluster's configured CloudWatch Logs or S3 ECS Exec audit logs (if enabled) to inspect interactive commands run inside the container.
3. Resolve the target task's IAM role (`taskRoleArn`)—note that `DescribeTasks` (`Task`) does not include a top-level `taskRoleArn` field (only `taskDefinitionArn`, plus `overrides.taskRoleArn` if overridden at `RunTask`) and retains stopped tasks for only about one hour, so inspect `DescribeTaskDefinition` for `taskDefinitionArn` (or the originating `RunTask` CloudTrail event) and search CloudTrail for anomalous API calls by that task role (especially from external IPs indicating container-credential exfiltration).
4. Correlate nearby [RunTask](/events/aws-runtask/), [RegisterTaskDefinition](/events/aws-registertaskdefinition/), and `UpdateService` (`enableExecuteCommand: true`) events.

### Sample Event

**Synthetic scenario.** Draco opens an interactive `/bin/sh` shell into container `payments-api` on cluster `prod-ecs-cluster` using a long-term IAM user access key. Sensitive `tokenValue` is redacted (exact ECS `responseElements.session` redaction markers remain unverified against a captured event).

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
  "eventTime": "2026-04-15T20:28:15Z",
  "eventSource": "ecs.amazonaws.com",
  "eventName": "ExecuteCommand",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ecs.execute-command",
  "requestParameters": {
    "cluster": "prod-ecs-cluster",
    "task": "arn:aws:ecs:us-east-1:555123456789:task/prod-ecs-cluster/a1b2c3d4e5f647890123456789abcdef",
    "container": "payments-api",
    "command": "/bin/sh",
    "interactive": true
  },
  "responseElements": {
    "clusterArn": "arn:aws:ecs:us-east-1:555123456789:cluster/prod-ecs-cluster",
    "containerArn": "arn:aws:ecs:us-east-1:555123456789:container/prod-ecs-cluster/a1b2c3d4e5f647890123456789abcdef/11223344-5566-7788-99aa-bbccddeeff00",
    "containerName": "payments-api",
    "interactive": true,
    "taskArn": "arn:aws:ecs:us-east-1:555123456789:task/prod-ecs-cluster/a1b2c3d4e5f647890123456789abcdef",
    "session": {
      "sessionId": "ecs-execute-command-0123456789abcdef0",
      "streamUrl": "wss://ssmmessages.us-east-1.amazonaws.com/v1/data-channel/ecs-execute-command-0123456789abcdef0?role=publish_subscribe",
      "tokenValue": "Value hidden due to security reasons."
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000140",
  "eventID": "90000000-0000-4000-8000-000200000141",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ecs.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ExecuteCommand API](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ExecuteCommand.html)
- [Using Amazon ECS Exec for debugging](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-exec.html)
- [ECS CloudTrail logging](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
