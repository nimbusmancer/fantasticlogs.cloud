---
title: RunTask
description: "Starts one or more standalone Amazon ECS tasks from a task definition, with optional command or role overrides."
tactics:
  - execution
  - privilege-escalation
  - impact
techniques:
  - T1610
  - T1548.005
  - T1496.001
csp: AWS
service: AWS - ECS
tags: ["AWS", "ECS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Launches standalone container tasks on AWS Fargate or EC2 capacity using a specified `taskDefinition` and optional `overrides` (which can replace container `command`, `environment`, `taskRoleArn`, or `executionRoleArn` at runtime without even registering a new task definition). Tasks start in `PROVISIONING` state asynchronously.

### Security Context

Adversaries invoke `RunTask` to deploy malicious containers or execute arbitrary shell payloads via `overrides.containerOverrides.command` inside an existing task definition (`T1610` — Deploy Container), escalate privileges by overriding `overrides.taskRoleArn` or `overrides.executionRoleArn` (`iam:PassRole`) or hijacking an existing privileged task role (`T1548.005` — Temporary Elevated Cloud Access), or launch serverless Fargate cryptojacking fleets without triggering EC2 `RunInstances` alerts (`T1496.001` — Compute Hijacking). Batch jobs and scheduled pipelines also call `RunTask` legitimately, so alert on `overrides.containerOverrides.command`, `overrides.taskRoleArn`, `enableExecuteCommand: true`, high `count` bursts, or unexpected callers and Regions.

### Log Source

AWS CloudTrail management event with `eventSource: ecs.amazonaws.com` and `eventName: RunTask`. Inspect `requestParameters.taskDefinition`, `requestParameters.overrides`, `responseElements.tasks`, `responseElements.failures`, `errorCode`, and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.cluster`, `requestParameters.taskDefinition`, `requestParameters.launchType` | Target ECS cluster, task definition family/revision, and `FARGATE` vs. `EC2` launch type. |
| `requestParameters.overrides` | Runtime command, environment, or `taskRoleArn` overrides — high-signal abuse indicator even on benign task definitions. |
| `requestParameters.enableExecuteCommand`, `requestParameters.count` | Whether interactive ECS Exec was enabled and how many tasks were launched (watch high `count` cryptojacking spikes). |
| `responseElements.tasks`, `responseElements.failures` | Launched task ARNs (`lastStatus: PROVISIONING`) and per-task placement/quota failures. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, ECS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` or `ClusterNotFoundException` from launched tasks. |

### What to Investigate

1. Confirm approval and inspect `requestParameters.overrides` (especially `containerOverrides.command` and `taskRoleArn`) alongside the referenced [RegisterTaskDefinition](/events/aws-registertaskdefinition/).
2. Check whether `enableExecuteCommand: true` was set and correlate subsequent [ExecuteCommand](/events/aws-executecommand/) calls on the returned `taskArn`.
3. Inspect the task's CloudWatch Logs and correlate CloudTrail API calls executed by the task's IAM role (`AssumedRole`).
4. Check `responseElements.failures` and multi-Region `RunTask` spikes for Fargate cryptojacking activity.

### Sample Event

**Synthetic scenario.** Draco launches a Fargate task from `maintenance-helper:1` with `enableExecuteCommand: true` on `prod-ecs-cluster` using a long-term IAM user access key (optional `requestParameters.overrides` is omitted because this synthetic launch runs without runtime command or role overrides). The response shows `lastStatus: PROVISIONING`, not completed container execution. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:31:05Z",
  "eventSource": "ecs.amazonaws.com",
  "eventName": "RunTask",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ecs.run-task",
  "requestParameters": {
    "cluster": "prod-ecs-cluster",
    "taskDefinition": "maintenance-helper:1",
    "launchType": "FARGATE",
    "count": 1,
    "enableExecuteCommand": true,
    "networkConfiguration": {
      "awsvpcConfiguration": {
        "subnets": [
          "subnet-0123456789abcdef0"
        ],
        "assignPublicIp": "ENABLED"
      }
    }
  },
  "responseElements": {
    "tasks": [
      {
        "taskArn": "arn:aws:ecs:us-east-1:555123456789:task/prod-ecs-cluster/f9e8d7c6b5a432109876543210fedcba",
        "clusterArn": "arn:aws:ecs:us-east-1:555123456789:cluster/prod-ecs-cluster",
        "taskDefinitionArn": "arn:aws:ecs:us-east-1:555123456789:task-definition/maintenance-helper:1",
        "lastStatus": "PROVISIONING",
        "desiredStatus": "RUNNING",
        "launchType": "FARGATE"
      }
    ],
    "failures": []
  },
  "requestID": "90000000-0000-4000-8000-000200000160",
  "eventID": "90000000-0000-4000-8000-000200000161",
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

- [RunTask API](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html)
- [ECS CloudTrail logging](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1610](https://attack.mitre.org/techniques/T1610/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
