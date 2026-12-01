---
title: RegisterTaskDefinition
description: "Registers a new Amazon ECS task definition revision specifying container images, commands, and IAM roles."
tactics:
  - execution
  - privilege-escalation
techniques:
  - T1610
  - T1548.005
csp: AWS
service: AWS - ECS
tags: ["AWS", "ECS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Registers a new revision of an ECS task definition (`family`) specifying container images, entry points/commands, networking, CPU/memory, `executionRoleArn` (used by the ECS agent to pull images and fetch Secrets Manager/SSM secrets), and `taskRoleArn` (assumed by application code inside the container). Specifying either role triggers an `iam:PassRole` authorization check. Registering a task definition does not itself launch containers until paired with `RunTask`, `CreateService`, or `UpdateService`.

### Security Context

Adversaries with `ecs:RegisterTaskDefinition`, `ecs:RunTask`, and `iam:PassRole` can escalate privileges (`T1548.005`) and deploy malicious or cryptojacking containers (`T1610` — Deploy Container) by attaching a privileged `taskRoleArn` to an attacker-controlled container image or inline shell command. Normal CI/CD pipelines register new revisions on every release, so watch for external/public container images, inline shell `command` overrides, `privileged: true` flags, or unusual `taskRoleArn` assignments.

### Log Source

AWS CloudTrail management event with `eventSource: ecs.amazonaws.com` and `eventName: RegisterTaskDefinition`. Inspect `requestParameters.containerDefinitions`, `taskRoleArn`, `executionRoleArn`, `errorCode`, and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.family`, `responseElements.taskDefinition.taskDefinitionArn` | Task definition family and newly registered revision ARN. |
| `requestParameters.taskRoleArn`, `requestParameters.executionRoleArn` | IAM roles passed to the container and ECS agent (correlate `iam:PassRole` privilege escalation). |
| `requestParameters.containerDefinitions` | Container `image` (watch untrusted external registries), `command`/`entryPoint`, `privileged`, `secrets`, and `mountPoints`. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish CI/CD deploy roles from interactive users. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, ECS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ClientException` or `AccessDeniedException` (`iam:PassRole`) from registered revisions. |

### What to Investigate

1. Confirm approval and compare `image`, `command`, `taskRoleArn`, and `executionRoleArn` against the previous revision of `requestParameters.family`.
2. Inspect `taskRoleArn` permissions and correlate [PassRole](/events/aws-passrole/) boundaries (`iam:PassedToService: ecs-tasks.amazonaws.com`).
3. Search immediately after `eventTime` for [RunTask](/events/aws-runtask/), `CreateService`, or `UpdateService` referencing `responseElements.taskDefinition.taskDefinitionArn`.
4. Check whether `containerDefinitions.secrets` references Secrets Manager/SSM secrets that the caller could not directly read, and review CloudTrail for subsequent `AssumedRole` activity by `taskRoleArn`.

### Sample Event

**Synthetic scenario.** Draco registers revision `1` of `maintenance-helper` referencing `GraphornAdminRole` and a container command targeting the ECS task metadata endpoint (`169.254.170.2`), using a long-term IAM user access key. Registration alone does not execute the container. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:30:11Z",
  "eventSource": "ecs.amazonaws.com",
  "eventName": "RegisterTaskDefinition",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ecs.register-task-definition",
  "requestParameters": {
    "family": "maintenance-helper",
    "networkMode": "awsvpc",
    "requiresCompatibilities": [
      "FARGATE"
    ],
    "cpu": "256",
    "memory": "512",
    "taskRoleArn": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "containerDefinitions": [
      {
        "name": "helper",
        "image": "public.ecr.aws/docker/library/alpine:latest",
        "essential": true,
        "command": [
          "sh",
          "-c",
          "wget -qO- http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
        ]
      }
    ]
  },
  "responseElements": {
    "taskDefinition": {
      "taskDefinitionArn": "arn:aws:ecs:us-east-1:555123456789:task-definition/maintenance-helper:1",
      "family": "maintenance-helper",
      "revision": 1,
      "status": "ACTIVE",
      "taskRoleArn": "arn:aws:iam::555123456789:role/GraphornAdminRole"
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000150",
  "eventID": "90000000-0000-4000-8000-000200000151",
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

- [RegisterTaskDefinition API](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html)
- [ECS CloudTrail logging](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1610](https://attack.mitre.org/techniques/T1610/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
