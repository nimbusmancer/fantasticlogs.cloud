---
title: StopLogging
description: Stops logging API activity for a CloudTrail trail, disabling audit log collection for that trail.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`StopLogging` pauses recording and log delivery for one CloudTrail trail. It does not delete that trail's previously delivered logs. For a multi-Region trail, the request must target its home Region.

### Security Context

An unexpected successful stop can interrupt the evidence pipeline used by investigations and alerts. Treat the trail's purpose and scope as the starting point: a production audit trail warrants different scrutiny from a disposable test trail.

**Legitimate uses:** retiring a duplicate trail or ending a controlled test. Confirm the change owner and replacement collection path. Routine trail configuration changes do not require stopping logging first.

**Mapping rationale:** disabling a cloud audit trail supports [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) (T1685.002). The API name alone does not establish malicious intent.

### Log Source

Look for `eventSource: cloudtrail.amazonaws.com` and `eventName: StopLogging` in CloudTrail management events. For a retained trail feed, include write management events in its collection settings.

**Collection boundary:** stopping a trail does not stop CloudTrail Event history, which independently retains 90 days of regional management events (note: the Event history console defaults to filtering `Read only = false`, so clear that filter when hunting read-only recon). Member accounts cannot stop an organization trail (`NotOrganizationMasterAccountException` — only the management account or delegated administrator in the home Region can), and `StopLogging` does not affect CloudTrail Lake Event Data Stores (`StopEventDataStoreIngestion` / `DeleteEventDataStore`). Event history does not recover missing data events. Avoid assuming the stop request is the final record delivered, or that all later activity is invisible.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.name` | Identify the trail by name or ARN; resolve its scope and home Region. |
| `userIdentity` | Attribute the caller and, when present, its role session. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Establish the investigation window, trail home Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Compare the origin and client with the actor's baseline. |
| `errorCode`, `errorMessage` | Separate rejected attempts from apparent success; `responseElements: null` alone is not proof. |

### What to Investigate

1. Confirm the outcome and check the trail's current `IsLogging` state with `GetTrailStatus`. Current state does not establish what happened throughout the earlier interval.
2. Identify who controlled the caller's credentials. If it was a role session, trace the preceding [AssumeRole](/events/aws-assumerole/) activity and compare it with approved administration.
3. Look for nearby [DeleteTrail](/events/aws-deletetrail/), [UpdateTrail](/events/aws-updatetrail/), and [PutEventSelectors](/events/aws-puteventselectors/) calls. Determine whether collection was stopped, narrowed, or removed.
4. Find any subsequent `StartLogging` call and verify delivery resumed. Investigate the intervening activity using independent retained sources (Event history, organization trail, VPC Flow Logs, GuardDuty) and document which event types are unavailable.

### Sample Event

**Synthetic scenario.** Draco stops the account trail `fantasticlogs-prod-trail` in `us-east-1` using a long-term IAM user access key. This illustrative record contains no error fields; confirm the result and trail state rather than treating the record as proof of a complete logging outage. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:04:08Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "StopLogging",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudtrail.stop-logging",
  "requestParameters": {
    "name": "arn:aws:cloudtrail:us-east-1:555123456789:trail/fantasticlogs-prod-trail"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110111010",
  "eventID": "90000000-0000-4000-8000-000110111011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [StopLogging API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [GetTrailStatus API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
