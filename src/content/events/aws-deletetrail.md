---
title: DeleteTrail
description: Deletes a CloudTrail trail and stops its future collection without deleting previously delivered logs.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`DeleteTrail` removes a CloudTrail trail and stops its future collection. It does **not** delete previously delivered S3 log files, the destination bucket, or the associated CloudWatch Logs log group. The request must use the trail's home Region. A multi-Region trail's deletion affects its collection across Regions; a single-Region trail's deletion affects that trail's Region.

### Security Context

Unexpected deletion of a production trail can interrupt an audit feed and the alerts that depend on it. Establish what that trail collected before deciding how much visibility was lost.

**Legitimate uses:** retiring a duplicate trail, cleaning up a test environment, or replacing a collection configuration. Confirm the approved change and whether replacement collection was working before deletion.

**Mapping rationale:** malicious removal of a cloud audit collection path fits [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) (T1685.002). The operation alone does not prove malicious intent or destruction of historical evidence.

### Log Source

Search CloudTrail management events for `eventSource: cloudtrail.amazonaws.com` and `eventName: DeleteTrail`. For retained trail collection, include write management events. Check the event's account and Region rather than assuming every copy arrives in the deleted trail's destination.

**Collection boundary:** Event history is independent of trails and retains 90 days of regional management events. Other collection paths may remain available. Event history does not provide a replacement for missing data events or organization-wide aggregation.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.name` | Identify the deleted trail by name or ARN; recover its previous configuration to establish scope. |
| `userIdentity` | Identify the caller and any session context available for attribution. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Establish the affected account, regional record, investigation window, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Compare the origin and client with approved administration. |
| `errorCode`, `errorMessage` | Separate rejected attempts from apparent success. A `null` response alone does not establish deletion. |

### What to Investigate

1. Confirm the request outcome and reconcile it with the current trail inventory. Recover the prior trail configuration from deployment records or retained configuration history; the ARN alone does not tell you every resource or event type it covered.
2. Trace the caller's access, including preceding [AssumeRole](/events/aws-assumerole/) activity where applicable. Verify the change with the responsible owner.
3. Look for nearby [StopLogging](/events/aws-stoplogging/), [UpdateTrail](/events/aws-updatetrail/), and [PutEventSelectors](/events/aws-puteventselectors/) calls. Reconstruct the sequence without assuming any one of them was a prerequisite.
4. Preserve previously delivered records and investigate destination changes separately. Check which independent feeds and alerts continued operating, and document the collection gap until replacement logging was confirmed.

### Sample Event

**Synthetic scenario.** Draco deletes the account trail `fantasticlogs-prod-trail` in `us-east-1` using a long-term IAM user access key. The sample illustrates a request without error fields; it does not establish the trail's prior regional scope or which other collection paths remained. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:39:17Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "DeleteTrail",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudtrail.delete-trail",
  "requestParameters": {
    "name": "arn:aws:cloudtrail:us-east-1:555123456789:trail/fantasticlogs-prod-trail"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011111110",
  "eventID": "90000000-0000-4000-8000-000011111111",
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

- [DeleteTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
