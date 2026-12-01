---
title: DeleteEventDataStore
description: Disables a CloudTrail Lake event data store and starts a seven-day deletion window.
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Places a CloudTrail Lake event data store into `PENDING_DELETION`, with automatic permanent deletion after seven days. Termination protection must be disabled first; `RestoreEventDataStore` can cancel deletion during the seven-day window.

### Security Context

Unauthorized deletion stops Lake ingestion/querying and schedules log destruction (`T1685.002`). Approved retirement uses the same API. Pending deletion is not immediate erasure; independent trails and 90-day Event history remain separate.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: cloudtrail.amazonaws.com` and `eventName: DeleteEventDataStore`. Search Event history or retained management-event logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.eventDataStore` | Event data store ARN or ID; recover its selectors and retention period. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context; compare against approved changes. |
| `recipientAccountId`, `awsRegion`, `eventID`, `requestID` | Account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check `EventDataStoreTerminationProtectedException`, `EventDataStoreFederationEnabledException`, `EventDataStoreHasOngoingImportException`, or `AccessDenied` (`responseElements: null` is normal on success). |

### What to Investigate

1. Confirm approval and inspect errors (termination protection, Lake federation, or active imports).
2. Check current store status and invoke `RestoreEventDataStore` within seven days if unauthorized.
3. Look for a preceding `UpdateEventDataStore` call that turned off `TerminationProtectionEnabled`.
4. Correlate with [DeleteTrail](/events/aws-deletetrail/) and [StopLogging](/events/aws-stoplogging/).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) schedules deletion of a CloudTrail Lake event data store in `us-east-1`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T20:36:18Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "DeleteEventDataStore",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudtrail.delete-event-data-store",
  "requestParameters": {
    "eventDataStore": "arn:aws:cloudtrail:us-east-1:555123456789:eventdatastore/60000000-0000-4000-8000-000100000000"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000011011110",
  "eventID": "90000000-0000-4000-8000-000011011111",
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

- [DeleteEventDataStore API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteEventDataStore.html)
- [RestoreEventDataStore API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_RestoreEventDataStore.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
