---
title: PutEventSelectors
description: Configures basic or advanced selectors that determine which events a CloudTrail trail records.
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

`PutEventSelectors` changes the selection rules for a CloudTrail trail. A request uses either basic or advanced selectors, not both; switching selector types replaces the other type. Advanced selectors also support network activity events. The operation must target the trail's home Region.

### Security Context

A trail can remain enabled while its selectors exclude activity that investigators need. Compare the previous and resulting configuration; the operation name alone does not tell you whether coverage increased or decreased.

**Legitimate uses:** adding application data events, reducing an approved collection scope, or migrating to advanced selectors. Verify that required evidence still reaches its intended destination.

**Mapping rationale:** deliberately narrowing audit collection to conceal activity fits [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) (T1685.002). Changing selectors does not itself delete previously delivered records.

### Log Source

Search CloudTrail management events for `eventSource: cloudtrail.amazonaws.com` and `eventName: PutEventSelectors`. Include write management events when configuring retained collection for this operation.

**Collection boundary:** a change affects the named trail's selection rules, not every source of evidence. Event history is independent of trail configuration and retains regional management events for 90 days. Other trails may continue collecting the excluded activity. Do not describe the selector-change request as a guaranteed final delivered record.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.trailName` | Identify the affected trail by name or ARN. |
| `requestParameters.eventSelectors` | Inspect management-event inclusion, read/write selection, data-resource scope, and excluded sources. |
| `requestParameters.advancedEventSelectors` | Inspect field conditions when the request uses advanced selectors instead. |
| `responseElements` | Compare returned selectors and `trailARN` with the request when present. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Attribute the change and compare with approved administration. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, trail home Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected selector changes from applied updates. |

### What to Investigate

1. Check the outcome, then retrieve the current configuration with `GetEventSelectors`. Current settings may reflect later changes; preserve the original event and a timestamped configuration snapshot.
2. Compare the complete selector set with the previous approved configuration. Check both selector types and all entries, rather than assuming one restrictive entry describes the whole trail.
3. Identify the specific event classes and resources excluded by the change. Verify whether independent collection paths cover them before concluding there is an organization-wide visibility gap.
4. Correlate the caller with [AssumeRole](/events/aws-assumerole/) activity where relevant, and look for nearby [UpdateTrail](/events/aws-updatetrail/), [StopLogging](/events/aws-stoplogging/), or [DeleteTrail](/events/aws-deletetrail/) calls. Compare the timeline with approved changes and later restoration.

### Sample Event

**Synthetic scenario.** Draco sets `fantasticlogs-prod-trail` to collect `ReadOnly` management events with no data resources using a long-term IAM user access key. If this replaces a broader configuration, the resulting selector excludes write management events and data events from this trail. The record alone does not establish the previous configuration or whether another trail collects those events. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:00:11Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "PutEventSelectors",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/cloudtrail.put-event-selectors",
  "requestParameters": {
    "trailName": "fantasticlogs-prod-trail",
    "eventSelectors": [
      {
        "readWriteType": "ReadOnly",
        "includeManagementEvents": true,
        "dataResources": [],
        "excludeManagementEventSources": []
      }
    ]
  },
  "responseElements": {
    "trailARN": "arn:aws:cloudtrail:us-east-1:555123456789:trail/fantasticlogs-prod-trail",
    "eventSelectors": [
      {
        "readWriteType": "ReadOnly",
        "includeManagementEvents": true,
        "dataResources": [],
        "excludeManagementEventSources": []
      }
    ]
  },
  "requestID": "90000000-0000-4000-8000-000101101010",
  "eventID": "90000000-0000-4000-8000-000101101011",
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

- [PutEventSelectors API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html)
- [Basic event selector fields](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_EventSelector.html)
- [GetEventSelectors API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
