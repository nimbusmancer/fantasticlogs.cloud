---
title: GetObject
description: "Retrieves an S3 object or selected version, optionally as a byte range."
tactics:
  - collection
techniques:
  - T1530
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Reads an S3 object subject to S3 authorization, applicable KMS permissions, and storage-class retrieval requirements. A byte-range request may retrieve only part of an object. CloudTrail records request metadata rather than object contents.

### Security Context

Unauthorized reads can collect cloud storage data (T1530). The call alone does not identify a destination cloud account, so T1537 is not assigned here. Routine downloads and workload reads are common. An AWS Region field identifies bucket service context, not the caller's physical location.

### Log Source

CloudTrail read-only (`readOnly: true`) data event with `eventSource: s3.amazonaws.com` and `eventName: GetObject`. Object data events require configured Read or All S3 data-event collection on a trail or CloudTrail Lake event data store. They are not included in Event history or default management-event collection. Check `errorCode` and `errorMessage`; `responseElements: null` is normal for S3 data events.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.bucketName`, `requestParameters.key`, `requestParameters.versionId` | Target bucket, object key, and optional version ID. |
| `resources` | Bucket and object ARNs plus bucket-owner account ID. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller/session identity and client context; correlate `FederatedUser` or `AssumedRole` sessions with STS logs. |
| `additionalEventData.bytesTransferredOut` | Response bytes transferred; compare with object size to distinguish full downloads from range reads or errors. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, bucket Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied reads (`AccessDenied`) from completed object retrievals. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with the approved workflow.
2. Inspect `additionalEventData.bytesTransferredOut`, selected version or byte range, and whether archived Glacier objects were restored beforehand.
3. Compare caller and access volume to expected workloads and classify actual object contents using approved data classification records.
4. Correlate client activity, originating [GetFederationToken](/events/aws-getfederationtoken/) or [AssumeRole](/events/aws-assumerole/) sessions, and [CopyObject](/events/aws-copyobject/) where relevant; distinguish read access from proven external staging.
5. For SSE-KMS encrypted objects, also pivot to companion AWS KMS `Decrypt` (`eventSource: kms.amazonaws.com`, `eventName: Decrypt`, `readOnly: true` Management Event) on `requestParameters.encryptionContext["aws:s3:arn"]` (the object ARN, or the bucket ARN when S3 Bucket Keys are enabled)—which provides exfiltration visibility on trails recording Read management events even when S3 Data Events were not enabled on the bucket.

### Sample Event

**Synthetic scenario.** A `FederatedUser` session (`draco-fed`, issued by IAM user `draco`) retrieves an archive object from `us-west-2`. The sample does not independently establish caller geography or downstream disposition of the downloaded data. Exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "FederatedUser",
    "principalId": "555123456789:draco-fed",
    "arn": "arn:aws:sts::555123456789:federated-user/draco-fed",
    "accountId": "555123456789",
    "accessKeyId": "ASIADRACOFEDSESS0666",
    "sessionContext": {
      "sessionIssuer": {
        "type": "IAMUser",
        "principalId": "AIDADRACOMALFOYBADGY2",
        "arn": "arn:aws:iam::555123456789:user/draco",
        "accountId": "555123456789",
        "userName": "draco"
      },
      "attributes": {
        "creationDate": "2026-04-15T21:21:38Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T21:28:54Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "GetObject",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "[aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.get-object]",
  "requestParameters": {
    "bucketName": "fantasticlogs-niffler-archive",
    "Host": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com",
    "key": "pii/2026-04/customer-pii-export.parquet"
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "EXAMPLEEXAMPLEEXAMPLEEXAMPLE/EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE",
    "bytesTransferredOut": 1834521088
  },
  "requestID": "90000000-0000-4000-8000-000100111110",
  "eventID": "90000000-0000-4000-8000-000100111111",
  "readOnly": true,
  "resources": [
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::fantasticlogs-niffler-archive/pii/2026-04/customer-pii-export.parquet"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::fantasticlogs-niffler-archive"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "fantasticlogs-niffler-archive.s3.us-west-2.amazonaws.com"
  }
}
```

### Sources

- [GetObject API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [Using SSE-KMS with Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
