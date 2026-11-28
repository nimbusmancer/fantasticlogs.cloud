---
title: ConsoleLogin
description: Records a sign-in attempt to the AWS Management Console, capturing success or failure
  status and whether MFA was used.
tactics:
  - initial-access
  - stealth
techniques:
  - T1078.004
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`ConsoleLogin` records an AWS Management Console sign-in attempt by a root user, IAM user, or federated session. Inspect `responseElements.ConsoleLogin` (`Success` or `Failure`) to determine the authentication outcome; this event is a sign-in record (`eventType: AwsConsoleSignIn`), not a resource-mutating API call.

### Security Context

A successful sign-in from an unusual context can be a starting point for investigating account compromise (`T1078.004`). A failed attempt does not establish that the caller obtained access.

**Legitimate uses:** routine interactive administration, approved emergency access, and sign-ins from new corporate egress addresses. An unfamiliar IP or `MFAUsed: No` requires identity and workflow context.

**Mapping rationale:** unauthorized use of a valid cloud account can support initial access or activity that blends into normal administration (`initial-access`, `stealth`). Confirm the authentication outcome and subsequent behavior before applying that interpretation.

### Log Source

AWS CloudTrail management event (`readOnly: false`, `eventType: AwsConsoleSignIn`) with `eventSource: signin.amazonaws.com` and `eventName: ConsoleLogin`. The recorded Region depends on user type and sign-in endpoint (IAM/root sign-ins commonly log in `us-east-1`, while regional sign-in endpoints log regionally), so search across Regions. Failed sign-ins set `responseElements.ConsoleLogin: "Failure"`, include top-level `errorMessage` (for example, `Failed authentication`), and mask nonexistent usernames as `HIDDEN_DUE_TO_SECURITY_REASONS`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `responseElements.ConsoleLogin` | Determine whether the sign-in attempt recorded `Success` or `Failure`. |
| `userIdentity.type`, `userIdentity.arn` | Establish identity type (`Root`, `IAMUser`, `AssumedRole`) and account context; unknown usernames are masked on failure. |
| `additionalEventData.MFAUsed`, `additionalEventData.MFAIdentifier` | Assess whether MFA was used during console sign-in and which MFA device ARN satisfied it (varies by identity flow). |
| `sourceIPAddress`, `userAgent` | Compare client origin and browser fingerprint against expected patterns. |
| `eventTime`, `awsRegion`, `eventID` | Timeline, sign-in endpoint Region, and correlation identifier. |
| `errorMessage` | Present on failed sign-ins (e.g., `Failed authentication`) rather than `errorCode`. |

### What to Investigate

1. Separate failures from successes and compare nearby attempts for the same identity. Check whether a success followed an unusual burst of failures.
2. Confirm the identity and expected sign-in path with account owners or identity records. Do not infer physical location solely from an IP address.
3. Correlate later management activity by identity and time, using additional session evidence when available. Look for [CreateAccessKey](/events/aws-createaccesskey/), permission changes, or [StopLogging](/events/aws-stoplogging/).
4. Document correlation limits: a matching user and time window alone do not uniquely identify one console session, and this record does not show subsequent actions.

### Sample Event

**Synthetic scenario — successful IAM user sign-in.** An IAM user (`hermione`) signs into the AWS Management Console with MFA (`MFAUsed: "Yes"`). `Success` and `MFAUsed` describe this sign-in attempt; they do not independently prove authorization.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "userName": "hermione"
  },
  "eventTime": "2026-04-15T13:42:11Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "ConsoleLogin",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "requestParameters": null,
  "responseElements": {
    "ConsoleLogin": "Success"
  },
  "additionalEventData": {
    "LoginTo": "https://console.aws.amazon.com/console/home?hashArgs=%23&isauthcode=true&state=hashArgsFromTB_us-east-1_examplee9aba7f8",
    "MobileVersion": "No",
    "MFAIdentifier": "arn:aws:iam::555123456789:mfa/hermione-yubikey",
    "MFAUsed": "Yes"
  },
  "eventID": "90000000-0000-4000-8000-000000000110",
  "readOnly": false,
  "eventType": "AwsConsoleSignIn",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "us-east-1.signin.aws.amazon.com"
  }
}
```

### Sources

- [AWS Management Console sign-in events and regional behavior](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [CloudTrail record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
