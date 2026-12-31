---
title: EnableRegion
description: "Requests activation of an opt-in AWS Region for an account."
tactics:
  - defense-impairment
  - stealth
techniques:
  - T1578.005
  - T1535
csp: AWS
service: AWS - Account Management
tags: ["AWS", "Account Management"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`EnableRegion` starts account preparation in an opt-in AWS Region. The Region cannot be used until preparation completes, which can take minutes to hours. AWS Account Management is a global service endpoint (`account.us-east-1.amazonaws.com`), so the event's recorded `awsRegion` (`us-east-1`) is distinct from `requestParameters.regionName`, the opt-in Region being enabled. An Organizations management account or delegated administrator can also specify `requestParameters.accountId` to enable a Region in a member account.

### Security Context

Unexpected activation of previously unused opt-in Regions modifies account-level cloud compute availability (`T1578.005`) and can support Unused/Unsupported Cloud Regions (`T1535`), though enabling a Region does not guarantee a monitoring blind spot. Multi-Region CloudTrail trails extend to newly enabled Regions (subject to propagation and delivery delays), whereas regional security services such as GuardDuty, Security Hub, and AWS Config require individual verification or organization auto-enablement.

### Log Source

AWS CloudTrail management event with `eventSource: account.amazonaws.com` and `eventName: EnableRegion`, recorded in `us-east-1`. Verify collection of `us-east-1` management events (via a multi-Region trail or a `us-east-1` trail) across relevant accounts. When invoked from an Organizations management or delegated administrator account with `requestParameters.accountId`, the event is recorded in the calling account's `us-east-1` CloudTrail, not the target member account's standalone trail. Inspect `errorCode` and `errorMessage`; requesting activation does not prove completion or downstream resource deployment.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.regionName`, `requestParameters.accountId` | Target opt-in Region being enabled and optional target member account (when invoked via Organizations). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID`, `eventTime` | Recording Region (`us-east-1`), account, correlation IDs, and timestamp. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from accepted activation requests. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target account, and timing with approved geographic expansion policies or SCPs conditioned on `account:TargetRegion` (because `EnableRegion` executes in `us-east-1`, `aws:RequestedRegion` evaluates to `us-east-1` on `EnableRegion` itself and only constrains subsequent API calls made to the enabled Region).
2. Check the resulting Region opt-in status (`GetRegionOptStatus`) and subsequent resource creation in `requestParameters.regionName`, rather than assuming immediate usability.
3. Verify actual CloudTrail delivery and regional security-service coverage (GuardDuty, Config, Security Hub) in the newly enabled Region; inspect regional Event history if propagation delays are suspected.
4. Correlate caller activity before and after activation for credential compromise or compute/crypto-mining deployment.

### Sample Event

**Synthetic scenario.** Draco requests activation of opt-in Region `ap-east-1` using a long-term IAM user access key. Optional `requestParameters.accountId` and error fields are omitted in this single-account success example, and the sample does not show completed activation, security-control configuration, or resources deployed there. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:54:33Z",
  "eventSource": "account.amazonaws.com",
  "eventName": "EnableRegion",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/account.enable-region",
  "requestParameters": {
    "regionName": "ap-east-1"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100110110",
  "eventID": "90000000-0000-4000-8000-000100110111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "account.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [EnableRegion API](https://docs.aws.amazon.com/accounts/latest/APIReference/API_EnableRegion.html)
- [Account Management CloudTrail logging](https://docs.aws.amazon.com/accounts/latest/reference/logging-using-cloudtrail.html)
- [CloudTrail multi-Region trails](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-multi-region-trails.html)
- [MITRE ATT&CK T1578.005](https://attack.mitre.org/techniques/T1578/005/)
- [MITRE ATT&CK T1535](https://attack.mitre.org/techniques/T1535/)
