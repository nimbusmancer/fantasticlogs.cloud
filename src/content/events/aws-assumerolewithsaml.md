---
title: AssumeRoleWithSAML
description: "Exchanges a validated SAML assertion for temporary IAM role credentials."
tactics:
  - initial-access
  - privilege-escalation
  - lateral-movement
  - stealth
techniques:
  - T1078.004
  - T1550.001
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact SAML field serialization awaits lab capture."
---

### Event

Uses a SAML 2.0 assertion from a trusted identity provider to obtain an IAM role session without existing AWS credentials. Session duration is limited by the request, the role's maximum session duration, and the assertion’s `SessionNotOnOrAfter` attribute (default 1 hour; up to 12 hours). Optional session policies restrict role permissions rather than adding grants.

### Security Context

Normal enterprise SSO or federated CLI logins generate this event routinely. `T1078.004` applies contextually to abuse of federated cloud identities; `T1550.001` applies when an adversary redeems stolen or forged SAML assertions (such as Golden SAML) to obtain temporary AWS credentials. A successful exchange does not itself establish token forgery, cross-account lateral movement, or administrator privileges.

### Log Source

CloudTrail records this STS operation as a **read management event** (`readOnly: true`), even though it issues credentials; a write-only trail misses it. Search for `eventSource: sts.amazonaws.com` and `eventName: AssumeRoleWithSAML`. Calls to the legacy global STS endpoint log in `us-east-1`; regional endpoints log in their respective Region. CloudTrail omits the raw `SAMLAssertion` from `requestParameters` and `secretAccessKey` from `responseElements.credentials`. Check `errorCode` and `errorMessage`; some malformed unauthenticated requests may not be logged at all.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Federated `SAMLUser` identity and provider hash; corroborate with IdP authentication logs. |
| `requestParameters.roleArn`, `requestParameters.principalArn` | Target role and IAM SAML provider ARN; inspect event-time trust and permissions. |
| `requestParameters.sAMLAssertionID`, `requestParameters.roleSessionName` | SAML assertion correlation identifier and resulting session name. |
| `responseElements.assumedRoleUser.arn`, `responseElements.credentials.accessKeyId` | Resulting role session ARN and temporary `ASIA` key for pivoting to subsequent API calls. |
| `responseElements.subject`, `responseElements.issuer`, `responseElements.audience`, `responseElements.nameQualifier` | Assertion metadata when present; compare against expected corporate IdP configuration. |
| `eventTime`, `awsRegion`, `sourceIPAddress`, `eventID`, `requestID` | Timeline, endpoint Region, source IP (`AWS Internal` during console federation), and correlation IDs. |
| `errorCode`, `errorMessage` | Distinguish failed or rejected federation attempts from issued sessions. |

### What to Investigate

1. Confirm the outcome and match the federated subject, target role, and timing to an approved SSO or CLI session. Review failed attempts separately.
2. Correlate `sAMLAssertionID`, `subject`, and timing with IdP authentication logs to verify MFA and original client IP (which cannot be inferred when `sourceIPAddress` is `AWS Internal`).
3. Review the target role's trust policy, session policies, principal tags, and effective permissions, and check for unexpected [SAML provider creation](/events/aws-createsamlprovider/) or [trust-policy changes](/events/aws-updateassumerolepolicy/).
4. Pivot on `responseElements.credentials.accessKeyId` and `responseElements.assumedRoleUser.arn` to trace downstream role-session API activity.

### Sample Event

**Synthetic scenario.** A corporate SAML browser sign-in exchanges an assertion for a `GraphornAdminRole` session (`sourceIPAddress: "AWS Internal"` reflects AWS Sign-In calling STS internally during console federation; direct API/CLI callers log their own IP). Exact CloudTrail `SAMLUser` field presence, `packedPolicySize` typing, and `sessionToken` serialization remain unverified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "SAMLUser",
    "principalId": "Cdddddd0EXAMPLEsamlIDP=:hermione@fantasticlogs.cloud",
    "userName": "hermione@fantasticlogs.cloud",
    "identityProvider": "Cdddddd0EXAMPLEsamlIDP="
  },
  "eventTime": "2026-04-15T13:42:11Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "AssumeRoleWithSAML",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "AWS Internal",
  "userAgent": "aws-internal/3 aws-sdk-java/1.12.479 Linux/5.10.186-157.751.amzn2int.x86_64 OpenJDK_64-Bit_Server_VM/17.0.7+11 java/17.0.7 kotlin/1.3.72 vendor/Amazon.com_Inc. cfg/retry-mode/standard",
  "requestParameters": {
    "sAMLAssertionID": "_c0046cEXAMPLEb9d4b8eEXAMPLE2619aEXAMPLE",
    "roleSessionName": "hermione@fantasticlogs.cloud",
    "principalTags": {
      "Department": "SecurityEngineering",
      "Email": "hermione@fantasticlogs.cloud"
    },
    "transitiveTagKeys": [
      "Department",
      "Email"
    ],
    "roleArn": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "principalArn": "arn:aws:iam::555123456789:saml-provider/FantasticLogsOkta",
    "durationSeconds": 3600
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAGRAPHORNSESSON23",
      "sessionToken": "<encoded session token blob>",
      "expiration": "Apr 15, 2026, 2:42:11 PM"
    },
    "assumedRoleUser": {
      "assumedRoleId": "AROAGRAPHORNADMINRO23:hermione@fantasticlogs.cloud",
      "arn": "arn:aws:sts::555123456789:assumed-role/GraphornAdminRole/hermione@fantasticlogs.cloud"
    },
    "packedPolicySize": 1,
    "subject": "hermione@fantasticlogs.cloud",
    "subjectType": "transient",
    "issuer": "https://fantasticlogs.okta.com",
    "audience": "https://signin.aws.amazon.com/saml",
    "nameQualifier": "Cdddddd0EXAMPLEsamlIDP="
  },
  "requestID": "90000000-0000-4000-8000-000001101110",
  "eventID": "90000000-0000-4000-8000-000001101111",
  "readOnly": true,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::IAM::Role",
      "ARN": "arn:aws:iam::555123456789:role/GraphornAdminRole"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::IAM::SAMLProvider",
      "ARN": "arn:aws:iam::555123456789:saml-provider/FantasticLogsOkta"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [AssumeRoleWithSAML API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html)
- [Logging IAM and STS calls with CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [SAML 2.0 federation in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_saml.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
