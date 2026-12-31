---
title: AssumeRoleWithWebIdentity
description: "Exchanges a web-identity token for temporary IAM role credentials."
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
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact OIDC response fields await lab capture."
---

### Event

Uses a supported web-identity token—commonly an OIDC JWT from CI/CD (GitHub Actions, GitLab), Kubernetes IRSA, or an external IdP—to obtain an IAM role session without existing AWS credentials. Trust conditions, token signature verification, and role settings constrain the exchange. The default API session duration is 1 hour (configurable from 15 minutes to the role maximum, up to 12 hours). Optional session policies restrict role permissions rather than adding grants.

### Security Context

Normal CI/CD pipelines, EKS workloads, and federated apps generate this event routinely. `T1078.004` applies contextually to abuse of federated cloud identities; `T1550.001` applies when an adversary steals or abuses a web-identity token (or exploits an overly permissive OIDC trust condition, such as an unconstrained `sub` claim) to assume an IAM role.

### Log Source

CloudTrail records this STS operation as a **read management event** (`readOnly: true`), even though it issues credentials; a write-only trail misses it. Search for `eventSource: sts.amazonaws.com` and `eventName: AssumeRoleWithWebIdentity`. Calls to the global STS endpoint log in `us-east-1`; regional endpoints log in their respective Region. CloudTrail omits the raw `WebIdentityToken` from `requestParameters` and `secretAccessKey` from `responseElements.credentials`. Check `errorCode` and `errorMessage`; some malformed unauthenticated requests may not be logged at all.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Federated `WebIdentityUser` subject and OIDC provider context; corroborate with CI/CD or IdP logs. |
| `requestParameters.roleArn`, `requestParameters.roleSessionName` | Target role and caller-supplied session name. |
| `responseElements.assumedRoleUser.arn`, `responseElements.credentials.accessKeyId` | Resulting role session ARN and temporary `ASIA` key for pivoting to subsequent API calls. |
| `responseElements.subjectFromWebIdentityToken`, `responseElements.provider`, `responseElements.audience` | Verified OIDC `sub` claim, provider ARN/ID, and `aud` claim; verify against trust-policy conditions. |
| `eventTime`, `awsRegion`, `sourceIPAddress`, `eventID`, `requestID` | Timeline, endpoint Region, caller IP, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected token exchanges from issued sessions. |

### What to Investigate

1. Confirm the outcome and match the caller IP, `subjectFromWebIdentityToken`, target role, and timing to an approved pipeline or workload run. Review failed attempts separately.
2. Inspect the target role's trust policy `Condition` block (`sub`, `aud`): a `main`-branch subject in this record does not prove the trust policy actually rejects pull requests or other repositories.
3. Check for recent [OIDC provider creation](/events/aws-createopenidconnectprovider/) or [trust-policy changes](/events/aws-updateassumerolepolicy/) that broadened federation trust.
4. Pivot on `responseElements.credentials.accessKeyId` and `responseElements.assumedRoleUser.arn` to trace downstream role-session API activity.

### Sample Event

**Synthetic scenario.** A GitHub Actions workflow exchanges an OIDC token for an `OccamyPipelineRole` session on `refs/heads/main`. The trust policy, triggering commit, and workflow approval require separate evidence. Exact CloudTrail field presence (`provider` vs. `providerId`, `additionalEventData`, and `sessionToken`) remains unverified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "WebIdentityUser",
    "principalId": "arn:aws:iam::555123456789:oidc-provider/token.actions.githubusercontent.com:sts.amazonaws.com:repo:fantasticlogs/occamy:ref:refs/heads/main",
    "userName": "repo:fantasticlogs/occamy:ref:refs/heads/main",
    "identityProvider": "arn:aws:iam::555123456789:oidc-provider/token.actions.githubusercontent.com"
  },
  "eventTime": "2026-04-15T15:18:42Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "AssumeRoleWithWebIdentity",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.200",
  "userAgent": "aws-actions-configure-aws-credentials/4.0.0 aws-sdk-nodejs/2.1525.0 linux/v20.10.0 callback",
  "requestParameters": {
    "roleArn": "arn:aws:iam::555123456789:role/OccamyPipelineRole",
    "roleSessionName": "GitHubActions-occamy-deploy-12345",
    "durationSeconds": 3600
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAOCCAMYPIPESESS23",
      "sessionToken": "<encoded session token blob>",
      "expiration": "Apr 15, 2026, 4:18:42 PM"
    },
    "subjectFromWebIdentityToken": "repo:fantasticlogs/occamy:ref:refs/heads/main",
    "assumedRoleUser": {
      "assumedRoleId": "AROAOCCAMYPIPELINE023:GitHubActions-occamy-deploy-12345",
      "arn": "arn:aws:sts::555123456789:assumed-role/OccamyPipelineRole/GitHubActions-occamy-deploy-12345"
    },
    "provider": "arn:aws:iam::555123456789:oidc-provider/token.actions.githubusercontent.com",
    "audience": "sts.amazonaws.com"
  },
  "additionalEventData": {
    "identityProviderConnectionVerificationMethod": "IAMTrustStore"
  },
  "requestID": "90000000-0000-4000-8000-000001110000",
  "eventID": "90000000-0000-4000-8000-000001110001",
  "readOnly": true,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::IAM::Role",
      "ARN": "arn:aws:iam::555123456789:role/OccamyPipelineRole"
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

- [AssumeRoleWithWebIdentity API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
- [Logging IAM and STS calls with CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [OIDC identity providers in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
