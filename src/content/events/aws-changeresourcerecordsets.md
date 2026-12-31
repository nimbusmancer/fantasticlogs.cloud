---
title: ChangeResourceRecordSets
description: "Creates, modifies, or deletes DNS records in an Amazon Route 53 public or private hosted zone."
tactics:
  - impact
  - credential-access
  - collection
techniques:
  - T1565
  - T1557
csp: AWS
service: AWS - Route53
tags: ["AWS", "Route 53", "DNS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; ChangeResourceRecordSets changeBatch CloudTrail serialization awaits lab capture."
---

### Event

Creates, updates (`UPSERT`), or deletes DNS resource record sets (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, and Route 53 alias records) in an Amazon Route 53 hosted zone (`hostedZoneId`). Route 53 alias records are not a separate `ALIAS` record type—they use a standard DNS `type` (such as `A` or `AAAA`) paired with an `aliasTarget` object (`dNSName`/`dnsName`, `hostedZoneId`, `evaluateTargetHealth`) instead of `tTL` and `resourceRecords`. Because Route 53 is a global AWS control-plane service, `ChangeResourceRecordSets` events are always recorded in `us-east-1`.

### Security Context

Unauthorized Route 53 DNS edits enable high-impact traffic interception (`T1557`), domain/data manipulation (`T1565`), phishing/subdomain takeover, fraudulent TLS certificate issuance (via DNS-01 ACME `_acme-challenge` TXT records), and email interception (`MX`/`SPF`/`DKIM` tampering). Attackers can point a legitimate corporate subdomain (`login.fantasticlogs.cloud`) to an AiTM phishing server or add an `NS` delegation to hijack an entire subdomain without altering application servers. External-DNS Kubernetes controllers, ACM certificate validation, and Terraform pipelines legitimately call `ChangeResourceRecordSets` constantly, so focus detections on `NS`/`MX`/`TXT` changes, root/auth-portal records, and unexpected interactive callers.

### Log Source

AWS CloudTrail management event (`managementEvent: true`, **global service logged in `us-east-1`**) with `eventSource: route53.amazonaws.com` and `eventName: ChangeResourceRecordSets`. Inspect `requestParameters.hostedZoneId` and `requestParameters.changeBatch.changes[]` (`action`, `resourceRecordSet.name`, `type`, `tTL`, `resourceRecords`, and `aliasTarget`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.hostedZoneId` | Targeted Route 53 public or private hosted zone ID. |
| `requestParameters.changeBatch.changes` | Exact DNS mutations (`CREATE`, `UPSERT`, `DELETE`), record `name`, record `type` (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`), `tTL`, and target `resourceRecords` or `aliasTarget` (`dNSName`/`hostedZoneId` for Route 53 alias records, which omit `tTL` and `resourceRecords`). |
| `userIdentity.arn` | Principal modifying DNS; distinguish CI/CD, `external-dns`, and ACM validation from interactive users. |
| `sourceIPAddress` | Source IP issuing the DNS change; correlate with `userAgent`. |
| `awsRegion` | Always `us-east-1` for Route 53 global API calls—ensure SIEM rules collect `us-east-1` CloudTrail logs. |
| `responseElements.changeInfo.status` | Propagation state (`PENDING` / `INSYNC`) and change ID. |

### What to Investigate

1. Inspect `requestParameters.changeBatch.changes[]` for newly added or repointed `A`/`AAAA`/`CNAME` records (including Route 53 `aliasTarget` records pointing to CloudFront, ALB, or S3 endpoints) on login/API domains, `NS` delegations, `MX`/`TXT` email-auth changes, or `_acme-challenge` DNS-01 validation records.
2. Verify whether the destination IP or CNAME target belongs to corporate infrastructure or an unfamiliar VPS/CDN provider.
3. Check for companion cloud-network or identity tampering by the same caller, such as [CreateRoute](/events/aws-createroute/), [CreateVpcPeeringConnection](/events/aws-createvpcpeeringconnection/), or `acm:RequestCertificate`.
4. Revert unauthorized DNS records immediately (noting TTL caching windows) and check Certificate Transparency logs for rogue TLS certificates minted during the hijack window.

### Sample Event

**Synthetic scenario.** Draco uses `UPSERT` to repoint `login.fantasticlogs.cloud` (`A` record, TTL `60`) to an external IP address (`203.0.113.66`) in Route 53 hosted zone `Z0123456789ABCDEFGHIJ`. Exact CloudTrail `changeBatch` field casing remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:44:31Z",
  "eventSource": "route53.amazonaws.com",
  "eventName": "ChangeResourceRecordSets",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/route53.change-resource-record-sets",
  "requestParameters": {
    "hostedZoneId": "Z0123456789ABCDEFGHIJ",
    "changeBatch": {
      "comment": "Update login endpoint",
      "changes": [
        {
          "action": "UPSERT",
          "resourceRecordSet": {
            "name": "login.fantasticlogs.cloud.",
            "type": "A",
            "tTL": 60,
            "resourceRecords": [
              {
                "value": "203.0.113.66"
              }
            ]
          }
        }
      ]
    }
  },
  "responseElements": {
    "changeInfo": {
      "id": "/change/C0987654321EXAMPLE",
      "status": "PENDING",
      "submittedAt": "2026-04-15T20:44:31.512Z"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000091",
  "eventID": "90000000-0000-4000-8000-000300000092",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "route53.amazonaws.com"
  }
}
```

### Sources

- [Amazon Route 53 API: ChangeResourceRecordSets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html)
- [Logging Amazon Route 53 API calls with AWS CloudTrail](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1565](https://attack.mitre.org/techniques/T1565/)
- [MITRE ATT&CK T1557](https://attack.mitre.org/techniques/T1557/)
