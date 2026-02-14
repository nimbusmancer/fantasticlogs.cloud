---
title: "CloudEvent"
description: "A critical cloud service event indicating potential unauthorized resource manipulation"
tactics: ["persistence", "lateral-movement"]
techniques: ["T1078.004", "T1563.002"]
csp: "CSP"
service: "CSP Service"
tags: ["CSP", "CSP Service", "Sample"]
---

## Overview

CloudEvent is triggered when a user or service principal performs a critical action within the cloud environment that modifies infrastructure or security configurations. This event provides visibility into changes that could impact the security posture of your cloud deployment.

## Security Context

Threat actors frequently abuse cloud service APIs to:
- Establish persistence by creating backdoor accounts or access mechanisms
- Move laterally between services and resources
- Modify security configurations to evade detection
- Exfiltrate data or disrupt operations

## Log Source

Cloud Service Audit Logs

## Detection

Detection ideas go here

## Sample Event

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDACKCEVSQ6C2EXAMPLE",
    "arn": "arn:cloud:iam::123456789012:user/engineering-svc",
    "accountId": "123456789012",
    "userName": "engineering-svc"
  },
  "eventTime": "2024-01-16T03:45:23Z",
  "eventSource": "cloud.service.example",
  "eventName": "CloudEvent",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "cloud-sdk/2.1.0 Python/3.9.1",
  "requestParameters": {
    "resourceId": "resource-abc123",
    "action": "ModifyConfiguration",
    "parameters": {
      "setting": "securityLevel",
      "newValue": "permissive",
      "previousValue": "strict"
    }
  },
  "responseElements": {
    "status": "Success",
    "resourceState": "Modified",
    "changeId": "chg-xyz789"
  },
  "requestID": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "eventID": "f1e2d3c4-b5a6-9870-fedc-ba0987654321",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "123456789012",
  "eventCategory": "Management"
}
```

## References

- [Cloud Service API Documentation](https://docs.example.cloud/api/reference)
- [MITRE ATT&CK T1078.004 - Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1563.002 - Remote Service Session Hijacking: Cloud Services](https://attack.mitre.org/techniques/T1563/002/)
- [Cloud Security Best Practices](https://docs.example.cloud/security/best-practices)
- [Audit Logging Reference](https://docs.example.cloud/logging/audit-reference)

## MITRE ATT&CK Mapping

**Tactics:** Persistence, Lateral Movement
**Techniques:**
- [T1078.004](https://attack.mitre.org/techniques/T1078/004/) - Valid Accounts: Cloud Accounts
- [T1563.002](https://attack.mitre.org/techniques/T1563/002/) - Remote Service Session Hijacking: Cloud Services