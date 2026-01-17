---
title: "CloudEvent"
description: "A critical cloud service event indicating potential unauthorized resource manipulation"
tactics: ["persistence", "lateral-movement"]
techniques: ["T1078.004", "T1563.002"]
csp: "CSP"
service: "CSP Service"
tags: ["CSP", "CSP Service", "Sample", "Resource Manipulation"]
---

## Overview

CloudEvent is triggered when a user or service principal performs a critical action within the cloud environment that modifies infrastructure or security configurations. This event provides visibility into changes that could impact the security posture of your cloud deployment.

**Severity**: High

## Security Context

Threat actors frequently abuse cloud service APIs to:
- Establish persistence by creating backdoor accounts or access mechanisms
- Move laterally between services and resources
- Modify security configurations to evade detection
- Exfiltrate data or disrupt operations

**Normal Use Cases:**
- Infrastructure deployments by DevOps teams during change windows
- Automated provisioning from approved CI/CD pipelines
- Scheduled maintenance activities from known IP ranges
- Expected service-to-service communications

**Suspicious Indicators:**
- Actions performed from unfamiliar IP addresses or geographic locations
- Operations during unusual hours (off-hours, weekends, holidays)
- Actions by dormant or service accounts that shouldn't have interactive access
- Rapid succession of configuration changes
- Actions following a recent credential compromise
- Operations from new or unfamiliar user agents
- Changes to security-critical resources (IAM, logging, networking)
- Activities that bypass normal approval workflows

## Log Source

Cloud Service Audit Logs

**Event Name**: `CloudEvent`

**Service**: `cloud.service.example`

## Detection

### CloudTrail Query (AWS Athena)
```sql
SELECT
    eventTime,
    userIdentity.principalId,
    eventName,
    sourceIPAddress,
    userAgent,
    requestParameters
FROM cloudtrail_logs
WHERE eventName = 'CloudEvent'
    AND errorCode IS NULL
    AND (
        -- Flag suspicious activities
        sourceIPAddress NOT IN ('10.0.0.0/8', '172.16.0.0/12')
        OR hour(eventTime) < 6 OR hour(eventTime) > 20
    )
ORDER BY eventTime DESC
LIMIT 100;
```

### Splunk Query
```spl
index=cloudlogs eventName=CloudEvent errorCode=success
| eval is_suspicious=if(NOT match(sourceIPAddress, "^(10\.|172\.16\.)") OR date_hour<6 OR date_hour>20, "true", "false")
| search is_suspicious="true"
| table _time, userIdentity.userName, sourceIPAddress, userAgent, requestParameters
| sort - _time
```

### Azure KQL Query
```kql
AzureActivity
| where OperationName == "CloudEvent"
| where ActivityStatus == "Succeeded"
| where TimeGenerated between (ago(24h)..now())
| where IPAddress !startswith "10." and IPAddress !startswith "172.16."
| project TimeGenerated, Caller, IPAddress, UserAgent, ResourceGroup
| order by TimeGenerated desc
```

### Detection Rules

**High Priority Alerts:**
- CloudEvent from unknown geographic location
- CloudEvent on production resources outside change windows
- CloudEvent by service account with interactive session
- Multiple CloudEvents in rapid succession (>10 in 5 minutes)

**Medium Priority Alerts:**
- CloudEvent during off-hours
- CloudEvent from new IP address
- CloudEvent followed by privilege escalation activities
- CloudEvent with unusual parameters

## Investigation Steps

When you detect a suspicious CloudEvent:

1. **Verify the user and context**
   - Contact the user or team to confirm they performed the action
   - Check if the IP address is expected (VPN, office, CI/CD pipeline)
   - Verify the timestamp matches a scheduled change window
   - Review the user agent for expected tools/services

2. **Review the specific action**
   ```sql
   -- Get detailed information about the event
   SELECT *
   FROM cloudtrail_logs
   WHERE eventID = '<event-id-from-alert>'
   ```
   - What resource was modified?
   - What parameters were changed?
   - Was the change successful?
   - Were there any error messages?

3. **Check for related activities**
   ```sql
   -- Get all actions by the same principal around the same time
   SELECT eventName, eventTime, sourceIPAddress, errorCode, resources
   FROM cloudtrail_logs
   WHERE userIdentity.principalId = '<principal-id>'
       AND eventTime BETWEEN '<event-time-minus-1h>' AND '<event-time-plus-1h>'
   ORDER BY eventTime ASC;
   ```

4. **Analyze for attack patterns**
   - Was this part of a credential access sequence?
   - Check for privilege escalation attempts
   - Look for data exfiltration indicators
   - Review for persistence mechanisms being established

5. **Assess impact**
   - What is the blast radius of the change?
   - Were any security controls disabled?
   - Was sensitive data accessed or exposed?
   - Are there compliance implications?

## Remediation

**If the action is unauthorized:**

1. **Immediately contain the threat**
   ```bash
   # Disable the compromised account
   cloud-cli iam disable-user --user-name <username>

   # Revoke active sessions
   cloud-cli iam revoke-sessions --user-name <username>

   # Disable API keys
   cloud-cli iam disable-api-keys --user-name <username>
   ```

2. **Revert unauthorized changes**
   ```bash
   # Get the previous configuration
   cloud-cli audit get-previous-state --resource-id <resource-id> --before-event <event-id>

   # Rollback to previous state
   cloud-cli resource restore --resource-id <resource-id> --snapshot-id <snapshot-id>
   ```

3. **Assess and remove persistence mechanisms**
   - Search for any backdoor accounts created
   - Review new API keys or service accounts
   - Check for modified roles or permissions
   - Examine network security group changes
   - Look for new scheduled tasks or automation

4. **Collect forensic evidence**
   ```bash
   # Export all logs for the time period
   cloud-cli logs export --start-time <time> --end-time <time> --output forensics.json

   # Take snapshots of affected resources
   cloud-cli resource snapshot --resource-id <resource-id> --reason "forensic-investigation"
   ```

5. **Rotate credentials**
   - Reset passwords for affected accounts
   - Rotate all API keys and access tokens
   - Update service account credentials
   - Rotate any secrets that may have been accessed

6. **Enhance monitoring**
   - Enable detailed logging for affected resources
   - Set up real-time alerts for the account
   - Implement stricter access controls
   - Review and update security policies

## Prevention Controls

### Access Control Policies

**1. Require MFA for sensitive operations**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyCloudEventWithoutMFA",
      "Effect": "Deny",
      "Action": "cloud:PerformEvent",
      "Resource": "*",
      "Condition": {
        "BoolIfExists": {
          "cloud:MultiFactorAuthPresent": "false"
        }
      }
    }
  ]
}
```

**2. Restrict access by IP range**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "cloud:PerformEvent",
      "Resource": "*",
      "Condition": {
        "NotIpAddress": {
          "cloud:SourceIp": [
            "203.0.113.0/24",
            "198.51.100.0/24"
          ]
        }
      }
    }
  ]
}
```

**3. Implement time-based access controls**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "cloud:PerformEvent",
      "Resource": "arn:cloud:resource:*:*:production/*",
      "Condition": {
        "DateGreaterThan": {"cloud:CurrentTime": "2024-01-01T20:00:00Z"},
        "DateLessThan": {"cloud:CurrentTime": "2024-01-01T06:00:00Z"}
      }
    }
  ]
}
```

### Monitoring & Alerting

**Set up CloudWatch/Azure Monitor alarms:**

```bash
# Create metric filter for CloudEvent
cloud-cli logs create-metric-filter \
  --log-group-name AuditLogs \
  --filter-name CloudEventOccurrences \
  --filter-pattern '{ $.eventName = "CloudEvent" }' \
  --metric-name CloudEventCount \
  --metric-namespace SecurityMetrics \
  --metric-value 1

# Create alarm for suspicious CloudEvents
cloud-cli monitoring create-alarm \
  --alarm-name SuspiciousCloudEvents \
  --alarm-description "Alert on CloudEvents from suspicious sources" \
  --metric-name CloudEventCount \
  --namespace SecurityMetrics \
  --statistic Sum \
  --period 300 \
  --threshold 5 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 1
```

### Additional Security Controls

1. **Enable advanced threat detection**
   - Cloud-native security services (GuardDuty, Security Center, Security Command Center)
   - Third-party CSPM tools

2. **Implement least privilege**
   - Regular access reviews
   - Just-in-time access for privileged operations
   - Separate accounts for different environments

3. **Use automation safely**
   - Restrict automation accounts to specific IP ranges
   - Implement approval workflows for production changes
   - Use immutable infrastructure where possible

4. **Enable comprehensive logging**
   - Ensure audit logs capture all API calls
   - Send logs to centralized SIEM
   - Implement log integrity monitoring
   - Retain logs according to compliance requirements

## Related Events

Events commonly seen in attack chains with CloudEvent:

**Before CloudEvent:**
- `AssumeRole` - Privilege escalation to gain permissions
- `GetCredentials` - Obtaining credentials for API access
- `ConsoleLogin` - Initial access to cloud environment
- `CreateAccessKey` - Establishing programmatic access

**After CloudEvent:**
- `CreateUser` - Establishing persistence with new account
- `PutRolePolicy` - Modifying permissions for backdoor access
- `ModifySecurityGroup` - Opening network access
- `DisableLogging` - Evading detection
- `ExfiltrateData` - Data theft
- `DeleteResource` - Covering tracks or causing impact

**Commonly Chained Together:**
1. `ConsoleLogin` → `CloudEvent` → `CreateAccessKey` → `ExfiltrateSecrets`
2. `AssumeRole` → `CloudEvent` → `ModifySecurityGroup` → `LaunchBackdoor`
3. `CreateAccessKey` → `CloudEvent` → `DisableLogging` → `DeleteAuditTrail`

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

**Key Fields to Monitor:**
- `eventName` - Type of action performed
- `userIdentity.userName` - Who performed the action
- `sourceIPAddress` - Origin of the request (critical for threat detection)
- `eventTime` - When it occurred (check against change windows)
- `requestParameters` - What was changed and how
- `responseElements.status` - Whether the action succeeded
- `userAgent` - Tool/SDK used (helps identify automation vs manual)
- `readOnly` - False indicates a write operation (higher risk)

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

**Procedures:**
- Adversaries may leverage CloudEvent actions to establish persistence mechanisms, such as creating backdoor accounts or modifying security configurations.
- Attackers can use valid credentials to perform authorized but malicious CloudEvent operations that enable lateral movement between cloud services and resources.
- Threat actors often chain CloudEvent with other techniques to maintain access, escalate privileges, and evade detection in cloud environments.