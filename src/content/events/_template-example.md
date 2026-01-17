---
title: "ConsoleLogin (Example Template)"
description: "An IAM user successfully authenticated to the AWS Management Console"
tactics: ["initial-access", "persistence"]
techniques: ["T1078.004"]
csp: "AWS"
service: "AWS IAM"
tags: ["AWS", "IAM", "Console", "Authentication"]
---

## Overview

The ConsoleLogin event is generated when an IAM user or root account successfully authenticates to the AWS Management Console. This event is recorded in CloudTrail and provides visibility into who is accessing the AWS environment through the web interface.

**Severity**: Medium to High (context dependent)

## Security Context

Threat actors commonly abuse stolen credentials to gain initial access to cloud environments via console login. Once authenticated, attackers can:
- Enumerate cloud resources and permissions
- Escalate privileges by creating new access keys or modifying policies
- Establish persistence mechanisms
- Move laterally to other services

**Normal Use Cases:**
- Legitimate administrators accessing the console during business hours
- Automated monitoring from known IP ranges
- Expected geographic locations for your team

**Suspicious Indicators:**
- Console login from unfamiliar IP addresses or countries
- Login during unusual hours (off-hours, weekends, holidays)
- Login without MFA when it should be required
- Multiple failed login attempts followed by success
- Login followed immediately by privilege escalation activities
- Impossible travel (logins from distant locations in short time)
- New user agents or devices
- Login to dormant or service accounts

## Log Source

AWS CloudTrail

**Event Name**: `ConsoleLogin`

**Service**: `signin.amazonaws.com`

## Detection

### CloudTrail Query (AWS Athena)
```sql
SELECT
    eventTime,
    userIdentity.principalId,
    sourceIPAddress,
    userAgent,
    responseElements.ConsoleLogin
FROM cloudtrail_logs
WHERE eventName = 'ConsoleLogin'
    AND errorCode IS NULL
    AND (
        -- Flag suspicious logins
        userIdentity.mfaAuthenticated = 'false'
        OR hour(eventTime) < 6 OR hour(eventTime) > 20
    )
ORDER BY eventTime DESC
LIMIT 100;
```

### Splunk Query
```spl
index=cloudtrail eventName=ConsoleLogin errorCode=success
| eval is_suspicious=if(userIdentity.mfaAuthenticated="false" OR date_hour<6 OR date_hour>20, "true", "false")
| search is_suspicious="true"
| table _time, userIdentity.userName, sourceIPAddress, userAgent
```

### Detection Rules

**High Priority Alerts:**
- ConsoleLogin without MFA
- ConsoleLogin from new geographic location
- ConsoleLogin after multiple failed attempts
- ConsoleLogin to privileged account (root, admin)

**Medium Priority Alerts:**
- ConsoleLogin during off-hours
- ConsoleLogin from new IP address
- ConsoleLogin followed by CreateAccessKey within 5 minutes

## Investigation Steps

When you detect a suspicious ConsoleLogin event:

1. **Verify the user and context**
   - Contact the user to confirm they logged in
   - Check if the IP address is expected (VPN, office, home)
   - Verify the timestamp matches when they would be working

2. **Review subsequent activities**
   ```sql
   -- Get all actions after the login
   SELECT eventName, eventTime, sourceIPAddress, errorCode
   FROM cloudtrail_logs
   WHERE userIdentity.principalId = '<principal-id-from-login>'
       AND eventTime > '<login-time>'
   ORDER BY eventTime ASC
   LIMIT 100;
   ```

3. **Check for privilege escalation**
   - Look for CreateAccessKey, CreateUser, PutUserPolicy events
   - Check for AssumeRole to privileged roles
   - Review any IAM policy modifications

4. **Analyze the session**
   - Review session duration
   - Check for data access or exfiltration
   - Look for resource creation (EC2, Lambda, etc.)

## Remediation

**If the login is unauthorized:**

1. **Immediately disable the compromised user**
   ```bash
   aws iam delete-login-profile --user-name <username>
   aws iam update-access-key --access-key-id <key-id> --status Inactive --user-name <username>
   ```

2. **Revoke active sessions**
   ```bash
   # Attach policy to deny all actions
   aws iam attach-user-policy --user-name <username> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
   ```

3. **Reset credentials**
   - Force password reset
   - Rotate all access keys for the user
   - Review and rotate any secrets accessed during the session

4. **Review and rollback changes**
   - Identify all actions taken by the compromised account
   - Delete unauthorized resources
   - Revert policy changes
   - Remove any backdoors (new users, roles, access keys)

5. **Enable additional monitoring**
   - Set up GuardDuty if not already enabled
   - Create CloudWatch alarms for the account
   - Review CloudTrail for complete activity history

## Prevention Controls

### AWS Controls

**1. Enforce MFA for console access**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllExceptListedIfNoMFA",
      "Effect": "Deny",
      "NotAction": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:ListMFADevices",
        "iam:ListUsers",
        "iam:ListVirtualMFADevices",
        "iam:ResyncMFADevice",
        "sts:GetSessionToken"
      ],
      "Resource": "*",
      "Condition": {
        "BoolIfExists": {
          "aws:MultiFactorAuthPresent": "false"
        }
      }
    }
  ]
}
```

**2. Restrict console access by IP (SCP)**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "NotIpAddress": {
          "aws:SourceIp": [
            "203.0.113.0/24",
            "198.51.100.0/24"
          ]
        }
      }
    }
  ]
}
```

**3. CloudWatch Alarm for console logins**
```bash
# Create metric filter
aws logs put-metric-filter \
  --log-group-name CloudTrail/logs \
  --filter-name ConsoleSignInFailures \
  --filter-pattern '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }' \
  --metric-transformations \
    metricName=ConsoleSignInFailureCount,metricNamespace=CloudTrailMetrics,metricValue=1

# Create alarm
aws cloudwatch put-metric-alarm \
  --alarm-name ConsoleSignInFailures \
  --alarm-description "Alarm for multiple console login failures" \
  --metric-name ConsoleSignInFailureCount \
  --namespace CloudTrailMetrics \
  --statistic Sum \
  --period 300 \
  --threshold 3 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 1
```

**4. Enable AWS GuardDuty**
- Detects unusual login patterns automatically
- Alerts on compromised credentials
- Identifies anomalous API calls

### Monitoring & Alerting

Set up alerts for:
- ConsoleLogin without MFA
- ConsoleLogin from new country/ASN
- ConsoleLogin to root account
- ConsoleLogin outside business hours
- Multiple failed ConsoleLogin followed by success

## Related Events

Events commonly seen in attack chains with ConsoleLogin:

**Before ConsoleLogin:**
- `GetSigninToken` - Obtaining federation token for console access
- `PasswordRecoveryRequested` - Attacker attempting password reset

**After ConsoleLogin:**
- `CreateAccessKey` - Establishing programmatic access
- `CreateLoginProfile` - Creating new user for persistence
- `PutUserPolicy` - Privilege escalation
- `AssumeRole` - Lateral movement
- `GetSecretValue` - Credential theft
- `CreateRole` - Persistence mechanism

## Sample Event

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDACKCEVSQ6C2EXAMPLE",
    "arn": "arn:aws:iam::123456789012:user/alice",
    "accountId": "123456789012",
    "userName": "alice"
  },
  "eventTime": "2024-01-15T14:23:45Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "ConsoleLogin",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.42",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
  "requestParameters": null,
  "responseElements": {
    "ConsoleLogin": "Success"
  },
  "additionalEventData": {
    "LoginTo": "https://console.aws.amazon.com/console/home?region=us-east-1",
    "MobileVersion": "No",
    "MFAUsed": "Yes"
  },
  "eventID": "3d1d6e7f-8c2a-4b3e-9f1d-a2b3c4d5e6f7",
  "eventType": "AwsConsoleSignIn",
  "recipientAccountId": "123456789012"
}
```

**Key Fields to Monitor:**
- `responseElements.ConsoleLogin` - Success/Failure status
- `additionalEventData.MFAUsed` - Whether MFA was used
- `sourceIPAddress` - Origin of login
- `userAgent` - Browser/device information
- `eventTime` - Timestamp for correlation

## References

- [AWS CloudTrail Event Reference - Console Sign-in Events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [MITRE ATT&CK T1078.004 - Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [AWS Security Best Practices - IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [AWS GuardDuty Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)

## MITRE ATT&CK Mapping

**Tactics:** Initial Access, Persistence

**Techniques:**
- [T1078.004](https://attack.mitre.org/techniques/T1078/004/) - Valid Accounts: Cloud Accounts

**Procedures:**
- Adversaries may obtain and abuse credentials of existing cloud accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.
