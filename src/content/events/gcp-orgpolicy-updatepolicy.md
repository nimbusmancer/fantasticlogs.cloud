---
title: OrgPolicy.UpdatePolicy
description: "Modifies a GCP Organization Policy constraint at project, folder, or organization scope."
tactics:
  - defense-impairment
techniques:
  - T1484
csp: GCP
service: GCP - Organization Policy
tags: ["GCP", "Organization Policy"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Organization Policy API v2 PolicySpec & Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact OrgPolicy v2 UpdatePolicy request/response fields await lab capture."
---

### Event

`google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy` (and `CreatePolicy` when first setting an override on a child folder or project) updates an Organization Policy constraint (`spec.rules`, `spec.inheritFromParent`, `spec.reset`) at organization, folder, or project level. High-impact preventive guardrails controlled here include `iam.disableServiceAccountKeyCreation`, `iam.disableServiceAccountKeyUpload`, `iam.allowedPolicyMemberDomains`, `compute.vmExternalIpAccess`, `compute.requireOsLogin`, `compute.disableSerialPortAccess`, and `storage.publicAccessPrevention`.

### Security Context

Weakening an Organization Policy constraint — overriding a boolean guardrail on a child project via `spec.rules[].enforce: false` or breaking inheritance on a list constraint via `spec.inheritFromParent: false` (e.g., `allowAll: true`) — strips away preventive security guardrails across the target scope (`T1484`, GCP direct parity with AWS `organizations:UpdatePolicy` and Azure `policyExemptions/write`). Attackers with `roles/orgpolicy.policyAdmin` routinely relax `disableServiceAccountKeyCreation` or `allowedPolicyMemberDomains` immediately before creating persistence keys or sharing resources externally.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: orgpolicy.googleapis.com` and `protoPayload.methodName: google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy` (monitor `OrgPolicy.CreatePolicy`, [OrgPolicy.DeletePolicy](/events/gcp-orgpolicy-deletepolicy/), and legacy v1 `cloudresourcemanager.googleapis.com` `SetOrgPolicy` as well). Admin Activity logs are always enabled in `_Required` at the project, folder, or organization where the policy was changed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the Organization Policy guardrail. |
| `protoPayload.resourceName` | Target scope and constraint name (`projects|folders|organizations/{id}/policies/{constraint}`). |
| `protoPayload.request.policy.spec.rules` | Updated enforcement rules (`enforce: false` overrides boolean constraints directly; `allowAll: true` or added values weaken list constraints). |
| `protoPayload.request.policy.spec.inheritFromParent`, `protoPayload.request.policy.spec.reset` | `inheritFromParent` applies **only to list constraints** (not boolean constraints—do not gate boolean guardrail detections on `inheritFromParent: false`); `spec.reset: true` reverts a scope to inherit parent enforcement (omitted in the override sample below). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `orgpolicy.policies.update` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/IaC client string, and modification time. |

### What to Investigate

1. Confirm the outcome and compare the relaxed constraint (`resourceName`) and scope (`organizations/*`, `folders/*`, `projects/*`) against approved governance exception tickets.
2. Inspect `spec.rules` (for `enforce: false` on boolean constraints such as `iam.disableServiceAccountKeyCreation` or `storage.publicAccessPrevention`, and `allowAll: true` / `inheritFromParent: false` on list constraints such as `iam.allowedPolicyMemberDomains` or `compute.vmExternalIpAccess`)—any unplanned relaxation is a high-severity guardrail bypass.
3. Search immediately after `timestamp` inside the relaxed scope for the exact abuse the guardrail previously prevented: [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), [storage.setIamPermissions](/events/gcp-storage-setiampermissions/), [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/), or [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/).
4. Check for companion [OrgPolicy.DeletePolicy](/events/gcp-orgpolicy-deletepolicy/) or [AccessContextManager.UpdateServicePerimeter](/events/gcp-accesscontextmanager-updateserviceperimeter/) events from the same principal.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` overrides the boolean constraint `iam.disableServiceAccountKeyCreation` on `projects/fantasticlogs-prod` by setting `spec.rules[].enforce: false` (`inheritFromParent` is valid only for list constraints and `spec.reset` is absent because this is an active override). Subsequent key creation is not shown in this policy-update record alone. Exact OrgPolicy v2 `spec` and `etag` fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.org-policies.set-policy invocation-id/90000000000000000000020000000022 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:25:14.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "orgpolicy.googleapis.com",
    "methodName": "google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/policies/iam.disableServiceAccountKeyCreation",
        "permission": "orgpolicy.policies.update",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/policies/iam.disableServiceAccountKeyCreation",
    "request": {
      "@type": "type.googleapis.com/google.cloud.orgpolicy.v2.UpdatePolicyRequest",
      "policy": {
        "name": "projects/fantasticlogs-prod/policies/iam.disableServiceAccountKeyCreation",
        "spec": {
          "rules": [
            {
              "enforce": false
            }
          ]
        }
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.cloud.orgpolicy.v2.Policy",
      "name": "projects/fantasticlogs-prod/policies/iam.disableServiceAccountKeyCreation",
      "spec": {
        "rules": [
          {
            "enforce": false
          }
        ],
        "updateTime": "2026-04-16T10:25:14.250000Z"
      }
    }
  },
  "insertId": "evt020000000022",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "orgpolicy.googleapis.com",
      "method": "google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy"
    }
  },
  "timestamp": "2026-04-16T10:25:14.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:25:14.610000Z"
}
```

### Sources

- [Organization Policy API v2: policies.patch](https://docs.cloud.google.com/resource-manager/docs/reference/orgpolicy/rest/v2/projects.policies/patch)
- [Organization Policy Audit Logging](https://docs.cloud.google.com/resource-manager/docs/organization-policy/audit-logging)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
