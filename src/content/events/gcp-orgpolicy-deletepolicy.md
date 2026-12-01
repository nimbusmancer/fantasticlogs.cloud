---
title: OrgPolicy.DeletePolicy
description: "Deletes a GCP Organization Policy constraint from an organization, folder, or project."
tactics:
  - defense-impairment
techniques:
  - T1484
csp: GCP
service: GCP - Organization Policy
tags: ["GCP", "Organization Policy"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact OrgPolicy v2 DeletePolicy audit fields await lab capture."
---

### Event

`google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy` removes an Organization Policy from an organization, folder, or project, reverting that resource to inherit from its parent (or to Google's unenforced default when deleted at the organization root).

### Security Context

Deleting an organization-wide security policy constraint (such as `iam.allowedPolicyMemberDomains`, `storage.publicAccessPrevention`, `iam.disableServiceAccountKeyCreation`, or `compute.requireOsLogin`) immediately strips that preventive control across every inheriting folder and project in the organization (`T1484`, GCP direct parity with AWS `organizations:DetachPolicy` and Azure `policyAssignments/delete`). Deleting a **project-level** override that had weakened a parent org policy can be benign hardening, so always check both the scope (`organizations/*` vs. `projects/*`) and the prior policy state.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: orgpolicy.googleapis.com` and `protoPayload.methodName: google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy` (logged at the organization, folder, or project where deletion occurred). Admin Activity logs are always enabled in `_Required`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deleting the Organization Policy. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Target scope and deleted constraint (`organizations/{org}/policies/{constraint}`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `orgpolicy.policies.delete` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/IaC client string (`gcloud.org-policies.delete`, Terraform). |
| `resource.labels.organization_id`, `timestamp`, `logName`, `insertId` | Owning org/folder/project, deletion time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and check whether deletion occurred at `organizations/*` / `folders/*` scope (removing org-wide guardrails) versus `projects/*` scope (potentially restoring parent inheritance).
2. Recover the prior policy rules from Cloud Asset Inventory or IaC state to verify whether effective security posture weakened.
3. Search immediately after `timestamp` across affected child projects for actions previously blocked by the deleted constraint (e.g., [storage.setIamPermissions](/events/gcp-storage-setiampermissions/) with `allUsers`, [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/) with external domains, or [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/)).
4. Correlate companion [OrgPolicy.UpdatePolicy](/events/gcp-orgpolicy-updatepolicy/) and [AccessContextManager.UpdateServicePerimeter](/events/gcp-accesscontextmanager-updateserviceperimeter/) events from the same principal.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deletes organization-level guardrail `iam.allowedPolicyMemberDomains` on `organizations/555123456789`, allowing external domains and personal `@gmail.com` accounts to be added to IAM policies across inheriting projects. Subsequent external IAM bindings are not shown here. Exact optional fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.org-policies.delete invocation-id/90000000000000000000020000000023 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T10:29:40.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "orgpolicy.googleapis.com",
    "methodName": "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy",
    "authorizationInfo": [
      {
        "resource": "organizations/555123456789/policies/iam.allowedPolicyMemberDomains",
        "permission": "orgpolicy.policies.delete",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "organizations/555123456789/policies/iam.allowedPolicyMemberDomains",
    "request": {
      "@type": "type.googleapis.com/google.cloud.orgpolicy.v2.DeletePolicyRequest",
      "name": "organizations/555123456789/policies/iam.allowedPolicyMemberDomains"
    },
    "response": {
      "@type": "type.googleapis.com/google.protobuf.Empty"
    }
  },
  "insertId": "evt020000000023",
  "resource": {
    "type": "organization",
    "labels": {
      "organization_id": "555123456789"
    }
  },
  "timestamp": "2026-04-16T10:29:40.310000Z",
  "severity": "NOTICE",
  "logName": "organizations/555123456789/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:29:40.610000Z"
}
```

### Sources

- [Organization Policy API v2: organizations.policies.delete](https://docs.cloud.google.com/resource-manager/docs/reference/orgpolicy/rest/v2/organizations.policies/delete)
- [Organization Policy Audit Logging](https://docs.cloud.google.com/resource-manager/docs/organization-policy/audit-logging)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
