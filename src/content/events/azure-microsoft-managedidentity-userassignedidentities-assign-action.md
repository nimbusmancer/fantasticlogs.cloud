---
title: Microsoft.ManagedIdentity/userAssignedIdentities/assign/action
description: "Authorizes attaching an existing user-assigned managed identity to a resource."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
csp: Azure
service: Azure - Managed Identity
tags: ["Azure", "Managed Identity"]
reviewNote: "Documentation reviewed: October 5, 2026. Samples are synthetic illustrations, not captured production logs or lab-validated fixtures."
---

### Event

This is an RBAC assignment permission on the identity, not a standalone VM assignment endpoint. Attaching an identity to a VM also requires write access to the VM and changes its top-level identity configuration. Assignment makes the identity available to the workload; it does not create new role grants on other resources.

### Security Context

Attaching a more privileged identity to an attacker-controlled workload can support account manipulation (T1098), if the workload can obtain and use its tokens. The identity name alone does not establish its grants, workload control, or successful token use.

### Log Source

The assign/action label is an authorization permission. Do not assume every attachment emits a separate Activity Log record under that name. Inspect the target provider’s write operation (for a VM, Microsoft.Compute/virtualMachines/write) and the actual identity configuration. This sample deliberately shows API configuration rather than an unverified audit event.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `method, url` | Illustrative target-resource PATCH endpoint, not a logged event wrapper. |
| `body.identity.type` | UserAssigned in this example; preserve other identities when assessing real changes. |
| `body.identity.userAssignedIdentities` | Attached identity resource IDs; resolve their effective grants separately. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with the approved workflow.
2. Verify both resource-write and identity-assignment authority and compare the VM’s previous/new identity configuration.
3. Resolve the identity’s service-principal ID and actual role assignments, scopes, and access restrictions.
4. Correlate resource-write records, managed-identity sign-ins where available, and target-service activity before asserting privilege escalation.

### Sample Event

**Synthetic scenario.** This is an illustrative VM PATCH request, not a claimed assign/action Activity Log record. It attaches an existing identity using the documented top-level identity shape; no response, token request, or effective grant is shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "method": "PATCH",
  "url": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001?api-version=2024-03-01",
  "body": {
    "identity": {
      "type": "UserAssigned",
      "userAssignedIdentities": {
        "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/umi-graphorn-admin": {}
      }
    }
  }
}
```

### Sources

- [Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq)
- [Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-configure-managed-identities)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
