---
title: compute.instances.list
description: "Enumerates Compute Engine VM instances, network interfaces, metadata, and attached service accounts."
tactics:
  - discovery
techniques:
  - T1580
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact compute.instances.list ADMIN_READ audit fields await lab capture."
---

### Event

`v1.compute.instances.list` (and project-wide `v1.compute.instances.aggregatedList`) enumerates Compute Engine VMs in a zone or across all zones, returning instance names, IPs, network tags, custom metadata (potentially exposing cleartext secrets placed in `startup-script`), and attached service accounts.

### Security Context

Listing Compute Engine instances is a primary infrastructure discovery action (`T1580`, GCP parity with AWS `ec2:DescribeInstances`) used to identify high-value targets for SSH key injection ([compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/)), IAP tunneling ([iap.AuthorizeUser](/events/gcp-iap-authorizeuser/)), disk snapshotting ([compute.snapshots.insert](/events/gcp-compute-snapshots-insert/)), or scraping sensitive values left in instance metadata. Monitoring tools and the Cloud Console invoke this API continuously, so prioritize unusual callers, external IPs, and multi-zone sweeps correlated with IAM/secret discovery.

### Log Source

Google Cloud Audit Logs (**Data Access — `ADMIN_READ`**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.instances.list` (also monitor `v1.compute.instances.aggregatedList`, which `gcloud compute instances list` uses when no `--zones` filter is supplied). **Critical blind spot:** Compute Engine `ADMIN_READ` Data Access logs are **disabled by default** — enable `ADMIN_READ` for `compute.googleapis.com` (beware volume from monitoring agents) and hold `roles/logging.privateLogViewer` to view `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity enumerating Compute Engine VMs. |
| `protoPayload.resourceName`, `resource.labels.project_id` | Target project and zone scope (`zones/{zone}/instances`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `compute.instances.list` permission and any denial status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/SDK client string (`gcloud.compute.instances.list`, recon scripts). |
| `timestamp`, `logName`, `insertId` | Discovery time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Baseline normal monitoring/IaC callers (`compute.instances.list` / `aggregatedList` is noisy in active environments) and alert on first-seen human accounts, external IPs, or compromised workload service accounts.
2. Search immediately after `timestamp` for follow-on VM abuse: [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), [compute.instances.setServiceAccount](/events/gcp-compute-instances-setserviceaccount/), [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/), [compute.snapshots.insert](/events/gcp-compute-snapshots-insert/), or [iap.AuthorizeUser](/events/gcp-iap-authorizeuser/).
3. Check whether any listed VMs store plaintext secrets inside custom metadata (`startup-script` / environment variables), since `compute.instances.list` returns full custom metadata values to callers.
4. Correlate parallel discovery calls from the same identity: [google.iam.admin.v1.ListServiceAccounts](/events/gcp-iam-listserviceaccounts/), [SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/), and [storage.buckets.list](/events/gcp-storage-buckets-list/).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` lists Compute Engine instances in `us-central1-a` of `fantasticlogs-prod`. Returned VM definitions and custom metadata are omitted from Cloud Audit Logs. Exact optional field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.instances.list invocation-id/90000000000000000000020000000005 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:13:27.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.instances.list",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/zones/us-central1-a",
        "permission": "compute.instances.list",
        "granted": true,
        "resourceAttributes": {
          "service": "compute",
          "name": "projects/fantasticlogs-prod/zones/us-central1-a/instances",
          "type": "compute.instances"
        }
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances",
    "request": {
      "@type": "type.googleapis.com/compute.instances.list"
    }
  },
  "insertId": "evt020000000005",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": ""
    }
  },
  "timestamp": "2026-04-16T08:13:27.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T08:13:27.610000Z"
}
```

### Sources

- [Compute Engine API: instances.list](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/list)
- [Compute Engine Audit Logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
