---
title: iap.AuthorizeUser
description: "Authorizes an Identity-Aware Proxy (IAP) TCP tunnel or HTTPS request to a private VM or backend."
tactics:
  - lateral-movement
techniques:
  - T1021.008
csp: GCP
service: GCP - Identity-Aware Proxy
tags: ["GCP", "IAP"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact iap.googleapis.com AuthorizeUser TCP-tunnel fields await lab capture."
---

### Event

`AuthorizeUser` on `iap.googleapis.com` records Identity-Aware Proxy (IAP) authorization checks when a caller opens an IAP TCP forwarding tunnel (`gcloud compute ssh --tunnel-through-iap` or `gcloud compute start-iap-tunnel`, checking `iap.tunnelInstances.accessViaIAP`) or accesses an IAP-protected web application. IAP TCP tunneling allows SSH, RDP, and arbitrary port forwarding directly into private-subnet Compute Engine VMs with **no external IP address**.

### Security Context

Abusing IAP TCP forwarding lets an attacker with valid GCP credentials (`roles/iap.tunnelResourceAccessor`) pivot directly into private internal VMs (`T1021.008`, GCP parity with AWS `ssm:StartSession` and `ec2-instance-connect:OpenTunnel`) without triggering external firewall modifications ([compute.firewalls.patch](/events/gcp-compute-firewalls-patch/)) or public IP assignment ([compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/)). Engineers use IAP tunnels legitimately every day, so focus on unexpected callers, service accounts opening SSH tunnels, off-hours sessions, or denied probing bursts (`status.code != 0`).

### Log Source

Google Cloud Audit Logs (**Data Access**, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iap.googleapis.com` and `protoPayload.methodName: AuthorizeUser` (filter `protoPayload.authorizationInfo.permission="iap.tunnelInstances.accessViaIAP"` to isolate VM TCP/SSH tunnels). **Critical blind spot:** `iap.googleapis.com` Data Access logs are **disabled by default** — enable **`DATA_READ` and `DATA_WRITE`** (plus `ADMIN_READ` for policy reads) for `iap.googleapis.com`, and hold `roles/logging.privateLogViewer` to inspect `_Default`. IAP logs record tunnel authorization only, never commands typed inside SSH/RDP sessions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity establishing the IAP tunnel or accessing the IAP backend. |
| `protoPayload.resourceName`, `resource.labels.instance_id` | Target private VM instance (for `gce_instance` tunnels; `iap_tunnel`, IP/FQDN destination groups, and `iap_web` backends use different resource types and labels). |
| `protoPayload.authorizationInfo` | Checked `iap.tunnelInstances.accessViaIAP` (or `iap.tunnelDestGroups.accessViaIAP`) permission and `granted` status. |
| `protoPayload.status` | Empty `{}` on allowed tunnel; non-zero integer `status.code` (e.g., `7` for `PERMISSION_DENIED`, `16` for `UNAUTHENTICATED`) plus `status.message` on blocked probing attempts. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and client string (`gcloud.compute.ssh`, `start-iap-tunnel`). |
| `resource.labels.zone`, `timestamp`, `logName`, `insertId` | VM zone (on `gce_instance` logs), tunnel start time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm `authorizationInfo[].granted: true` and verify whether `principalEmail` and `callerIp` are expected to tunnel into the targeted private VM — service accounts opening IAP tunnels are especially anomalous.
2. Search immediately before `timestamp` for SSH key setup: [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/), or IAM grants of `roles/iap.tunnelResourceAccessor` / `roles/compute.osAdminLogin` ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)).
3. Correlate guest `sshd` / Windows Event 4624 authentication logs on the target VM (showing source IP from Google's IAP range `35.235.240.0/20`) and host EDR telemetry to see what commands ran inside the tunnel.
4. Check for parallel serial-console access ([google.ssh-serialport.v1.connect](/events/gcp-google-ssh-serialport-v1-connect/)) or IAM token theft ([iamcredentials.GenerateIdToken](/events/gcp-iamcredentials-generateidtoken/)).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` is authorized by IAP (`iap.tunnelInstances.accessViaIAP`) to open a TCP forwarding tunnel to private VM `demiguise-infer-001` (recorded by numeric `instance_id` `6100000000000000011` in `us-central1-a`). Because IAP audit logs do not record SSH authentication outcomes or shell transcripts, guest OS logs must be correlated separately. Exact `iap.googleapis.com` TCP-tunnel `requestMetadata` and `resource` fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "status": {},
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.compute.start-iap-tunnel invocation-id/90000000000000000000020000000018 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64)",
      "requestAttributes": {
        "time": "2026-04-16T09:42:15.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iap.googleapis.com",
    "methodName": "AuthorizeUser",
    "authorizationInfo": [
      {
        "resource": "projects/555123456789/iap_tunnel/zones/us-central1-a/instances/6100000000000000011",
        "permission": "iap.tunnelInstances.accessViaIAP",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/555123456789/iap_tunnel/zones/us-central1-a/instances/6100000000000000011"
  },
  "insertId": "evt020000000018",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000011"
    }
  },
  "timestamp": "2026-04-16T09:42:15.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T09:42:15.610000Z"
}
```

### Sources

- [Identity-Aware Proxy: Using IAP for TCP Forwarding](https://cloud.google.com/iap/docs/using-tcp-forwarding)
- [Identity-Aware Proxy Audit Logging](https://cloud.google.com/iap/docs/audit-logging)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
