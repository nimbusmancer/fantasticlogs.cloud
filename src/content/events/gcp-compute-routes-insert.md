---
title: compute.routes.insert
description: "Inserts a custom static route into a Google Cloud VPC network, enabling egress firewall bypass or traffic redirection."
tactics:
  - defense-impairment
techniques:
  - T1599
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine", "VPC", "Routing"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Compute Engine routes.insert API & audit logging docs; MITRE ATT&CK v19.1). Sample is synthetic; Compute Engine v1.compute.routes.insert request/response LRO fields await lab capture."
---

### Event

Creates a custom static route (`v1.compute.routes.insert`) inside a Google Cloud VPC network, matching packets destined for `destRange` (and optional VM network `tags`) and forwarding them via `nextHopGateway` (such as `default-internet-gateway`), `nextHopInstance`, `nextHopIp`, `nextHopIlb`, or `nextHopVpnTunnel` at a chosen `priority` (lower numeric priority wins over higher-priority routes).

### Security Context

Inserting a higher-priority or more-specific VPC route bridges network boundaries and bypasses centralized NVA inspection appliances or proxy routing (`T1599`), completing 3-cloud VPC-routing coverage alongside AWS `CreateRoute` and Azure `routeTables/routes/write`. An attacker with `compute.routes.create` and `compute.networks.updatePolicy` on the target VPC network can insert a route with `priority: 100` pointing a specific exfiltration CIDR straight to `default-internet-gateway`—or redirect internal workload traffic through an attacker-controlled GCE VM (`nextHopInstance`)—without deleting the existing `0.0.0.0/0` inspection route. Production VPC routes are typically static under IaC, making ad-hoc `compute.routes.insert` calls high-signal alerts.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.routes.insert` (monitor `v1.compute.routes.delete` as well). Because Compute Engine route insertion is a long-running operation (LRO), correlate `operation.id` from the initial `operation.first: true` (`RUNNING`) record to the completion `operation.last: true` (`DONE`) record before concluding the route took effect.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | VPC custom static route insertion (`v1.compute.routes.insert`). |
| `protoPayload.request.destRange` | Destination CIDR hijacked or bypassed (`0.0.0.0/0` or specific external C2/exfil CIDR). |
| `protoPayload.request.nextHopGateway` | Next-hop destination (watch `default-internet-gateway`, `nextHopInstance`, `nextHopIp`, or `nextHopVpnTunnel`). |
| `protoPayload.request.priority` | Route precedence (low numeric priority such as `100` overrides default `1000` firewall-appliance routes). |
| `protoPayload.request.network` | Target VPC network whose routing table was modified. |
| `operation.id`, `operation.first` | Compute Engine LRO correlation ID; follow to the matching `operation.last: true` record to confirm completion. |
| `protoPayload.authenticationInfo.principalEmail` | Actor inserting the route; verify against network Terraform pipelines. |

### What to Investigate

1. Confirm route insertion succeeded by correlating `operation.id` to its `operation.last: true` (`DONE`) record, then inspect `request.destRange`, `request.priority`, `request.tags`, and the next-hop field (`nextHopGateway` vs. `nextHopInstance`/`nextHopIp`) to determine whether centralized egress inspection was bypassed.
2. Check for companion VPC network tampering: [compute.networks.addPeering](/events/gcp-compute-networks-addpeering/), [compute.firewalls.insert](/events/gcp-compute-firewalls-insert/), [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/), and [compute.instances.addAccessConfig](/events/gcp-compute-instances-addaccessconfig/).
3. Review VPC Flow Logs for traffic matching `destRange` during the active route window.
4. Delete unauthorized routes (`v1.compute.routes.delete`) and restrict `roles/compute.networkAdmin` via IaC-only principals.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` inserts a high-priority (`priority: 100`) VPC route (`route-bypass-egress`) on `prod-shared-vpc` directing `203.0.113.0/24` straight out `default-internet-gateway` around the NVA inspection appliance. Exact Compute Engine LRO fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.compute.routes.create python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:53:12.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.routes.insert",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/global/routes/route-bypass-egress",
        "permission": "compute.routes.create",
        "granted": true
      },
      {
        "resource": "projects/fantasticlogs-prod/global/networks/prod-shared-vpc",
        "permission": "compute.networks.updatePolicy",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/routes/route-bypass-egress",
    "request": {
      "@type": "type.googleapis.com/compute.routes.insert",
      "name": "route-bypass-egress",
      "network": "projects/fantasticlogs-prod/global/networks/prod-shared-vpc",
      "destRange": "203.0.113.0/24",
      "priority": 100,
      "nextHopGateway": "projects/fantasticlogs-prod/global/gateways/default-internet-gateway"
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "name": "operation-1776336792310-61b2c3d4e5f60-90a1b2c3",
      "operationType": "insert",
      "status": "RUNNING",
      "insertTime": "2026-04-16T10:53:12.310000Z"
    },
    "status": {}
  },
  "insertId": "evt030000000017",
  "resource": {
    "type": "gce_route",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "route_id": "8123456789012345678"
    }
  },
  "timestamp": "2026-04-16T10:53:12.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776336792310-61b2c3d4e5f60-90a1b2c3",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:53:12.820000Z"
}
```

### Sources

- [Google Compute Engine API: routes.insert](https://cloud.google.com/compute/docs/reference/rest/v1/routes/insert)
- [Google Cloud VPC: Routes overview](https://cloud.google.com/vpc/docs/routes)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
