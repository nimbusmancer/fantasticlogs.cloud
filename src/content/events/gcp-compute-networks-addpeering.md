---
title: compute.networks.addPeering
description: "Peers a Google Cloud VPC network with another VPC—potentially across different GCP projects or external organizations."
tactics:
  - defense-impairment
techniques:
  - T1599
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine", "VPC", "Networking"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Compute Engine Audit Logging & networks.addPeering docs; MITRE ATT&CK v19.1). Sample is synthetic; Compute Engine v1.compute.networks.addPeering LRO request.networkPeering serialization awaits lab capture."
---

### Event

Adds a VPC Network Peering connection (`v1.compute.networks.addPeering`) linking a local VPC network to a peer VPC network (`request.networkPeering.network`), which can reside in a completely different GCP project or external Google Cloud organization. Peering becomes active as soon as the peer VPC configures a reciprocal peering entry, allowing RFC 1918 private-IP traffic to flow directly over Google's backbone—with optional `exportCustomRoutes: true` and `importCustomRoutes: true` route exchange.

### Security Context

Peering a production VPC to an attacker-controlled external GCP project bridges isolated private networks (`T1599`), enabling private RFC 1918 routing over Google's backbone that bypasses Cloud NAT, internet gateways, and external egress proxies—completing 3-cloud VPC peering parity alongside AWS `CreateVpcPeeringConnection` and Azure `virtualNetworkPeerings/write`. Because VPC peering is rare and controlled centrally, **any** `networkPeering.network` referencing a project outside your GCP Organization is a critical alert.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: compute.googleapis.com` and `protoPayload.methodName: v1.compute.networks.addPeering` (monitor `updatePeering` as well). Because Compute Engine VPC peering is an asynchronous Long-Running Operation (LRO), correlate `operation.id` from the initial `operation.first: true` (`RUNNING`) record to the completion `operation.last: true` (`DONE`) record to verify peering succeeded and was not asynchronously rejected (for example, by `constraints/compute.restrictVpcPeering` or overlapping subnet CIDRs).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Establishes VPC network peering (`v1.compute.networks.addPeering`). |
| `protoPayload.resourceName` | Local victim VPC network being bridged (`projects/<project>/global/networks/<vpc>`). |
| `protoPayload.request.networkPeering.network` | Full resource URI of the peer VPC—inspect the peer `projects/<peer-project>` ID for external/unauthorized projects! |
| `protoPayload.request.networkPeering.exportCustomRoutes` | Reveals whether custom/on-prem VPN/Interconnect routes are also exposed to the peer VPC (`importCustomRoutes` too). |
| `operation.id`, `operation.first` | Compute Engine LRO correlation ID (`operation.producer: "compute.googleapis.com"`); follow to `operation.last: true` (`DONE`) to verify completion vs. Org Policy or CIDR-overlap errors. |
| `protoPayload.authenticationInfo.principalEmail` | Principal adding the peering; verify against network IaC service accounts. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the peering request; correlate with `callerSuppliedUserAgent`. |

### What to Investigate

1. Correlate `operation.id` to its `operation.last: true` (`DONE`) record to verify peering completed (rather than failing asynchronously under `constraints/compute.restrictVpcPeering` or CIDR overlap), and check the peer project ID inside `request.networkPeering.network` against your GCP Organization project inventory—any external project warrants immediate disconnection.
2. Check for companion network/perimeter tampering: [compute.routes.insert](/events/gcp-compute-routes-insert/), [compute.firewalls.insert](/events/gcp-compute-firewalls-insert/), [VPC-SC perimeter updates](/events/gcp-accesscontextmanager-updateserviceperimeter/), and [OrgPolicy.UpdatePolicy](/events/gcp-orgpolicy-updatepolicy/) (bypassing `constraints/compute.restrictVpcPeering`).
3. Inspect VPC Flow Logs on subnets inside the local VPC for RFC 1918 traffic targeting the peer VPC's address space.
4. Remove unauthorized peerings (`removePeering`) immediately and enforce the `constraints/compute.restrictVpcPeering` Organization Policy restricting peering strictly to your own GCP Organization.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` starts peering (`operation.first: true`, `status: RUNNING`) `prod-shared-vpc` with an external attacker-controlled project's VPC (`projects/malfoy-ext-proj/global/networks/exfil-vpc`) with `exportCustomRoutes: true`. Completion (`operation.last: true`) is not shown in this start record. Exact Compute Engine LRO fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.compute.networks.peerings.create python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:55:44.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "compute.googleapis.com",
    "methodName": "v1.compute.networks.addPeering",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/global/networks/prod-shared-vpc",
        "permission": "compute.networks.addPeering",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/global/networks/prod-shared-vpc",
    "request": {
      "@type": "type.googleapis.com/compute.networks.addPeering",
      "networkPeering": {
        "name": "peer-ext-staging",
        "network": "projects/malfoy-ext-proj/global/networks/exfil-vpc",
        "exchangeSubnetRoutes": true,
        "exportCustomRoutes": true,
        "importCustomRoutes": false
      }
    },
    "response": {
      "@type": "type.googleapis.com/operation",
      "name": "operation-1776336944320-61b2c3d4e5f61-90a1b2c4",
      "operationType": "addPeering",
      "status": "RUNNING",
      "insertTime": "2026-04-16T10:55:44.320000Z"
    },
    "status": {}
  },
  "insertId": "evt030000000018",
  "resource": {
    "type": "gce_network",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "network_id": "7123456789012345678"
    }
  },
  "timestamp": "2026-04-16T10:55:44.320000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776336944320-61b2c3d4e5f61-90a1b2c4",
    "producer": "compute.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:55:44.890000Z"
}
```

### Sources

- [Google Compute Engine API: networks.addPeering](https://cloud.google.com/compute/docs/reference/rest/v1/networks/addPeering)
- [Google Cloud VPC: VPC Network Peering overview](https://cloud.google.com/vpc/docs/vpc-peering)
- [MITRE ATT&CK T1599](https://attack.mitre.org/techniques/T1599/)
