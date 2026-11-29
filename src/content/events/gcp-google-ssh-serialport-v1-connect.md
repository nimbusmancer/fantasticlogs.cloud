---
title: google.ssh-serialport.v1.connect
description: "Records an interactive SSH connection to a Compute Engine VM's serial console gateway."
tactics:
  - lateral-movement
techniques:
  - T1021.004
  - T1021.008
csp: GCP
service: GCP - SSH Serial Port
tags: ["GCP", "SSH Serial Port"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact ssh-serialport logName stream and SerialConsoleSessionBegin fields await lab capture."
---

### Event

`google.ssh-serialport.v1.connect` records an interactive SSH session initiated through Google's serial console gateway (`ssh-serialport.googleapis.com`, port `9600`) to a Compute Engine VM's serial port (`SerialPort/1`). Connecting requires serial-port access enabled on the VM/project (`serial-port-enable: TRUE` and not blocked by `constraints/compute.disableSerialPortAccess`) plus a valid authorized SSH key; reaching the serial console still requires guest OS login credentials if the guest prompts for authentication.

### Security Context

Because interactive serial console connections terminate on Google's infrastructure rather than a VPC network interface, standard VPC ingress firewall rules and private-only VM boundaries cannot block them — making unauthorized serial-console access a stealthy cloud-native VM access path (`T1021.008`, `T1021.004`). Reaching the serial port does not by itself prove guest shell login or command execution; guest console logs and OS auth telemetry are required.

### Log Source

Google Cloud Audit Logs with `protoPayload.serviceName: ssh-serialport.googleapis.com` and `protoPayload.methodName: google.ssh-serialport.v1.connect` (paired with `google.ssh-serialport.v1.disconnect` sharing the same `operation.id`). Verify the exact `logName` stream (`cloudaudit.googleapis.com%2Factivity` vs. `system_event` / `data_access`) in your environment against a captured session; the audit record captures session lifecycle and gateway auth only, not typed commands.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Authenticated GCP identity (where present) associated with the serial-console connection. |
| `protoPayload.resourceName` | Target VM and serial port (`projects/{project}/zones/{zone}/instances/{instance}/SerialPort/1`). |
| `protoPayload.request.username` | Linux/SSH username presented to the serial-console gateway. |
| `protoPayload.status.message` | Gateway connection result (`Connection succeeded.` vs. rejection/failure reason). |
| `operation.id`, `operation.first` | Session correlation ID linking `connect` (`first: true`) to `google.ssh-serialport.v1.disconnect` (`last: true`). |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP (may include source port in captured logs) and SSH client banner. |
| `resource.labels.instance_id`, `resource.labels.zone`, `timestamp`, `logName` | Numeric VM ID, zone, connection time, and audit stream. |

### What to Investigate

1. Confirm the connection succeeded (`protoPayload.status`) and compare caller, `request.username`, target VM, and timing with approved break-glass troubleshooting; check whether `constraints/compute.disableSerialPortAccess` should be enforced.
2. Search immediately before `timestamp` for [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/) or [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/) setting `serial-port-enable` or injecting `ssh-keys`.
3. Correlate `operation.id` with the matching `google.ssh-serialport.v1.disconnect` entry to calculate session duration.
4. Inspect serial-port output logs (`serial-port-logging-enable`) and guest OS authentication/audit logs (`auth.log`, `auditd`) to determine whether an interactive login and command execution occurred.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` connects via OpenSSH as username `draco_malfoy` to `SerialPort/1` on `demiguise-infer-001`. Neither prior metadata tampering, guest shell login, nor executed commands are shown. Exact `logName` stream (`activity` vs. `system_event`), `callerIp` port formatting, and `SerialConsoleSessionBegin` fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
      "requestAttributes": {
        "time": "2026-04-15T16:08:42.221987654Z",
        "auth": {}
      }
    },
    "serviceName": "ssh-serialport.googleapis.com",
    "methodName": "google.ssh-serialport.v1.connect",
    "resourceName": "projects/fantasticlogs-prod/zones/us-central1-a/instances/demiguise-infer-001/SerialPort/1",
    "request": {
      "@type": "type.googleapis.com/google.compute.SerialConsoleSessionBegin",
      "username": "draco_malfoy"
    },
    "status": {
      "message": "Connection succeeded."
    }
  },
  "insertId": "evt001111110111",
  "resource": {
    "type": "gce_instance",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "zone": "us-central1-a",
      "instance_id": "6100000000000000011"
    }
  },
  "timestamp": "2026-04-15T16:08:42.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T16:08:42.821987Z",
  "operation": {
    "id": "synthetic-serial-session-001",
    "producer": "ssh-serialport.googleapis.com",
    "first": true
  }
}
```

### Sources

- [Compute Engine: Interacting with the Serial Console](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console)
- [MITRE ATT&CK T1021.004](https://attack.mitre.org/techniques/T1021/004/)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
