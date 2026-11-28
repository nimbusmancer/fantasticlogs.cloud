# Content review log

This repository log tracks editorial review batches. It is not published as a
site page. Keep earlier entries as history and append subsequent batches or
corrections. A documentation review does not establish that a sample was
generated and captured in a lab.

## 2026-09-28 — Five-event pilot

**Branch:** `content/event-page-pilot`  
**Status:** User accepted the pilot's structure and presentation. Changes are
local on this branch; not deployed.  
**Review level:** Provider documentation review; synthetic samples, no lab capture.

### Scope and substantive changes

| Event | Changes |
| --- | --- |
| [StopLogging](src/content/events/aws-stoplogging.md) | Distinguished a stopped trail from independent Event history and other collection paths. Removed the guaranteed-last-record claim. Added outcome checks, trail-state checks, collection limitations, and related investigation pivots. Changed the synthetic scenario from an organization trail to an account trail. |
| [AssumeRole](src/content/events/aws-assumerole.md) | Clarified that issuing role credentials does not establish privilege escalation. Documented read-management-event collection, caller/target relationships, returned-key correlation, and distinct federation APIs. Replaced broad baseline claims with contextual investigation guidance. |
| [CreateAccessKey](src/content/events/aws-createaccesskey.md) | Distinguished creator, target user, caller credential, and newly created key. Explained that key creation does not itself increase the target's permissions. Added root-context caveat, legitimate provisioning/rotation context, and subsequent-use checks. |
| [ConsoleLogin](src/content/events/aws-consolelogin.md) | Separated failed attempts from successful sign-ins. Added regional and identity-flow caveats, contextual MFA interpretation, and limits of correlating subsequent activity by identity and time. |
| [Azure roleAssignments/write](src/content/events/azure-microsoft-authorization-roleassignments-write.md) | Distinguished caller from receiving principal, successful grants from lifecycle records, and Azure RBAC from directory roles. Added collection/export guidance and optional-body caveats. Corrected the synthetic record's timestamp ticks and qualified the scenario's assumed control of the recipient principal. |

All five pages now use Event, Security Context, Log Source, Key Fields,
What to Investigate, Sample Event, and Sources sections. They include legitimate
uses and contextual mapping rationale. Existing tactic and technique IDs were
retained; this was not a fresh authoritative MITRE taxonomy audit.

Added optional `reviewNote` metadata and footer rendering. At the user's request,
the exact documentation-review and synthetic-sample notice appears after the
generated MITRE mapping and related events on each pilot page.

### Source record

Each event page links the provider references supporting its claims. Principal
references consulted for this batch:

- [AWS StopLogging API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [CloudTrail management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [GetTrailStatus API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)
- [STS AssumeRole API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)
- [IAM CreateAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html)
- [IAM and STS logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [CloudTrail record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [Azure RBAC role assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments)
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [Azure Activity Log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)

### Validation performed

- Production build passed after content edits and again after moving review notes.
- Parsed all five sample JSON blocks and the Azure sample's nested JSON bodies.
- Verified the pilot pages' related-event links resolve to repository event files.
- Browser checks passed for all five routes and expected sections; StopLogging
  was checked at desktop/mobile sizes in both themes without horizontal overflow
  or browser errors.
- Checked generated HTML for one review note per pilot page, positioned after
  related events. Whitespace checks passed.

### Open work and limits

- No samples were generated or captured in a cloud lab; optional field presence
  and exact service output remain unverified experimentally.
- No repository-wide validation pipeline was added. JSON/link checks above were
  targeted checks for this batch, not a complete catalog audit.
- The previously identified event absent from the map still needs investigation.
- Proposed next batch: AWS logging and security-control events. Not yet reviewed.
- Community contribution work is deferred at the user's request.

## Entry template for subsequent batches

- **Date, branch, and status:** review date, branch, and commit/deployment state.
- **Scope:** event filenames and review level.
- **Changes:** concrete corrections and mapping/sample changes per event.
- **Sources:** authoritative references consulted, also linked from event pages.
- **Validation:** checks actually performed and their results.
- **Open work:** uncertainties, lab-validation gaps, and deferred items.

## 2026-09-29 — DeleteTrail

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. User requested one
 event at a time; this entry covers only DeleteTrail.  
**Review level:** AWS documentation and MITRE mapping review, no lab capture.

### Changes

- Updated [DeleteTrail](src/content/events/aws-deletetrail.md) to the accepted
  event-page structure and added September 29 review provenance at the footer.
- Corrected the implication that deleting a trail destroys previously delivered
  logs. Distinguished trail scope from independent collection paths.
- Removed the unsupported assertion that StopLogging before DeleteTrail avoids
  a GuardDuty finding, and removed unverified attribution to a red-team tool.
- Added legitimate-use context, key fields, outcome checks, and investigation
  pivots. Retained T1685.002 and Defense Impairment after checking MITRE's definition.
- Changed the synthetic organization-trail scenario to an account-trail example;
  explicitly left prior scope and other collection paths unknown.

### Sources

- [AWS DeleteTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)

### Validation and remaining limits

Production build passed. Parsed the sample JSON, checked related-event file
links, and verified the generated page contains exactly one review note after
related events. No cloud API operations or lab captures were performed; exact
sample serialization and optional field presence remain unverified in a lab.
Other events identified during the earlier batch research have not been edited.

## 2026-09-29 — PutEventSelectors

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. One-event review.  
**Review level:** AWS documentation and MITRE definition review; no lab capture.

### Changes

- Updated [PutEventSelectors](src/content/events/aws-puteventselectors.md) with
  the accepted structure, sources, and footer review date.
- Clarified basic versus advanced selectors, replacement when switching types,
  and the need to compare the full selector set with its previous configuration.
- Removed claims that all subsequent activity becomes invisible or that this
  operation is necessarily the last delivered event. Distinguished independent
  Event history and other trails from the changed trail.
- Replaced the unverified successful empty-collection sample with a synthetic
  read-only management-event selector. Updated request and response consistently
  and changed the scenario from an organization trail to an account trail.
- Removed the prose's incorrect `IncludeDataResources` field reference. Retained
  T1685.002 and Defense Impairment after checking MITRE's definition.

### Sources

- [PutEventSelectors API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html)
- [EventSelector fields](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_EventSelector.html)
- [GetEventSelectors API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Management event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)

### Validation and remaining limits

Production build passed. Parsed sample JSON, checked request/response selector
consistency and related-event links, and verified the single review footer follows
related events in generated HTML. Exact CloudTrail serialization remains
unverified by lab capture. The old empty-collection request was not executed;
its acceptance or rejection is not claimed. No other event was edited this turn.

## 2026-09-29 — UpdateTrail, DeleteFlowLogs, StopConfigurationRecorder

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. User changed the review
cadence to batches of three; AGENTS.md now records that preference.  
**Review level:** AWS documentation and MITRE definition review; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [UpdateTrail](src/content/events/aws-updatetrail.md) | Distinguished digest generation from ordinary log delivery and absolute tamper-detection claims. Scoped regional changes to the affected trail. Added destination, prior-state, and outcome checks. Changed the synthetic organization trail to an account trail and updated the response flag consistently. |
| [DeleteFlowLogs](src/content/events/aws-deleteflowlogs.md) | Removed the claim that deleting flow logs newly conceals instance-metadata traffic; that traffic is already excluded. Added retained-data and delayed-stop behavior, partial-failure and dry-run checks, and overlapping-coverage investigation. Replaced the malformed fictional flow-log ID with a hexadecimal example. Explicitly labeled the inherited EC2 Query-style sample serialization as requiring captured-event validation. |
| [StopConfigurationRecorder](src/content/events/aws-stopconfigurationrecorder.md) | Limited the effect to the named customer-managed recorder and its selected resource types. Explained that this API does not affect service-linked recorders or itself stop CloudTrail logging. Added recorder-status, stop/start interval, scope, and resumption checks. Removed draft/shard language and universal invisibility claims. |

All three pages now use the accepted sections, legitimate-use context, cited
sources, synthetic-sample labeling, and bottom-of-page review provenance.
Retained T1685.002 for trail/flow-log changes and T1685 for the Config recorder,
with contextual rationales checked against MITRE's definitions.

### Sources

- [UpdateTrail API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_UpdateTrail.html)
- [CloudTrail integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
- [DeleteFlowLogs API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html)
- [Flow-log deletion behavior](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-flow-logs.html)
- [Flow-log limitations](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)
- [StopConfigurationRecorder API](https://docs.aws.amazon.com/config/latest/APIReference/API_StopConfigurationRecorder.html)
- [DescribeConfigurationRecorderStatus API](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorderStatus.html)
- [Config CloudTrail logging and samples](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [MITRE T1685](https://attack.mitre.org/techniques/T1685/)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all three JSON samples,
checked related-event file links and expected sections, verified the UpdateTrail
sample's scope flags, and confirmed each generated page has one review footer
after related events. No cloud changes or lab captures were performed. In
particular, DeleteFlowLogs request/response nesting and empty-result encoding
remain open for captured-log validation; API transport examples alone are not
proof of CloudTrail serialization. No additional event was edited in this batch.

## 2026-09-29 — DeleteConfigurationRecorder, DeleteDetector, UpdateDetector

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. Three-event batch.  
**Review level:** AWS documentation and MITRE definition review; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [DeleteConfigurationRecorder](src/content/events/aws-deleteconfigurationrecorder.md) | Limited deletion to the named customer-managed recorder. Corrected the claim that history queries break: retained history is accessible through the API, with a separate console limitation until a new recorder exists. Removed universal recording/compliance claims and added scope, outcome, and recovery checks. |
| [DeleteDetector](src/content/events/aws-deletedetector.md) | Scoped the effect to GuardDuty in the affected account and Region. Distinguished deletion from suspension, service-held findings from exported copies, and GuardDuty coverage from independent tools. Added account-relationship checks and removed unsupported Stratus attribution. Normalized the fictional detector ID. |
| [UpdateDetector](src/content/events/aws-updatedetector.md) | Distinguished overall enabled state, protection-feature state, and publishing frequency. Explained subsequent-occurrence notification timing versus newly generated findings. Added prior/current-state comparison and deprecated dataSources context. Removed claims of guaranteed missed attacks or greater sophistication; normalized the fictional detector ID. |

All three pages now include legitimate-use context, key fields, investigation
steps, official sources, explicitly synthetic examples, and bottom review notes.
Retained T1685 with a contextual impairment rationale.

### Sources

- [DeleteConfigurationRecorder API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteConfigurationRecorder.html)
- [Config CloudTrail logging](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [DeleteDetector API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteDetector.html)
- [UpdateDetector API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateDetector.html)
- [GetDetector API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html)
- [Suspending or disabling GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_suspend-disable.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [EventBridge notification frequency](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [MITRE T1685](https://attack.mitre.org/techniques/T1685/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all three JSON samples,
checked event names, expected sections, and internal event links, and confirmed
one review note after related events on each generated page. No cloud API calls
or lab captures were performed. Exact CloudTrail serialization, optional fields,
and sample identity/session details remain illustrative, not validated fixtures.
No additional event was edited in this batch.

## 2026-09-29 — ArchiveFindings, CreateFilter, CreateIPSet

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. Three-event batch.  
**Review level:** AWS documentation and MITRE definition review; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [ArchiveFindings](src/content/events/aws-archivefindings.md) | Distinguished manual archiving from ongoing suppression and deletion. Corrected the blanket claim about disappearance from SIEM pipelines using documented EventBridge behavior. Added administrator-context, finding retrieval, and actual queue-impact checks. Removed invented finding types and attribution that cannot be inferred from IDs. |
| [CreateFilter](src/content/events/aws-createfilter.md) | Distinguished the default NOOP action from ARCHIVE suppression. Explained retained archived findings, documented downstream delivery exclusions, and the effect on attack-sequence signals. Narrowed the example to its actual AWS API caller-IP field instead of every finding associated with that address. |
| [CreateIPSet](src/content/events/aws-createipset.md) | Distinguished creation and requested activation from ACTIVE status. Added IP-list scope, DNS exclusion, administrator/member implications, and S3 object-version investigation. Removed universal bypass claims and the assumed list contents. Replaced the fictional exfiltration bucket with an illustrative list bucket; explicitly identified the documentation-only caller address. |

All three pages now follow the accepted structure with legitimate-use context,
key fields, investigation steps, sources, and bottom-of-page review provenance.
Retained T1685 with contextual impairment rationales.

### Sources

- [ArchiveFindings API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ArchiveFindings.html)
- [Viewing findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_working-with-findings.html)
- [CreateFilter API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateFilter.html)
- [Suppression rules](https://docs.aws.amazon.com/guardduty/latest/ug/findings_suppression-rule.html)
- [Creating suppression rules](https://docs.aws.amazon.com/guardduty/latest/ug/create-suppression-rules-guardduty.html)
- [EventBridge delivery behavior](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [CreateIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateIPSet.html)
- [GetIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetIPSet.html)
- [List scope and activation behavior](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [MITRE T1685](https://attack.mitre.org/techniques/T1685/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed the three JSON samples,
checked event names, expected sections and internal links, checked CreateFilter
request/response name consistency, and confirmed one review footer after related
events in each generated page. No cloud API calls or lab captures were performed.
Exact sample serialization and optional identity fields remain unverified. No
S3 list was fetched or activated; list contents and effective coverage are not
established by the sample. No additional event was edited in this batch.

## 2026-09-29 — Ten-event AWS monitoring review

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. User requested batches
of ten; AGENTS.md now records that cadence.  
**Review level:** AWS documentation and MITRE definition review; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [UpdateIPSet](src/content/events/aws-updateipset.md) | Corrected direct-entry and periodic-sync assumptions; added S3 version comparison and actual activation checks. Normalized fictional IDs and list location. |
| [StopMonitoringMembers](src/content/events/aws-stopmonitoringmembers.md) | Corrected the claim that only central aggregation stops: monitoring and new findings are suspended. Added retained findings, continuing membership, S3 malware-protection exception, organization ALL restriction, and per-member failures. |
| [DisassociateMembers](src/content/events/aws-disassociatemembers.md) | Distinguished association loss from detector shutdown and AWS Organizations removal. Added retained invited-member details, organization restrictions, and partial failures. |
| [DisassociateFromMasterAccount](src/content/events/aws-disassociatefrommasteraccount.md) | Marked the API deprecated, referenced its current replacement, and corrected the sample to an invitation-based relationship rather than an Organizations-managed departure. |
| [DeleteMembers](src/content/events/aws-deletemembers.md) | Added prior-disassociation requirement and separated deletion of member records from deletion of accounts/detectors or the original loss of central visibility. |
| [DeleteConfigRule](src/content/events/aws-deleteconfigrule.md) | Added deletion of evaluation results, asynchronous DELETING state, remediation-related failure, and prior rule-definition checks. |
| [DeleteDeliveryChannel](src/content/events/aws-deletedeliverychannel.md) | Corrected the running-recorder scenario: customer-managed recording must first stop. Distinguished channel removal from deletion of destinations and delivered evidence. |
| [DeleteAlarms](src/content/events/aws-deletealarms.md) | Added per-alarm verification for mixed valid/invalid names. Removed fictional cross-account scope and inferred detection capabilities based only on alarm names. |
| [DeleteLogGroup](src/content/events/aws-deleteloggroup.md) | Scoped permanent evidence deletion to the group, distinguished independent copies, and removed guaranteed alarm-silence and trail-deletion claims. |
| [DeleteLogStream](src/content/events/aws-deletelogstream.md) | Scoped deletion to one stream, removed unsupported alert-evasion claims, and clarified illustrative stream naming and recreation versus historical recovery. |

All ten use the accepted sections, legitimate-use context, contextual mapping
rationales, official sources, and bottom review provenance. Existing technique
IDs remain: T1685 for tool/relationship changes and T1685.002 for log deletion.
Sample identities remain synthetic; assumed-role ancestry and compromise are
not inferred from a single event.

### Sources

- [UpdateIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateIPSet.html)
- [List scope and activation](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html)
- [GetIPSet API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetIPSet.html)
- [StopMonitoringMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_StopMonitoringMembers.html)
- [Suspending member monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/suspending-guardduty-member-account-from-admin.html)
- [DisassociateMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateMembers.html)
- [Disassociation behavior](https://docs.aws.amazon.com/guardduty/latest/ug/disassociate-remove-member-account-from-admin.html)
- [Legacy API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateFromMasterAccount.html)
- [Current API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateFromAdministratorAccount.html)
- [Administrator/member permissions](https://docs.aws.amazon.com/guardduty/latest/ug/administrator_member_relationships.html)
- [DeleteMembers API](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteMembers.html)
- [DeleteConfigRule API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteConfigRule.html)
- [DeleteDeliveryChannel API](https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteDeliveryChannel.html)
- [Delivery channel behavior](https://docs.aws.amazon.com/config/latest/developerguide/manage-delivery-channel.html)
- [DeleteAlarms API](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DeleteAlarms.html)
- [DeleteLogGroup API](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html)
- [CloudTrail delivery to CloudWatch Logs](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)
- [DeleteLogStream API](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogStream.html)
- [GuardDuty CloudTrail logging](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)
- [Config CloudTrail logging](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)
- [CloudWatch CloudTrail logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html)
- [CloudWatch Logs CloudTrail logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html)
- [MITRE T1685](https://attack.mitre.org/techniques/T1685/)
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all ten sample JSON
blocks, checked event names, required sections, related-event links, normalized
detector IDs, member account ID formats, and illustrated bulk-response shapes.
Verified one review note after related events on each generated page. No cloud
operations or lab captures were performed. Exact CloudTrail serialization,
optional identity fields, empty-result encoding, and historical legacy-API
behavior remain unverified by capture. Prior resource definitions, S3 list
contents, and downstream detection behavior are investigation requirements,
not facts demonstrated by the samples. No additional event was edited.

## 2026-09-29 — Ten-event network and access-control review

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. Ten-event batch.  
**Review level:** Official AWS documentation and MITRE definitions; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [AuthorizeDBSecurityGroupIngress](src/content/events/aws-authorizedbsecuritygroupingress.md) | Identified the legacy networking context and removed unsupported claims that non-VPC resources remain in modern accounts. Moved the synthetic timestamp/session to 2021, used eventVersion 1.08, and omitted TLS details rather than presenting a current successful legacy deployment. Distinguished authorizing status from actual access. |
| [AuthorizeSecurityGroupEgress](src/content/events/aws-authorizesecuritygroupegress.md) | Removed NACL-bypass and unsupported vendor-attribution claims. Removed exfiltration/T1048 frontmatter mapping because a rule change is not data transfer. Added effective-rule, routing, and traffic-evidence checks. |
| [AuthorizeSecurityGroupIngress](src/content/events/aws-authorizesecuritygroupingress.md) | Removed implied internet reachability, key injection, and Pacu attribution. Added attachments, network path, and authentication checks; creating a key pair does not establish installation on an existing instance. |
| [CreateNetworkAclEntry](src/content/events/aws-createnetworkaclentry.md) | Qualified first-match rule precedence and added multiple-subnet scope, stateless return-path evaluation, and remaining controls. |
| [DeleteNetworkAcl](src/content/events/aws-deletenetworkacl.md) | Corrected the claim that deleting an attached ACL leaves a subnet unfiltered: only unassociated nondefault ACLs can be deleted. Added preceding association-change investigation. |
| [DeleteNetworkAclEntry](src/content/events/aws-deletenetworkaclentry.md) | Explained that the request omits the removed action and traffic match. Deletion of a deny does not guarantee allow; assess the remaining ordered rules. |
| [ModifyInstanceAttribute](src/content/events/aws-modifyinstanceattribute.md) | Removed invented redacted payload contents and guaranteed execution on restart. Added stopped-instance prerequisite, launch-agent/cloud-init behavior, and host execution evidence. Retained T1578/T1059 as contextual mappings. |
| [DeleteRuleGroup](src/content/events/aws-deleterulegroup.md) | Added reference/association and optimistic-lock checks. Removed assumed rate-limit/bot-rule contents and guaranteed missed protection. Aligned prose with T1686.001. |
| [DeleteWebACL](src/content/events/aws-deletewebacl.md) | Added prior disassociation, Firewall Manager restriction, CloudFront scope, and lock-token handling. Distinguished the deletion from the actual point protection changed. |
| [DeleteBucketPolicy](src/content/events/aws-deletebucketpolicy.md) | Replaced default-access and guaranteed cross-account-read claims with full authorization evaluation. Explained removed allow versus deny effects and scoped T1530 to a collection sequence with separate object-access evidence. |

All ten now include the accepted sections, legitimate-use context, key fields,
investigation steps, official sources, and bottom review provenance. Normalized
fictional EC2 group, rule, ACL, and instance IDs consistently in requests and
responses. Preserved public slugs, including the legacy RDS event. Other than
removing the egress exfiltration/T1048 mapping, existing mappings remain with
explicit contextual limits. Generated MITRE metadata was not modified.

### Sources

- [AuthorizeDBSecurityGroupIngress API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_AuthorizeDBSecurityGroupIngress.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
- [AuthorizeSecurityGroupEgress API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html)
- [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [AuthorizeSecurityGroupIngress API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html)
- [CreateNetworkAclEntry API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateNetworkAclEntry.html)
- [DeleteNetworkAcl API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteNetworkAcl.html)
- [DeleteNetworkAclEntry API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteNetworkAclEntry.html)
- [ModifyInstanceAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html)
- [User-data execution behavior](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)
- [MITRE ATT&CK T1578](https://attack.mitre.org/techniques/T1578/)
- [MITRE ATT&CK T1059](https://attack.mitre.org/techniques/T1059/)
- [DeleteRuleGroup API](https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteRuleGroup.html)
- [Deleting referenced rule groups](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-group-deleting.html)
- [CloudTrail logging](https://docs.aws.amazon.com/waf/latest/developerguide/logging-using-cloudtrail.html)
- [DeleteWebACL API](https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteWebACL.html)
- [DeleteBucketPolicy API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketPolicy.html)
- [Bucket policies](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Cross-account evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all ten sample JSON
blocks; checked event names, required sections, internal event links, normalized
EC2 ID formats, WAF UUID-shaped IDs/tokens, and security-group request/response
consistency. Confirmed the removed egress mapping and one review note after
related events in every generated page. No cloud API calls, traffic tests, or
lab captures were performed. Exact CloudTrail request/response nesting, empty
containers, redaction behavior, and optional fields remain unverified. The RDS
example is a historical-style illustration, not a validated historical fixture.
Neither effective connectivity nor payload execution nor S3 object access is
proven by these samples. No additional event was edited in this batch.

## 2026-09-29 — Five-event IAM review

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. Five events as requested
for this turn; the standing ten-event cadence in AGENTS.md is unchanged.  
**Review level:** Official AWS documentation and MITRE definitions; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [DeactivateMFADevice](src/content/events/aws-deactivatemfadevice.md) | Limited deactivation to the specified device and distinguished remaining devices/policy requirements. Removed unsupported same-user maliciousness, Pacu attribution, and long-term-credential claims. Aligned the fictional serial with the deletion sample (draco-totp). |
| [DeleteVirtualMFADevice](src/content/events/aws-deletevirtualmfadevice.md) | Added prior-deactivation requirement and separated resource cleanup from active MFA removal or replacement enrollment. Aligned prose with T1556.006 instead of the old T1098 reference. |
| [DeleteLoginProfile](src/content/events/aws-deleteloginprofile.md) | Clarified that password removal does not delete access keys or prove complete session lockout. Added omitted-target/AssumeRoot context. Retained T1531/impact; removed unsupported T1685/defense-impairment mapping. |
| [DeleteRolePolicy](src/content/events/aws-deleterolepolicy.md) | Distinguished inline permissions from managed and trust policies. Added prior-document and full-policy evaluation, allowing either broader or narrower access. Replaced generic T1685/T1548 with contextual T1098 account manipulation and its persistence/privilege-escalation tactics. |
| [DeleteUserPolicy](src/content/events/aws-deleteuserpolicy.md) | Corrected MFA condition-key absence for long-term access keys and Bool versus BoolIfExists interpretation. Removed assumed policy contents and guaranteed privileges. Replaced T1685/T1548 with contextual T1098 and persistence/privilege-escalation tactics. |

All five include the accepted sections, caller/target distinction, legitimate-use
context, outcome verification, official sources, and footer provenance. Global
IAM logging is distinguished from regional workload scope. Generated MITRE data
was not edited.

### Sources

- [DeactivateMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeactivateMFADevice.html)
- [MFA deactivation guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_disable.html)
- [IAM MFA devices](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
- [DeleteVirtualMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteVirtualMFADevice.html)
- [DeleteLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteLoginProfile.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
- [DeleteRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [DeleteUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPolicy.html)
- [MFA condition-key semantics](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all five JSON samples,
checked event names, sections, internal links, technique IDs against repository
metadata, and one review footer after related events on each generated page.
No cloud changes or lab captures were performed. Exact serialization and optional
identity/session fields remain illustrative. Policy contents, remaining devices,
session validity, and actual access outcomes require additional evidence; they
are not established by these samples. Catalog count after this batch: 41 reviewed,
221 remaining out of 262. No additional event was edited.

## 2026-09-29 — Ten-event permissions, organization, and storage review

**Branch:** `content/event-page-pilot`  
**Status:** Local review edits; not committed or deployed. Ten-event batch.  
**Review level:** Official AWS documentation and MITRE definitions; no lab capture.

### Changes

| Event | Corrections and additions |
| --- | --- |
| [DetachRolePolicy](src/content/events/aws-detachrolepolicy.md) | Distinguished managed attachment removal from policy deletion, inline policy deletion, and boundaries. Replaced assumed response-automation failure with effective-permission checks; changed T1685/T1548 to contextual T1098. |
| [DetachUserPolicy](src/content/events/aws-detachuserpolicy.md) | Corrected boundary-removal conflation and same-user maliciousness claims. Explained removed allows versus denies and changed T1685/T1548 to contextual T1098. |
| [LeaveOrganization](src/content/events/aws-leaveorganization.md) | Added member-only scope, SCP/standalone/delegated-administrator restrictions, caller-account logging, and separate management-account membership-event correlation. Removed blanket security-service shutdown claims. |
| [RemoveAccountFromOrganization](src/content/events/aws-removeaccountfromorganization.md) | Added management-caller/target distinction, removal prerequisites, and membership-event correlation. Removed unrestricted-access and unproven role-compromise claims. |
| [ScheduleKeyDeletion](src/content/events/aws-schedulekeydeletion.md) | Added cryptographic unavailability before final deletion, multi-Region primary/replica sequencing, cancellation and separate re-enabling. Scoped recovery claims to actual dependencies and copies; retained illustrative deletion-date formatting as unverified. |
| [DeleteBucket](src/content/events/aws-deletebucket.md) | Clarified that objects, versions, and delete markers must already be removed. Separated bucket deletion from object destruction and trail status; refined log-destination mapping from T1685 to T1685.002. |
| [DeleteObjects](src/content/events/aws-deleteobjects.md) | Added mixed success/error outcomes, version IDs versus delete markers, retention protections, and data-event collection beyond trails. Explicitly excluded Event history and default management-event coverage. |
| [PutBucketLifecycleConfiguration](src/content/events/aws-putbucketlifecycleconfiguration.md) | Added complete configuration replacement, existing-object scope, age-based asynchronous expiration, and versioning behavior. Explained API title versus PutBucketLifecycle event name; removed exact-24-hour destruction and integrity-bypass claims. |
| [DeleteEventDataStore](src/content/events/aws-deleteeventdatastore.md) | Corrected immediate irreversible erasure to pending deletion with a seven-day restoration window. Added termination protection, federation/dependency checks, and distinction between recovery window and retention. |
| [ModifyImageAttribute](src/content/events/aws-modifyimageattribute.md) | Removed invented image secrets and guaranteed recipient launch/read claims. Added regional sharing, KMS restrictions, actual changed-attribute inspection, and normalized the fictional AMI ID. Retained T1537/exfiltration; removed direct T1530/collection mapping. |

All ten now include the accepted sections, legitimate-use context, key fields,
outcome checks, sources, and bottom review provenance. Managed-policy detachment
pages now use persistence/privilege-escalation tactics with T1098, consistent
with the inline-policy review. Generated MITRE metadata remains unchanged.

### Sources

- [DetachRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachRolePolicy.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Boundary removal API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePermissionsBoundary.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [DetachUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachUserPolicy.html)
- [Boundary removal API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPermissionsBoundary.html)
- [LeaveOrganization API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_LeaveOrganization.html)
- [Account removal considerations](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_accounts_remove.html)
- [SCP behavior](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [CloudTrail logging](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
- [RemoveAccountFromOrganization API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_RemoveAccountFromOrganization.html)
- [ScheduleKeyDeletion API](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)
- [CancelKeyDeletion API](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)
- [CloudTrail logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [DeleteBucket API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucket.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
- [DeleteObjects API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)
- [Lifecycle configuration API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html)
- [Expiration and versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [Lifecycle timing](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html)
- [CloudTrail lifecycle event name](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [DeleteEventDataStore API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteEventDataStore.html)
- [RestoreEventDataStore API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_RestoreEventDataStore.html)
- [ModifyImageAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyImageAttribute.html)
- [AMI sharing and encryption](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sharingamis-explicit.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)

### Validation and remaining limits

Production build and whitespace checks passed. Parsed all ten sample JSON
blocks; checked event names (including the PutBucketLifecycle exception), required
sections, internal links, technique IDs, S3 data-event flags and object ARN/key
consistency, KMS request/response/resource consistency, and the normalized AMI
ID. Confirmed one review note after related events on each generated page.
No cloud changes, lab captures, or destructive tests were performed. Exact
CloudTrail serialization remains unverified, particularly S3 batch object lists,
lifecycle XML-like nesting, KMS timestamp encoding, and EC2 Query-style wrappers.
Policy contents, organization integration effects, actual object/version loss,
and recipient AMI use require evidence beyond the sample. Catalog count after
this batch: 51 reviewed, 211 remaining out of 262. No additional event was edited.

## September 29, 2026 — IAM permissions policies and boundaries (10 events)

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [AttachGroupPolicy](src/content/events/aws-attachgrouppolicy.md) | Qualified managed-policy grants with effective-permission evaluation; added historical group membership and removed unsupported stealth and membership claims. |
| [AttachRolePolicy](src/content/events/aws-attachrolepolicy.md) | Separated role permissions from trust and credential issuance; removed invented trust relationships and guaranteed administrator access. |
| [AttachUserPolicy](src/content/events/aws-attachuserpolicy.md) | Separated caller from target and permission persistence from usable credentials; removed guaranteed access after credential rotation. |
| [PutGroupPolicy](src/content/events/aws-putgrouppolicy.md) | Explained replacement of a named inline document and member-specific impact; removed unsupported stealth claims. |
| [PutRolePolicy](src/content/events/aws-putrolepolicy.md) | Separated inline permissions from role trust; required prior-document comparison and actual role-session evidence. |
| [PutUserPolicy](src/content/events/aws-putuserpolicy.md) | Explained inline replacement, encoded document inspection, and constraints on wildcard Allow; removed invented activity chains. |
| [DeleteRolePermissionsBoundary](src/content/events/aws-deleterolepermissionsboundary.md) | Clarified association removal does not delete the policy or grant access; required recovery of the prior boundary and remaining grants. |
| [DeleteUserPermissionsBoundary](src/content/events/aws-deleteuserpermissionsboundary.md) | Clarified association removal and caller/target distinction; removed unconditional unrestricted-access claims. |
| [PutRolePermissionsBoundary](src/content/events/aws-putrolepermissionsboundary.md) | Explained managed-policy boundary replacement without granting permissions; removed inference of tighter controls from a policy name. |
| [PutUserPermissionsBoundary](src/content/events/aws-putuserpermissionsboundary.md) | Corrected the claim that AdministratorAccess as a boundary independently grants admin access regardless of attached policies. |

All ten now include investigation fields, outcome checks, legitimate-use context,
source links, synthetic-sample caveats, and bottom review provenance. Boundary
pages distinguish identity-policy limits from same-account resource-based grants
to user or role-session ARNs and retain explicit-deny caveats. Retained contextual
T1098 mappings for permissions-policy changes and T1548 for abuse of boundary
controls; event names alone do not establish malicious behavior. No generated
MITRE data changed.

### Sources

- [AttachGroupPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachGroupPolicy.html)
- [AttachRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html)
- [AttachUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html)
- [PutGroupPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutGroupPolicy.html)
- [PutRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html)
- [PutUserPolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPolicy.html)
- [DeleteRolePermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePermissionsBoundary.html)
- [DeleteUserPermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPermissionsBoundary.html)
- [PutRolePermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePermissionsBoundary.html)
- [PutUserPermissionsBoundary API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPermissionsBoundary.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1548](https://attack.mitre.org/techniques/T1548/)

### Validation and remaining limits

Production build passed (392 pages); whitespace checks passed. Parsed all ten
JSON samples, including all three nested inline policy documents after decoding
where necessary. Checked event names, required sections, internal event links,
technique IDs, and exactly one bottom review note after related events on every
generated page. Samples remain synthetic, with exact CloudTrail serialization
and field presence unverified against captured records. Historical policy versions,
prior boundaries, actual group membership, approvals, and effective access require
external evidence. No cloud actions or deployment performed. Catalog count:
61 reviewed, 201 remaining out of 262. This batch edited exactly ten event pages.

## September 29, 2026 — IAM identities, trust, versions, and membership (10 events)

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [CreatePolicy](src/content/events/aws-createpolicy.md) | Clarified creation of v1 without attachment or access grants; removed guaranteed follow-on attachment and unsupported detection-evasion claims. |
| [CreatePolicyVersion](src/content/events/aws-createpolicyversion.md) | Distinguished staged versus default versions, added five-version limit and boundary consumers, and removed guaranteed instantaneous administrator access. |
| [SetDefaultPolicyVersion](src/content/events/aws-setdefaultpolicyversion.md) | Required recovery of selected and previous documents; removed invented prior version, S3 permissions, and recipients. |
| [CreateRole](src/content/events/aws-createrole.md) | Separated trust, permissions, and credentials; corrected account-principal delegation and maximum-duration interpretation. |
| [UpdateAssumeRolePolicy](src/content/events/aws-updateassumerolepolicy.md) | Explained document replacement and cross-account authorization; removed every-principal and guaranteed persistence claims. Added defense-impairment tactic to align with existing T1484.002 mapping. |
| [CreateUser](src/content/events/aws-createuser.md) | Separated user creation from credentials and permissions; removed invented onboarding story. Retained T1136.003 and removed redundant generic T1098. |
| [CreateLoginProfile](src/content/events/aws-createloginprofile.md) | Clarified existing-user scope and separate MFA, API keys, and permissions; removed unsupported programmatic-only history and sign-in conclusions. |
| [UpdateLoginProfile](src/content/events/aws-updateloginprofile.md) | Added optional password and reset-requirement semantics. Reframed the unchanged sample as a reset-requirement update rather than proof of password replacement or takeover. |
| [AddUserToGroup](src/content/events/aws-addusertogroup.md) | Qualified permissions by actual group policies and other controls; removed claims that self-addition proves escalation or is less detectable. |
| [RemoveUserFromGroup](src/content/events/aws-removeuserfromgroup.md) | Explained remaining grants and removal of explicit denies; removed invented responder/incident context and guaranteed loss of access. |

All ten include outcome checks, investigation fields, legitimate-use context,
source links, explicit sample limitations, and bottom review provenance. Retained
contextual mappings except the two adjustments noted above; generated MITRE data
was not edited. JSON samples were preserved, with unsupported narrative claims
removed rather than treated as captured evidence.

### Sources

- [CreatePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicy.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Managed policy versioning](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [CreatePolicyVersion API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicyVersion.html)
- [SetDefaultPolicyVersion API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SetDefaultPolicyVersion.html)
- [CreateRole API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html)
- [Account principals and trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [UpdateAssumeRolePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAssumeRolePolicy.html)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
- [CreateUser API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateUser.html)
- [Creating IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_create.html)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
- [CreateLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateLoginProfile.html)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
- [UpdateLoginProfile API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateLoginProfile.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
- [AddUserToGroup API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AddUserToGroup.html)
- [RemoveUserFromGroup API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RemoveUserFromGroup.html)

### Validation and remaining limits

Production build passed (392 pages), as did whitespace checks. Parsed all ten
sample JSON records and five nested policy documents, decoding percent-encoded
representations where present. Checked event names, IAM event source, required
sections, internal links, technique IDs, and exactly one review note after related
events on each generated page. Catalog count: 71 reviewed, 191 remaining of 262.
No cloud changes, credential operations, deployment, or lab capture occurred.
Exact CloudTrail field presence, timestamps, password redaction, and policy-document
serialization remain unverified against captured records. Historical versions,
trust policies, memberships, approvals, and actual access outcomes require evidence
beyond the examples. This batch edited exactly ten event pages.

## September 29, 2026 — Instance roles and federation (10 events)

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [AddRoleToInstanceProfile](src/content/events/aws-addroletoinstanceprofile.md) | Added one-role limit, prior removal requirement, PassRole on the role, and propagation delay; removed atomic-swap/invisible-admin claims. Replaced T1548/T1078.004 with contextual T1098 and removed stealth. |
| [AssociateIamInstanceProfile](src/content/events/aws-associateiaminstanceprofile.md) | Added running/stopped scope, single-profile limit, role/profile distinction, and associating-state checks; removed guaranteed metadata/admin access. Normalized instance ID. |
| [ReplaceIamInstanceProfileAssociation](src/content/events/aws-replaceiaminstanceprofileassociation.md) | Clarified existing association lookup, running-instance scope, and PassRole role resource; removed automatic admin claims and normalized instance/association IDs. |
| [PassRole](src/content/events/aws-passrole.md) | Promoted permission-versus-event distinction into description and log source. Kept RunInstances sample; removed universal MFA-bypass and unproven credential-use claims. Retained T1548/privilege-escalation only; normalized AMI/instance IDs. |
| [CreateServiceLinkedRole](src/content/events/aws-createservicelinkedrole.md) | Corrected service-defined trust/permissions and SCP-exemption interpretation. Made sample explicitly a direct IAMUser request and aligned user-agent command, removing contradictory automatic GuardDuty service-caller attribution. |
| [CreateOpenIDConnectProvider](src/content/events/aws-createopenidconnectprovider.md) | Added role-trust/token-validation prerequisites, audience and TLS/signing-key distinctions. Replaced invalid thumbprint with a 40-character hex placeholder; added defense-impairment for existing T1484.002. |
| [CreateSAMLProvider](src/content/events/aws-createsamlprovider.md) | Separated metadata registration from usable federation; removed invented provider software/ownership claims and added trust/assertion checks. Added defense-impairment for existing T1484.002. |
| [AssumeRoleWithSAML](src/content/events/aws-assumerolewithsaml.md) | Added session-duration and policy constraints; removed inferred hardware MFA and universal AWS Internal network-path claims. Added IdP/session correlation and contextual mapping limits. |
| [AssumeRoleWithWebIdentity](src/content/events/aws-assumerolewithwebidentity.md) | Added duration/policy constraints and token/trust checks; removed assertion that branch subject proves branch-restricted role trust or a particular triggering push. |
| [GetFederationToken](src/content/events/aws-getfederationtoken.md) | Corrected maximum from 12 to 36 hours for IAM-user sessions, long-term caller requirement, session-policy limits and resource-policy exception, IAM/STS usage restrictions, and containment caveats. Removed T1528 and credential-access mapping because issuance is not token theft. |

All ten now include investigation fields, outcome checks, sources, legitimate-use
context, synthetic-sample caveats, and bottom review provenance. Existing generic
role/federation mappings are explicitly conditional on supporting evidence.
Generated MITRE metadata remains unchanged.

### Sources

- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AddRoleToInstanceProfile.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [Operation documentation](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateIamInstanceProfile.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [Operation documentation](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ReplaceIamInstanceProfileAssociation.html)
- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [MITRE ATT&CK T1548](https://attack.mitre.org/techniques/T1548/)
- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceLinkedRole.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html)
- [Related AWS guidance](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc_verify-thumbprint.html)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
- [Operation documentation](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html)
- [Operation documentation](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
- [Operation documentation](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
- [Operation documentation](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetFederationToken.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html)

### Validation and remaining limits

Production build passed; JSON, section, internal-link, technique-ID, and rendered
footer checks passed for all ten pages. Verified the PassRole/RunInstances exception,
parsed nested policy documents, checked normalized EC2 identifier formats and the
40-character hexadecimal thumbprint, and confirmed exactly one review note after
related events. Whitespace checks passed. Catalog count: 81 reviewed, 181 remaining
out of 262. No cloud changes, credential requests, deployment, or lab captures.
Exact CloudTrail wrappers, field presence, timestamp formatting, token placeholders,
and metadata redaction remain unverified against captured events. Provider control,
event-time trust, workload access, actual effective permissions, propagation, and
session containment require evidence beyond these synthetic illustrations.

## September 30, 2026 — Credentials, secrets, and EC2 access (15 events)

This round follows the user’s explicit request for fifteen entries; the standing
ten-entry cadence in AGENTS.md was not changed.

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [ChangePassword](src/content/events/aws-changepassword.md) | Added old-password requirement, caller-only scope, root exclusion, and separate administrator reset. Removed automatic full-lockout and credential-harvesting claims. |
| [CreateVirtualMFADevice](src/content/events/aws-createvirtualmfadevice.md) | Separated creation from EnableMFADevice enrollment; explained multiple devices and removed guaranteed lockout/password-reset persistence. Refined T1098 to contextual T1098.005. |
| [DeleteAccessKey](src/content/events/aws-deleteaccesskey.md) | Qualified key-specific disruption, permanent deletion, and separate sessions/credentials. Removed invented completed rotation and immediate universal failure. |
| [UpdateAccessKey](src/content/events/aws-updateaccesskey.md) | Corrected the target from an ASIA temporary key to a fictional AKIA long-term key. Aligned narrative with Inactive, separated reactivation and secret possession, and added impact/T1531. |
| [DeleteUser](src/content/events/aws-deleteuser.md) | Expanded dependency cleanup and DeleteConflict handling; separated identity removal from resource destruction and removed invented prerequisite chain. |
| [GetSessionToken](src/content/events/aws-getsessiontoken.md) | Added long-term caller, duration, authentication-operation and IAM/STS restrictions. Removed hardware inference, malformed narrative, T1528/credential-access; retained contextual cloud-account mapping and corresponding tactics. |
| [GetPasswordData](src/content/events/aws-getpassworddata.md) | Explained encrypted/possibly empty password data and matching private-key requirement; removed invented prior key theft and plaintext access claims. Normalized instance ID. |
| [CreateKeyPair](src/content/events/aws-createkeypair.md) | Separated creation from deployment to guests, clarified one-time private-key delivery and regional scope, normalized key ID, and removed direct SSH lateral-movement mapping. |
| [ImportKeyPair](src/content/events/aws-importkeypair.md) | Separated public-key registration from host access; replaced malformed public material with public test-vector encoding and matching ED25519 SHA-256 fingerprint. Removed direct lateral-movement mapping. |
| [SendSSHPublicKey](src/content/events/aws-sendsshpublickey.md) | Added guest/network requirements and publication-versus-session distinction; removed persistent-key mapping and clarified 60-second authentication window. Repaired public-key encoding and instance ID. |
| [SendSerialConsoleSSHPublicKey](src/content/events/aws-sendserialconsolesshpublickey.md) | Added serial port 0, supported-instance/guest prerequisites and transport-versus-login distinction; removed persistent authorized_keys mapping and repaired example formats. |
| [EnableSerialConsoleAccess](src/content/events/aws-enableserialconsoleaccess.md) | Added per-Region account scope, organizational declarative-policy control, and separate connection requirements. Removed automatic-access/bypass claims. |
| [GetSecretValue](src/content/events/aws-getsecretvalue.md) | Added version selection, KMS authorization, and secret-value exclusion from CloudTrail. Removed unsupported downstream RDS story and discovery/T1526. |
| [GetParameters](src/content/events/aws-getparameters.md) | Added ten-name limit, type-specific decryption, and partial results; removed claims that decryption proves harvesting or that all requested names were SecureString. Removed discovery/T1526. |
| [GetAuthorizationToken](src/content/events/aws-getauthorizationtoken.md) | Added 12-hour lifetime and IAM/repository permission limits; separated issuance from image use, metadata theft and container escape. Replaced T1552 with contextual T1078.004 and associated tactics. |

All fifteen include investigation fields, outcome checks, legitimate-use context,
primary-source links, synthetic-sample limits, and September 30 bottom review
provenance. Generated MITRE metadata remains unchanged. Public test-key material
is illustrative; no private key was generated or stored and no key was published.

### Sources

- [ChangePassword API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ChangePassword.html)
- [CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
- [CreateVirtualMFADevice API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateVirtualMFADevice.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
- [DeleteAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html)
- [UpdateAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html)
- [DeleteUser API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html)
- [GetSessionToken API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [GetPasswordData API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetPasswordData.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
- [CreateKeyPair API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateKeyPair.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-key-pairs.html)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
- [ImportKeyPair API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html)
- [SendSSHPublicKey API](https://docs.aws.amazon.com/ec2-instance-connect/latest/APIReference/API_SendSSHPublicKey.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-methods.html)
- [MITRE ATT&CK T1021.004](https://attack.mitre.org/techniques/T1021/004/)
- [SendSerialConsoleSSHPublicKey API](https://docs.aws.amazon.com/ec2-instance-connect/latest/APIReference/API_SendSerialConsoleSSHPublicKey.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)
- [EnableSerialConsoleAccess API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_EnableSerialConsoleAccess.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html)
- [MITRE ATT&CK T1021](https://attack.mitre.org/techniques/T1021/)
- [GetSecretValue API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html)
- [Related AWS guidance](https://docs.aws.amazon.com/secretsmanager/latest/userguide/monitoring-cloudtrail.html)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
- [GetParameters API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html)
- [Related AWS guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html)
- [GetAuthorizationToken API](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html)

### Validation and remaining limits

Production build passed (393 pages); whitespace checks passed. Parsed all fifteen
JSON samples and checked event names, sections, internal links, technique IDs,
normalized EC2/key identifiers, long-term target-key prefix, SSH public-key wire
encoding, imported-key base64 and computed fingerprint, and exactly one September
30 review note after related events on each generated page. Catalog count:
96 reviewed, 166 remaining of 262. No cloud operations, credential requests,
connections, deployment, or captured-log validation occurred. Exact CloudTrail
field presence, response wrappers, timestamps, password/secret redaction, and key
serialization remain unverified against captures. Effective access, per-item read
outcomes, session containment, MFA enrollment, and host authentication require
additional evidence. Only these fifteen event pages were reviewed in this round.

## September 30, 2026 — Snapshots, exports, and resource deletion (15 events)

Reviewed fifteen entries as explicitly requested. Standing batch guidance remains unchanged.

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [CreateSnapshot](src/content/events/aws-createsnapshot.md) | Added asynchronous state, written-block consistency, and encryption; removed invented PII and guaranteed share. Corrected EBS sharing terminology in replacement guidance. Removed direct T1537/exfiltration mapping. |
| [CreateImage](src/content/events/aws-createimage.md) | Added block-device scope, excluded memory/instance-store contents, clarified noReboot consistency, and required image readiness. Removed stealth and guaranteed sharing/access claims; retained collection/T1530 only. |
| [CreateDBSnapshot](src/content/events/aws-createdbsnapshot.md) | Distinguished manual DB-instance snapshots from cluster snapshots, added completion/encryption checks, removed manual-is-malicious claim and direct T1537/exfiltration mapping. |
| [ModifySnapshotAttribute](src/content/events/aws-modifysnapshotattribute.md) | Added attribute/direction checks, encrypted/public/default-key restrictions, and separate KMS/recipient-use evidence. Removed invented mounted-secret extraction; retained T1537 only. |
| [ModifyDBSnapshotAttribute](src/content/events/aws-modifydbsnapshotattribute.md) | Added manual/public/encrypted restrictions and copy-before-restore for shared encrypted snapshots. Removed guaranteed direct restore and collection/T1530 mapping. |
| [RestoreDBInstanceFromDBSnapshot](src/content/events/aws-restoredbinstancefromdbsnapshot.md) | Separated new-instance creation from production state and actual network/database access; removed automatic network-bypass claims and T1537. Normalized security-group ID. |
| [CreateInstanceExportTask](src/content/events/aws-createinstanceexporttask.md) | Corrected impossible cross-account bucket story to same-account export staging. Added Region, ACL/Object Ownership, encryption and single-disk limits; removed completed multi-disk OVA claims and T1537. |
| [StartExportTask](src/content/events/aws-startexporttask.md) | Added regional destination, export-role trust, S3/KMS controls, asynchronous completion, partial-export checks, and Parquet-versus-restorable-snapshot distinction. |
| [DeleteSnapshot](src/content/events/aws-deletesnapshot.md) | Added Recycle Bin, AMI root dependencies, backup-managed deletion, protection and remaining-copy checks. Removed RDS-volume conflation; added contextual T1490 recovery inhibition. |
| [DeleteVolume](src/content/events/aws-deletevolume.md) | Added available-state requirement and independent snapshots; removed invented prior root-volume/termination history. |
| [DeleteDBInstance](src/content/events/aws-deletedbinstance.md) | Added deployment-type distinction, protection, final-snapshot rules, automated/manual/independent backup handling, and completion checks. |
| [DeleteDBCluster](src/content/events/aws-deletedbcluster.md) | Expanded scope to Aurora and Multi-AZ clusters and distinguished member cleanup behavior. Added protection and recovery checks without promising all backups are erased. |
| [DeleteGlobalCluster](src/content/events/aws-deleteglobalcluster.md) | Corrected global-container deletion versus regional data destruction; detached clusters may survive. Retained explicitly contextual destructive-sequence mapping. |
| [DeleteFileSystem](src/content/events/aws-deletefilesystem.md) | Added replication-configuration removal prerequisite and asynchronous completion; removed invented prior exfiltration and total recovery-loss claim. |
| [TerminateInstances](src/content/events/aws-terminateinstances.md) | Added per-instance outcome/protection, DeleteOnTermination, instance-store loss, retained snapshots and replacement instances; removed inferred backup-workload destruction. |

All fifteen now include investigation fields, outcome and final-state checks,
legitimate-use context, source links, synthetic-sample caveats, and bottom review
provenance. Normalized fictional EC2/EBS/EFS identifiers consistently within each
sample, including response IDs and export object keys. Generated MITRE data was
not changed.

### Sources

- [CreateSnapshot API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSnapshot.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [CreateImage API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateImage.html)
- [CreateDBSnapshot API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBSnapshot.html)
- [ModifySnapshotAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySnapshotAttribute.html)
- [Related AWS guidance](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [ModifyDBSnapshotAttribute API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html)
- [RestoreDBInstanceFromDBSnapshot API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBInstanceFromDBSnapshot.html)
- [CreateInstanceExportTask API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateInstanceExportTask.html)
- [Related AWS guidance](https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-prerequisites.html)
- [Related AWS guidance](https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-limits.html)
- [StartExportTask API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_StartExportTask.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ExportSnapshot.html)
- [DeleteSnapshot API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteSnapshot.html)
- [Related AWS guidance](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-deleting-snapshot.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [DeleteVolume API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteVolume.html)
- [DeleteDBInstance API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBInstance.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonRDS/UserGuide/USER_DeleteInstance.html)
- [DeleteDBCluster API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBCluster.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonRDS/AuroraUserGuide/USER_DeleteCluster.html)
- [DeleteGlobalCluster API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteGlobalCluster.html)
- [DeleteFileSystem API](https://docs.aws.amazon.com/efs/latest/APIReference/API_DeleteFileSystem.html)
- [TerminateInstances API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TerminateInstances.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [RDS CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [EFS CloudTrail logging](https://docs.aws.amazon.com/efs/latest/ug/logging-using-cloudtrail.html)

### Validation and remaining limits

Production build passed (393 pages), as did whitespace checks. Parsed all fifteen
sample JSON records; verified event names, required sections, internal links,
technique IDs, normalized resource identifier formats, and exactly one September
30 review note after related events on each generated page. Catalog count:
111 reviewed, 151 remaining of 262. No cloud changes, destructive tests, exports,
deployment, or lab captures occurred. Exact CloudTrail serialization and response
wrappers remain unverified. Task completion, encryption permissions, recipient
ownership/use, actual storage contents, recovery copies, and deployment-specific
backup outcomes require external evidence. RDS backup behavior must be evaluated
with deployment type, request flags, and AWS Backup policies rather than the API
reference’s broad introductory deletion statement alone. Only these fifteen
entries were reviewed in this batch.

## September 30, 2026 — S3 access, KMS, and related data handling (15 events)

Reviewed fifteen entries as explicitly requested; standing batch guidance remains unchanged.

### Reviewed events and corrections

| Event | Corrections and additions |
| --- | --- |
| [CopyObject](src/content/events/aws-copyobject.md) | Added source/destination authorization, copy-size limit, embedded-error handling, and destination encryption defaults. Removed claims of automatic encryption removal and Region-based evasion; broadened data-event collection guidance. |
| [DeleteObject](src/content/events/aws-deleteobject.md) | Added version-specific deletion, delete markers, suspended versioning, retention/MFA controls and nonexistent-key success; removed invented parser impact and trail-only collection claim. |
| [GetObject](src/content/events/aws-getobject.md) | Added data-event collection requirements, versions/ranges and retrieval constraints; removed invented federation/caller geography. Removed T1537/exfiltration, retained collection/T1530. |
| [PutBucketAcl](src/content/events/aws-putbucketacl.md) | Corrected public-read bucket ACL to bucket listing rather than all-object read access. Added Object Ownership and Block Public Access constraints; removed T1537. |
| [PutBucketLifecycle](src/content/events/aws-putbucketlifecycle.md) | Corrected inference that the event proves legacy API tooling; linked the already-reviewed configuration API entry. Added full replacement, prefix/age/version scope, asynchronous expiration and separate noncurrent expiry. |
| [PutBucketPolicy](src/content/events/aws-putbucketpolicy.md) | Added full-policy replacement, cross-account authorization and explicit-deny/KMS limits; removed everyone-in-external-account access and universal IAM-bypass claims. Retained contextual T1537 only. |
| [PutBucketPublicAccessBlock](src/content/events/aws-putbucketpublicaccessblock.md) | Explained each control, stricter account/access-point settings, and fixed-account policy versus public access. Removed claim that disabling all flags is a prerequisite for every external grant. |
| [PutBucketReplication](src/content/events/aws-putbucketreplication.md) | Added replacement semantics, versioning/role prerequisites, live versus batch scope, filters, KMS opt-in and completion checks. Removed every-object replication and source-invisibility claims. |
| [DisableKey](src/content/events/aws-disablekey.md) | Distinguished KMS key from data key, reversible disablement from erasure, management versus cryptographic operations, caching and independent regional state. Removed immediate universal-service-failure claims. |
| [PutKeyPolicy](src/content/events/aws-putkeypolicy.md) | Added external IAM authorization, supported cross-account operation limits, ciphertext/context requirements and safety-check scope. Removed claims of universal kms:* or automatic decryption by every external principal. |
| [SharedSnapshotCopyInitiated](src/content/events/aws-sharedsnapshotcopyinitiated.md) | Clarified owner-side service notification and initiation versus completion. Removed unverified directional account fields and individual principal ID; normalized snapshot ID. Retained T1537 only. |
| [SharedSnapshotVolumeCreated](src/content/events/aws-sharedsnapshotvolumecreated.md) | Clarified service notification versus host mount/read evidence. Removed unverified service-detail fields including inconsistent cross-Region availability zone; normalized snapshot ID. Retained T1537 only. |
| [ModifyDBInstance](src/content/events/aws-modifydbinstance.md) | Added parameter-specific timing and actual routing/security-group/authentication checks. Removed in-place encryption-disable and stolen-password claims. Changed T1213.006/T1537 to contextual T1686.001/defense-impairment; normalized security-group ID. |
| [PutImage](src/content/events/aws-putimage.md) | Separated manifest/tag registration from layer upload, added tag mutability and consumer-digest checks. Repaired descriptor hashes and response manifest; computed matching manifest digest. No real image/payload was created. |
| [UpdateFindingsFeedback](src/content/events/aws-updatefindingsfeedback.md) | Preserved empty ATT&CK mappings, removed contradictory T1685 narrative and invented finding types. Distinguished feedback from archive/suppression and caller-supplied pentest claim from approval. |

All fifteen now include outcome checks, fields, investigation steps, source links,
legitimate-use context and bottom review provenance. Service-event examples were
reduced to explicitly illustrative minimal fields rather than preserving invented
directional semantics. Generated MITRE metadata and the previously reviewed
PutBucketLifecycleConfiguration entry were not changed.

### Sources

- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html)
- [S3 CloudTrail logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAcl.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycle.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html)
- [Related AWS guidance](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html)
- [Related AWS guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html)
- [Operation documentation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)
- [Operation documentation](https://docs.aws.amazon.com/kms/latest/APIReference/API_DisableKey.html)
- [Related AWS guidance](https://docs.aws.amazon.com/kms/latest/developerguide/enabling-keys.html)
- [Related AWS guidance](https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html)
- [MITRE ATT&CK T1489](https://attack.mitre.org/techniques/T1489/)
- [Operation documentation](https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html)
- [Related AWS guidance](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [Operation documentation](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [Related AWS guidance](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [Operation documentation](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
- [Operation documentation](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImage.html)
- [Related AWS guidance](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html)
- [MITRE ATT&CK T1525](https://attack.mitre.org/techniques/T1525/)
- [Operation documentation](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateFindingsFeedback.html)

### Validation and remaining limits

Production build passed (393 pages), as did whitespace checks. Parsed fifteen
sample JSON records plus nested KMS policy and ECR manifest documents. Checked
event names, data/service-event categories, sections, internal links, technique
IDs, normalized snapshot identifiers, ECR descriptor-hash lengths and exact
manifest digest/response consistency, and exactly one September 30 review note
after related events on every generated page. Catalog count: 126 reviewed,
136 remaining out of 262. No cloud changes, uploads, key operations, deployment,
or captured-log validation occurred. Exact CloudTrail field presence, service-event
schemas, redaction, wrappers and timestamps remain unverified. Effective access,
replication/copy outcomes, snapshot consumer actions, KMS service impact, and ECR
payload/consumer behavior need evidence beyond the samples. The two lifecycle
pages intentionally retain existing URLs and explain their event-name overlap;
no catalog consolidation was performed in this accuracy batch.


## September 30, 2026 — Lambda, SSM, and orchestration review (15 events)

Reviewed the next fifteen events at the user’s requested batch size. Standing
repository cadence guidance was not changed. This is documentation research and
synthetic-example correction, not captured-log or runtime validation.

### Changes

| Event | Corrections |
| --- | --- |
| [AddPermission20150331v2](src/content/events/aws-addpermission20150331v2.md) | Clarified additive policy statements, qualifier scope, cross-account identity authorization, and invocation versus code/role access. Removed unsupported trigger mapping; retained contextual T1098. |
| [UpdateFunctionCode20150331v2](src/content/events/aws-updatefunctioncode20150331v2.md) | Clarified $LATEST, publish=false, immutable versions, alias routing, and pending update status. Removed fabricated package hash and unsupported script-execution mapping; retained contextual T1546. |
| [UpdateFunctionConfiguration20150331v2](src/content/events/aws-updatefunctionconfiguration20150331v2.md) | Removed Environment from both CloudTrail request and response examples per AWS documentation. Added PassRole/trust/layer constraints and version checks; removed unsupported T1059 execution mapping. |
| [Invoke](src/content/events/aws-invoke.md) | Distinguished synchronous, asynchronous, and DryRun modes, data-event collection, retries, and runtime outcome. Retained T1648; removed generic T1059. |
| [CreateAssociation](src/content/events/aws-createassociation.md) | Removed applyOnlyAtCronInterval from the rate-expression sample. Distinguished association creation from per-node execution and clarified target changes and prerequisites. |
| [SendCommand](src/content/events/aws-sendcommand.md) | Removed unsupported interactive parameter and invented response-redaction text; normalized instance IDs. Added per-node/plugin outcome checks and bounded credential-transfer claims. |
| [StartSession](src/content/events/aws-startsession.md) | Clarified document-dependent session mode and lifecycle versus command evidence. Documented unsupported content logging for SSH/port forwarding; normalized identifiers and removed unsupported T1059. |
| [ResumeSession](src/content/events/aws-resumesession.md) | Clarified reconnection eligibility and authorization rather than arbitrary session takeover. Added lifecycle correlation and logging limits; removed unsupported T1059. |
| [CreateDevEndpoint](src/content/events/aws-createdevendpoint.md) | Corrected unsupported Glue 4.0 endpoint to illustrative legacy 1.0; documented legacy API/CLI workflow and role/network/readiness constraints. Replaced malformed SSH data with a generated example RSA public key. |
| [UpdateDevEndpoint](src/content/events/aws-updatedevendpoint.md) | Clarified key/argument/library updates versus execution-role changes. Replaced malformed SSH key with the same illustrative RSA public key and required connection evidence. |
| [StartBuild](src/content/events/aws-startbuild.md) | Separated initiating caller from build service role and queued status from actual script execution. Added override, phase, log, and effective-permission checks. |
| [CreateStack](src/content/events/aws-createstack.md) | Distinguished capability acknowledgement from permission grants and stack ID from completed provisioning. Required template/resource evidence; narrowed mappings to contextual T1072/execution. |
| [PutRule](src/content/events/aws-putrule.md) | Clarified create/update replacement semantics, separately configured targets, event delivery, and match/outcome evidence. |
| [PutTargets](src/content/events/aws-puttargets.md) | Added a source-account execution role to the cross-account Lambda target sample and documented separate target resource-policy requirements. Added per-entry failure and delivery checks. |
| [CreateAccessEntry](src/content/events/aws-createaccessentry.md) | Replaced asserted system:masters privilege with custom-group RBAC investigation; documented authentication mode, policy association, and eventual consistency. Used illustrative clusterName request spelling and corrected epoch timestamps to match eventTime. |

All fifteen include fields, four investigation steps, legitimate-use context,
primary documentation links, and bottom-of-page review provenance. Removed
unsupported claims of successful execution, credential theft, or administrator
access based solely on accepted configuration requests. Existing inert script
strings were retained as synthetic evidence; none were executed. The SSH key
was generated only in a temporary local directory; its private half was discarded
and only the illustrative public key appears in the catalog.

### Sources

- [AddPermission20150331v2: Operation documentation](https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html)
- [AddPermission20150331v2: Related AWS guidance](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)
- [AddPermission20150331v2: MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [UpdateFunctionCode20150331v2: Operation documentation](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionCode.html)
- [UpdateFunctionCode20150331v2: MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
- [UpdateFunctionConfiguration20150331v2: Operation documentation](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionConfiguration.html)
- [Invoke: Operation documentation](https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html)
- [Invoke: MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [CreateAssociation: Operation documentation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateAssociation.html)
- [CreateAssociation: Related AWS guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/state-manager-about.html)
- [CreateAssociation: MITRE ATT&CK T1053](https://attack.mitre.org/techniques/T1053/)
- [CreateAssociation: MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
- [SendCommand: Operation documentation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html)
- [SendCommand: MITRE ATT&CK T1059](https://attack.mitre.org/techniques/T1059/)
- [StartSession: Operation documentation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartSession.html)
- [StartSession: Related AWS guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-logging.html)
- [StartSession: MITRE ATT&CK T1021](https://attack.mitre.org/techniques/T1021/)
- [ResumeSession: Operation documentation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ResumeSession.html)
- [CreateDevEndpoint: Operation documentation](https://docs.aws.amazon.com/glue/latest/webapi/API_CreateDevEndpoint.html)
- [CreateDevEndpoint: Related AWS guidance](https://docs.aws.amazon.com/glue/latest/dg/development.html)
- [CreateDevEndpoint: Related AWS guidance](https://docs.aws.amazon.com/glue/latest/dg/dev-endpoints.html)
- [UpdateDevEndpoint: Operation documentation](https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateDevEndpoint.html)
- [StartBuild: Operation documentation](https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html)
- [CreateStack: Operation documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html)
- [CreateStack: MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
- [PutRule: Operation documentation](https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutRule.html)
- [PutTargets: Operation documentation](https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutTargets.html)
- [PutTargets: Related AWS guidance](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-cross-account.html)
- [CreateAccessEntry: Operation documentation](https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessEntry.html)
- [CreateAccessEntry: Related AWS guidance](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)
- [CreateAccessEntry: Related AWS guidance](https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html)

### Validation and remaining limits

Production build passed, as did git diff whitespace checks. Parsed all fifteen
JSON samples and the embedded Lambda policy and EventBridge pattern. Checked
event names, required sections, internal event links, technique/tactic alignment,
Invoke data-event classification, valid 2048-bit RSA public-key structure, and
targeted sample corrections. All fifteen built pages contain exactly one
September 30 review note after related events where that section is present.
Catalog count: **141 reviewed, 121 remaining out of 262**.

Exact CloudTrail field spelling/presence, response wrappers, redaction, and
timestamp serialization still require captured-log validation; in particular,
the EKS clusterName request representation is illustrative. Actual effective
authorization, endpoint availability, host execution, build phases, stack
resources, rule delivery, and Kubernetes actions need environment-specific
evidence. No cloud calls, deployments, or commits were made.


## September 30, 2026 — Azure and Entra identity review (10 events)

Documentation review and synthetic sample corrections for the next ten entries.

### Changes

| Event | Corrections |
| --- | --- |
| [add-application](src/content/events/azure-add-application.md) | Separated application object, client ID, and tenant service principal. Corrected identical object/client IDs and removed unsupported compromise/credential-chain claims. |
| [add-service-principal](src/content/events/azure-add-service-principal.md) | Clarified tenant-local identity, application linkage, and separately established authentication/authorization. Removed undocumented provisioning-type assertions and unverified supplemental fields. |
| [add-user](src/content/events/azure-add-user.md) | Removed unsupported contractor/admin-role/client-interface claims. Distinguished enabled user creation from entitlement and sign-in; narrowed mapping to T1136.003. |
| [add-owner-to-application](src/content/events/azure-add-owner-to-application.md) | Corrected application-registration versus enterprise-application ownership. Removed automatic administrator-boundary bypass and new-consent claims; added credential and effective-grant investigation. |
| [add-owner-to-group](src/content/events/azure-add-owner-to-group.md) | Distinguished ownership from membership/role access, assigned from dynamic membership, and active from eligible ownership. Preserved documented delegated management of role-assignable groups without inventing group role assignments; omitted unverified groupType. |
| [add-member-to-role](src/content/events/azure-add-member-to-role.md) | Clarified directory roles versus Azure RBAC, scope/lifetime/PIM checks, and context-dependent severity. Corrected role-instance versus role-template ID inconsistency. |
| [add-role-definition](src/content/events/azure-add-role-definition.md) | Qualified title as Azure RBAC and identified the actual ARM roleDefinitions/write operation. Corrected NotActions semantics, assignment requirements, wildcard/source-disk claims, and roleType payload property; omitted fabricated ticks-based ID. |
| [update-role-definition](src/content/events/azure-update-role-definition.md) | Qualified title as Azure RBAC; corrected AssignableScopes versus assignment scope and control-plane versus data-plane access. Removed invented prior role history and subscription-wide escalation claim; omitted fabricated ticks-based ID. |
| [add-app-role-assignment-to-service-principal](src/content/events/azure-add-app-role-assignment-to-service-principal.md) | Clarified principalId/resourceId/appRoleId linkage and application versus delegated permission. Verified the Graph RoleManagement.ReadWrite.Directory application permission ID, removed invented granting-UPN detail, and required authentication/use evidence. Corrected recipient ID collision with Phoenix-Backup sample. |
| [consent-to-application](src/content/events/azure-consent-to-application.md) | Corrected tenant-wide delegated consent versus unattended application access. Removed invented elevateAccess-to-Global-Administrator chain and token/data-access claims; added actual grant and user-context checks. |

All ten now contain investigation fields, four investigation steps, source links,
legitimate-use context, and bottom review provenance. Existing event URLs remain
unchanged. The ARM role-definition pages explicitly distinguish their catalog
labels from the similarly named Entra RoleManagement activities.

### Sources

- [add-application: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/application-post-applications?view=graph-rest-1.0)
- [add-application: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [add-application: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [add-application: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [add-application: MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
- [add-service-principal: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-serviceprincipals?view=graph-rest-1.0)
- [add-user: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0)
- [add-owner-to-application: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/application-post-owners?view=graph-rest-1.0)
- [add-owner-to-application: Microsoft documentation](https://learn.microsoft.com/en-us/entra/fundamentals/users-default-permissions)
- [add-owner-to-application: MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [add-owner-to-group: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/group-post-owners?view=graph-rest-1.0)
- [add-owner-to-group: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)
- [add-owner-to-group: Microsoft documentation](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/groups-renew-extend)
- [add-member-to-role: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/directoryrole-post-members?view=graph-rest-1.0)
- [add-member-to-role: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [add-member-to-role: MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [add-role-definition: Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions)
- [add-role-definition: Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments)
- [add-role-definition: Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles)
- [add-role-definition: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/authorization/role-definitions/create-or-update?view=rest-authorization-2022-04-01)
- [add-role-definition: Microsoft documentation](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [add-app-role-assignment-to-service-principal: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-approleassignments?view=graph-rest-1.0)
- [add-app-role-assignment-to-service-principal: Microsoft documentation](https://learn.microsoft.com/en-us/graph/permissions-reference)
- [consent-to-application: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview)
- [consent-to-application: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity-platform/delegated-access-primer)
- [consent-to-application: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0)
- [consent-to-application: MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)

### Validation and remaining limits

Production build passed (393 pages), as did git diff whitespace checks. Parsed
all ten JSON samples, nested modified-property values, and ARM role-definition
request/response JSON. Checked corrected object/client and role-instance/template
identifiers, technique/tactic alignment, sections, internal links, and exactly
one September 30 review note after related events on each rendered page where
that section is present. Catalog: **151 reviewed, 111 remaining out of 262**.

No tenant operations, sign-ins, deployment, or commits were performed. Samples
remain synthetic: exact audit target ordering, modified-property naming, optional
Activity Log request/response bodies, and export-specific serialization require
captured-log validation. Effective assignments, consent grants, group configuration,
credential availability, and subsequent resource access require tenant evidence.


## September 30, 2026 — Federated identity credential review (1 event)

Reviewed [Add Federated Identity Credential](src/content/events/azure-add-federated-identity-credential.md)
at the user’s requested single-event cadence. Clarified external-token trust
versus authorization grants and successful authentication. Removed claims that
federation bypasses monitoring or produces no credential audit signals. Explained
why client-secret rotation alone does not remove a separate federated trust.
Distinguished the shared GitHub issuer from workload/repository control and a
branch subject from a unique workflow. Added fields, four investigation steps,
source links, and bottom review provenance; retained contextual T1098.001.

Normalized the sample’s en dash to the documented audit activity’s ASCII hyphen.
The page title describes the operation, not a guaranteed audit activity label;
exact federation-specific modified-property serialization remains explicitly
unverified. No synthetic record is represented as a captured fixture.

### Sources

- [Create a federated identity credential](https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-post?view=graph-rest-1.0)
- [Workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation)
- [Configure external workload trust](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust)
- [Entra audit activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)

### Validation and remaining limits

Production build passed (393 pages), along with whitespace checks. Parsed sample
and nested modified-property JSON; checked sections, internal link, technique
mapping, and exactly one review note after related events in the rendered page.
Catalog: **152 reviewed, 110 remaining out of 262**. No cloud changes, token
exchanges, workflow execution, deployment, or commits were performed. Actual
workload control, trust configuration, sign-in outcomes, and resource access need
tenant evidence; exact audit activity and payload shape need captured-log validation.


## October 4, 2026 — Azure identity, Automation, and Compute review (20 events)

Reviewed twenty entries at the user’s requested cadence; standing AGENTS.md batch
guidance was not changed. This is documentation research and synthetic-example
correction, not captured-log or cloud runtime validation.

### Changes

| Event | Corrections |
| --- | --- |
| [add-eligible-member-to-role-in-pim-completed](src/content/events/azure-add-eligible-member-to-role-in-pim-completed.md) | Distinguished eligibility from activation and permanent eligibility from permanent active access. Removed elevateAccess-to-directory-role claims; corrected role instance/template ID inconsistency. |
| [add-verified-domain](src/content/events/azure-add-verified-domain.md) | Corrected verification completion versus initiation, separated Managed domain verification from federation trust, and removed automatic Golden SAML/tenant-wide impersonation claims. Cleared unsupported ATT&CK mappings. |
| [admin-registered-security-info](src/content/events/azure-admin-registered-security-info.md) | Added method-policy/SSPR requirements and operator-authority checks. Removed inferred phone ownership, User Administrator authority, and automatic SMS reset claims. |
| [copyblob](src/content/events/azure-copyblob.md) | Corrected source/destination interpretation, asynchronous completion, and unrelated disk-export chain. Identified TenantId as workspace ID, removed unsupported RequestId and fabricated authentication hash, and omitted source SAS query. |
| [disable-strong-authentication](src/content/events/azure-disable-strong-authentication.md) | Clarified per-user MFA versus Conditional Access/security defaults. Removed password-reset survival, universal MFA bypass, and inferred MSOnline/elevateAccess claims. |
| [invite-external-user](src/content/events/azure-invite-external-user.md) | Separated invitation, guest creation/redemption, and entitlements; covered existing-guest redemption reset. Removed implied tenant-wide resource access and unsupported actor/guest-control claims. |
| [microsoft-appconfiguration-configurationstores-listkeys-action](src/content/events/azure-microsoft-appconfiguration-configurationstores-listkeys-action.md) | Corrected read-only/read-write primary/secondary key sets; added key-auth/network constraints and distinction between Key Vault references and retrieved secrets. |
| [microsoft-authorization-elevateaccess-action](src/content/events/azure-microsoft-authorization-elevateaccess-action.md) | Corrected / root versus tenant root management group, User Access Administrator versus Owner/data access, and direction of privilege grant. Added tenant-level log collection and separate revocation; replaced T1078.004/stealth with contextual T1098.003/privilege-escalation. Removed inconsistent token epochs. |
| [microsoft-authorization-locks-delete](src/content/events/azure-microsoft-authorization-locks-delete.md) | Clarified lock level, inherited protections, and control-plane limits. Lock removal alone neither grants deletion permission nor destroys data. |
| [microsoft-authorization-roleassignments-delete](src/content/events/azure-microsoft-authorization-roleassignments-delete.md) | Added remaining/inherited/group grants and propagation checks; removed automatic defender lockout claims from deletion of one Reader assignment. |
| [microsoft-automation-automationaccounts-credentials-read](src/content/events/azure-microsoft-automation-automationaccounts-credentials-read.md) | Corrected ARM metadata read versus runtime PSCredential retrieval. Flagged lack of typical default Activity Log GET coverage; replaced fabricated audit wrapper with minimal explicitly illustrative GET/metadata JSON and cleared credential-access mapping. |
| [microsoft-automation-automationaccounts-jobs-write](src/content/events/azure-microsoft-automation-automationaccounts-jobs-write.md) | Corrected runOn to Hybrid Worker group, separated job creation from worker execution, and removed invented runbook hijack/credential dumping/output chain. Retained contextual T1072 only. |
| [microsoft-automation-automationaccounts-runbooks-write](src/content/events/azure-microsoft-automation-automationaccounts-runbooks-write.md) | Corrected blanket metadata-only assertion: create/update supports publishContentLink. Added location to sample and separated resource changes, publication, triggers, and jobs. Narrowed to contextual T1072/execution. |
| [microsoft-automation-automationaccounts-webhooks-action](src/content/events/azure-microsoft-automation-automationaccounts-webhooks-action.md) | Corrected operation meaning to URI generation from Microsoft Automation Operations List. Replaced anonymous invocation/Automation identity sample with authenticated generateUri request at account scope; cleared execution mappings. |
| [microsoft-automation-automationaccounts-webhooks-write](src/content/events/azure-microsoft-automation-automationaccounts-webhooks-write.md) | Clarified webhook configuration versus URI generation, invocation, and job execution. Added request name, used illustrative one-year expiry, removed guaranteed response/log URI claims, and retained T1546/persistence only. |
| [microsoft-batch-batchaccounts-listkeys-action](src/content/events/azure-microsoft-batch-batchaccounts-listkeys-action.md) | Linked actual Get Keys API behind listKeys endpoint. Added SharedKey allowedAuthenticationModes prerequisite, network constraints, rotation, and separate job evidence. |
| [microsoft-compute-disks-begingetaccess-action](src/content/events/azure-microsoft-compute-disks-begingetaccess-action.md) | Distinguished asynchronous SAS access request from completed export. Added resource/network constraints and removed unproven download/cross-account transfer; retained contextual T1530/collection only. |
| [microsoft-compute-snapshots-begingetaccess-action](src/content/events/azure-microsoft-compute-snapshots-begingetaccess-action.md) | Removed invented prior snapshot and CopyBlob chain. Added final grant/transfer evidence, expiry/revocation, and export controls; retained contextual T1530/collection only. |
| [microsoft-compute-sshpublickeys-write](src/content/events/azure-microsoft-compute-sshpublickeys-write.md) | Distinguished stored public-key resource from guest authorized_keys installation or SSH use; cleared unsupported persistence/lateral-movement mappings. Replaced malformed key with a locally generated illustrative RSA public key; private half discarded. |
| [microsoft-compute-virtualmachines-delete](src/content/events/azure-microsoft-compute-virtualmachines-delete.md) | Corrected disk/NIC deleteOption versus forceDeletion and resource-group myths. Added asynchronous completion, retained-resource/backup inventory, and evidence-based impact assessment; removed invented exfiltration chain. |

All twenty now include fields, four investigation steps, sources, legitimate-use
context, and October 4 review provenance at the bottom. Removed fabricated ARM
ticks-based event IDs while retaining correlation/eventDataId where applicable.
Existing URLs are preserved, including the corrected webhook-URI operation page.
Generated MITRE metadata and prior reviewed entries were not changed.

### Sources

- [add-eligible-member-to-role-in-pim-completed: Microsoft documentation](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-add-role-to-user)
- [add-eligible-member-to-role-in-pim-completed: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [add-eligible-member-to-role-in-pim-completed: MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [add-verified-domain: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/domain-verify?view=graph-rest-1.0)
- [admin-registered-security-info: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [admin-registered-security-info: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-howitworks)
- [admin-registered-security-info: MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
- [admin-registered-security-info: MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [copyblob: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/storageservices/copy-blob)
- [copyblob: Microsoft documentation](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)
- [copyblob: MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [copyblob: MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [disable-strong-authentication: Microsoft documentation](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates)
- [invite-external-user: Microsoft documentation](https://learn.microsoft.com/en-us/graph/api/invitation-post?view=graph-rest-1.0)
- [invite-external-user: MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
- [microsoft-appconfiguration-configurationstores-listkeys-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/appconfiguration/configuration-stores/list-keys?view=rest-appconfiguration-2024-06-01)
- [microsoft-appconfiguration-configurationstores-listkeys-action: Microsoft documentation](https://learn.microsoft.com/en-us/azure/azure-app-configuration/concept-enable-rbac)
- [microsoft-appconfiguration-configurationstores-listkeys-action: MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
- [microsoft-authorization-elevateaccess-action: Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin)
- [microsoft-authorization-locks-delete: Microsoft documentation](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/lock-resources)
- [microsoft-authorization-locks-delete: MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [microsoft-authorization-roleassignments-delete: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/delete?view=rest-authorization-2022-04-01)
- [microsoft-authorization-roleassignments-delete: Microsoft documentation](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments)
- [microsoft-authorization-roleassignments-delete: MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
- [microsoft-automation-automationaccounts-credentials-read: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/credential/get?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-credentials-read: Microsoft documentation](https://learn.microsoft.com/en-us/azure/automation/shared-resources/credentials)
- [microsoft-automation-automationaccounts-credentials-read: Microsoft documentation](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [microsoft-automation-automationaccounts-jobs-write: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/job/create?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-jobs-write: MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
- [microsoft-automation-automationaccounts-runbooks-write: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/runbook/create-or-update?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-webhooks-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/operations/list?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-webhooks-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/webhook/generate-uri?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-webhooks-write: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/automation/webhook/create-or-update?view=rest-automation-2024-10-23)
- [microsoft-automation-automationaccounts-webhooks-write: Microsoft documentation](https://learn.microsoft.com/en-us/azure/automation/automation-webhooks)
- [microsoft-automation-automationaccounts-webhooks-write: MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
- [microsoft-batch-batchaccounts-listkeys-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/batchmanagement/batch-account/get-keys?view=rest-batchmanagement-2025-06-01)
- [microsoft-batch-batchaccounts-listkeys-action: Microsoft documentation](https://learn.microsoft.com/en-us/azure/batch/security-best-practices)
- [microsoft-compute-disks-begingetaccess-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/compute/disks/grant-access?tabs=HTTP&view=rest-compute-2024-03-01)
- [microsoft-compute-disks-begingetaccess-action: Microsoft documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-private-links-for-import-export-portal)
- [microsoft-compute-snapshots-begingetaccess-action: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/compute/snapshots/grant-access?view=rest-compute-2026-04-01)
- [microsoft-compute-sshpublickeys-write: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/compute/ssh-public-keys/create?view=rest-compute-2024-03-01)
- [microsoft-compute-sshpublickeys-write: Microsoft documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/ssh-keys-portal)
- [microsoft-compute-virtualmachines-delete: Microsoft documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/delete)
- [microsoft-compute-virtualmachines-delete: Microsoft documentation](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/delete?view=rest-compute-2026-04-01)
- [microsoft-compute-virtualmachines-delete: MITRE ATT&CK T1578.003](https://attack.mitre.org/techniques/T1578/003/)

### Validation and remaining limits

Production build passed (393 pages), as did git diff whitespace checks. Parsed
all twenty samples and embedded request/response/modified-property JSON. Checked
required sections, internal links, technique/tactic alignment, ARM operation
consistency, corrected webhook endpoint/caller, explicit metadata-only credential
request, distinct workspace/Entra tenant IDs, valid 2048-bit RSA public-key
structure, and one October 4 review note after related events on each rendered
page where present. Catalog: **172 reviewed, 90 remaining out of 262**.

Exact audit serialization, PIM category/service fields, optional request/response
bodies, source URI redaction, and tenant-specific log coverage still require
captured-log validation. No standard Activity Log read-event coverage is claimed
for Automation credential GET. Effective MFA, role access, copy/export completion,
worker execution, webhook use, and disk retention require environment evidence.
No tenant operations, secret retrieval, workflow execution, deployment, or commits
were performed. Only the example public key was retained from a temporary local
key-generation operation; no key was installed.


## October 5, 2026 — Azure content review (20 entries)

Reviewed the next twenty entries against Microsoft primary documentation and the
repository’s ATT&CK Enterprise v19.1 metadata. All pages now include investigation
steps, collection context, source links, explicit synthetic-sample limits, and the
October 5 review note at the bottom. Existing public slugs are preserved.

| Event | Substantive corrections |
| --- | --- |
| [azure-microsoft-compute-virtualmachines-extensions-write](src/content/events/azure-microsoft-compute-virtualmachines-extensions-write.md) | Clarified extension-dependent behavior and one-time Custom Script execution; removed automatic persistence claims and invalid protectedSettings string; marked payload partial. |
| [azure-microsoft-compute-virtualmachines-runcommand-action](src/content/events/azure-microsoft-compute-virtualmachines-runcommand-action.md) | Distinguished Action Run Command, agent/connectivity prerequisites, and requested versus confirmed key installation; replaced malformed key with the existing valid synthetic public key. |
| [azure-microsoft-compute-virtualmachines-write-(customscript)](src/content/events/azure-microsoft-compute-virtualmachines-write-(customscript).md) | Corrected generic VM write title and semantics; removed invalid embedded extension request and unsupported execution/persistence mappings; preserved public slug. |
| [azure-microsoft-containerregistry-registries-listcredentials-action](src/content/events/azure-microsoft-containerregistry-registries-listcredentials-action.md) | Clarified enabled admin account, shared push/pull credentials, two-password rotation, and separate downstream use. |
| [azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action](src/content/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action.md) | Clarified local-account prerequisites, administrative certificate access, validity/network limits; removed unsupported discovery mapping. |
| [azure-microsoft-containerservice-managedclusters-listclusterusercredential-action](src/content/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action.md) | Corrected clusterUser access assumptions: Entra authorization versus non-Entra admin-equivalent behavior. |
| [azure-microsoft-containerservice-managedclusters-runcommand-action](src/content/events/azure-microsoft-containerservice-managedclusters-runcommand-action.md) | Described command pod, management permissions, asynchronous results and output limits; removed unsupported lateral-movement/container-exec mappings. |
| [azure-microsoft-directory-groups-members-update](src/content/events/azure-microsoft-directory-groups-members-update.md) | Distinguished permission label from audit activity; excluded role-assignable groups and removed invented privileged-role/ownership chain and undocumented groupType. |
| [azure-microsoft-directory-serviceprincipals-credentials-update](src/content/events/azure-microsoft-directory-serviceprincipals-credentials-update.md) | Corrected Application target to ServicePrincipal and audit activity to Add service principal credentials; separated object ownership, credential creation and actual use. |
| [azure-microsoft-eventhub-namespaces-eventhubs-delete](src/content/events/azure-microsoft-eventhub-namespaces-eventhubs-delete.md) | Scoped deletion to the hub and verified-route impact; retained external archives/source logs and removed assumed total SIEM outage. |
| [azure-microsoft-hybridcomputer-machines-extensions-delete](src/content/events/azure-microsoft-hybridcomputer-machines-extensions-delete.md) | Separated accepted extension deletion from host uninstall/offboarding/protection state; preserved existing historical filename. |
| [azure-microsoft-insights-activitylogalerts-delete](src/content/events/azure-microsoft-insights-activitylogalerts-delete.md) | Scoped removal to one rule; retained logs/action groups and previously sent notifications; removed retrospective suppression claims. |
| [azure-microsoft-insights-diagnosticsettings-delete](src/content/events/azure-microsoft-insights-diagnosticsettings-delete.md) | Scoped removal to configured categories/destinations; retained source Activity Log/other routes and corrected elevated-access authority assumptions. |
| [azure-microsoft-insights-metricalerts-delete](src/content/events/azure-microsoft-insights-metricalerts-delete.md) | Separated alert deletion from metric collection; removed inferred cryptomining and invented later actions. |
| [azure-microsoft-keyvault-vaults-accesspolicies-write](src/content/events/azure-microsoft-keyvault-vaults-accesspolicies-write.md) | Distinguished access-policy and Azure RBAC models, URL operationKind, key versus secret permissions, and empty certificate grants. |
| [azure-microsoft-keyvault-vaults-certificates-read](src/content/events/azure-microsoft-keyvault-vaults-certificates-read.md) | Corrected public CertificateGet versus private-key export via backing SecretGet; removed credential-theft mapping and normalized version ID. |
| [azure-microsoft-keyvault-vaults-delete](src/content/events/azure-microsoft-keyvault-vaults-delete.md) | Corrected automatic permanent-loss claim; documented soft-delete/recovery/purge controls and conditional application impact. |
| [azure-microsoft-keyvault-vaults-keys-read](src/content/events/azure-microsoft-keyvault-vaults-keys-read.md) | Corrected KeyGet to public material/metadata, separate cryptographic operations; removed credential-theft mapping and normalized version ID. |
| [azure-microsoft-keyvault-vaults-secrets-delete](src/content/events/azure-microsoft-keyvault-vaults-secrets-delete.md) | Clarified all-version deletion, recovery/purge separation, and lack of downstream password invalidation or guaranteed immediate outage. |
| [azure-microsoft-keyvault-vaults-secrets-read](src/content/events/azure-microsoft-keyvault-vaults-secrets-read.md) | Clarified value retrieval versus list metadata, latest/versioned requests, audit-value omission, and unsupported downstream-use assumptions; normalized version URI. |

### Primary sources

- [Microsoft: azure/virtual-machines/extensions/custom-script-linux](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-linux)
- [Microsoft: azure/virtual-machines/linux/run-command](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command)
- [Microsoft: rest/api/compute/virtual-machines/create-or-update](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update?view=rest-compute-2026-04-01)
- [Microsoft: azure/container-registry/container-registry-authentication](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-authentication)
- [Microsoft: azure/aks/local-accounts](https://learn.microsoft.com/en-us/azure/aks/local-accounts)
- [Microsoft: azure/aks/control-kubeconfig-access](https://learn.microsoft.com/en-us/azure/aks/control-kubeconfig-access)
- [Microsoft: azure/aks/access-private-cluster](https://learn.microsoft.com/en-us/azure/aks/access-private-cluster)
- [Microsoft: rest/api/aks/managed-clusters/run-command](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/run-command?view=rest-aks-2026-02-01)
- [Microsoft: entra/identity/role-based-access-control/permissions-reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft: graph/api/group-post-members](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0)
- [Microsoft: entra/identity/monitoring-health/reference-audit-activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft: graph/api/serviceprincipal-addpassword](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addpassword?view=graph-rest-1.0)
- [Microsoft: rest/api/eventhub/event-hubs/delete](https://learn.microsoft.com/en-us/rest/api/eventhub/event-hubs/delete?view=rest-eventhub-2026-01-01)
- [Microsoft: azure/azure-monitor/fundamentals/activity-log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [Microsoft: azure/azure-arc/servers/manage-vm-extensions](https://learn.microsoft.com/en-us/azure/azure-arc/servers/manage-vm-extensions)
- [Microsoft: defender-endpoint/linux-off-board-endpoints](https://learn.microsoft.com/en-us/defender-endpoint/linux-off-board-endpoints)
- [Microsoft: rest/api/monitor/activity-log-alerts/delete](https://learn.microsoft.com/en-us/rest/api/monitor/activity-log-alerts/delete?view=rest-monitor-2020-10-01)
- [Microsoft: azure/azure-monitor/data-collection/diagnostic-settings](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/diagnostic-settings)
- [Microsoft: rest/api/monitor/metric-alerts/delete](https://learn.microsoft.com/en-us/rest/api/monitor/metric-alerts/delete?view=rest-monitor-2024-03-01-preview)
- [Microsoft: azure/key-vault/general/rbac-access-policy](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-access-policy)
- [Microsoft: rest/api/keyvault/keyvault/vaults/update-access-policy](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update-access-policy?view=rest-keyvault-keyvault-2024-11-01)
- [Microsoft: rest/api/keyvault/certificates/get-certificate/get-certificate](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/get-certificate/get-certificate?view=rest-keyvault-certificates-2025-07-01)
- [Microsoft: azure/key-vault/certificates/how-to-export-certificate](https://learn.microsoft.com/en-us/azure/key-vault/certificates/how-to-export-certificate)
- [Microsoft: azure/key-vault/general/logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [Microsoft: azure/key-vault/general/soft-delete-overview](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview)
- [Microsoft: rest/api/keyvault/keys/get-key/get-key](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key?view=rest-keyvault-keys-2025-07-01)
- [Microsoft: rest/api/keyvault/secrets/delete-secret/delete-secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/delete-secret/delete-secret?view=rest-keyvault-secrets-2025-07-01)
- [Microsoft: rest/api/keyvault/secrets/get-secret/get-secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret?view=rest-keyvault-secrets-2025-07-01)

### Validation and remaining limits

Production build passed (391 pages). All twenty samples and embedded request/modified-property JSON parse. Required sections, internal event links, technique/tactic alignment, ARM operation consistency, and git diff whitespace checks passed. Rendered all twenty pages and verified exactly one October 5 review note after related events where present. Catalog: **192 reviewed, 70 remaining out of 262**.

Exact audit serialization, optional fields/request bodies, modified-property representations, tenant collection coverage, authentication configuration, guest/command execution, and downstream impact remain unverified against captured logs. Key Vault recovery guidance is conditional on the actual vault settings; the documentation reviewed describes soft-delete enabled by default and irreversible once enabled. No tenant operations, secret retrieval, sample commands, deployment, or commits were performed. The existing synthetic public key was reused; no private key was created or installed during this batch.


## October 5, 2026 — AWS and Azure content review (next 20 entries)

Reviewed four remaining AWS entries and the next sixteen Azure entries against
primary AWS/Microsoft documentation and the repository’s ATT&CK metadata. Updated
investigation steps, collection context, sample limits, source references, and
bottom-of-page provenance. Existing public slugs remain unchanged.

| Event | Substantive corrections |
| --- | --- |
| [aws-createaccount](src/content/events/aws-createaccount.md) | Clarified asynchronous account creation, management-account scope, status correlation, and conditional persistence; normalized creation request ID. |
| [aws-enableregion](src/content/events/aws-enableregion.md) | Added activation delay and target versus logged Region; corrected guaranteed blind-spot claim using multi-Region trail propagation and Event History guidance. |
| [aws-getsignintoken](src/content/events/aws-getsignintoken.md) | Separated federation token issuance from console login/theft; corrected sample to documented assumed-role shape and removed unsupported token-theft/lateral-movement mappings. |
| [aws-passwordrecoveryrequested](src/content/events/aws-passwordrecoveryrequested.md) | Confirmed recovery event via AWS knowledge-center guidance; removed completed takeover/authenticated-use assumptions and Valid Accounts mapping; explicitly flagged full schema as unverified. |
| [azure-microsoft-managedidentity-userassignedidentities-assign-action](src/content/events/azure-microsoft-managedidentity-userassignedidentities-assign-action.md) | Replaced fabricated standalone assignment audit event and invalid request body with explicit illustrative VM PATCH configuration; clarified both required permissions and separate identity grants. |
| [azure-microsoft-network-networksecuritygroups-delete](src/content/events/azure-microsoft-network-networksecuritygroups-delete.md) | Corrected NSG deletion prerequisite: detach from all NICs/subnets first; removed automatic unrestricted-network claim. |
| [azure-microsoft-network-networksecuritygroups-securityrules-write](src/content/events/azure-microsoft-network-networksecuritygroups-securityrules-write.md) | Corrected wildcard destination description and distinguished rule permission from public routing, listening service, and authenticated access. |
| [azure-microsoft-network-networkwatchers-flowlogs-delete](src/content/events/azure-microsoft-network-networkwatchers-flowlogs-delete.md) | Generalized scope to actual flow-log target, preserved historical stored logs, and added NSG retirement/migration context. |
| [azure-microsoft-network-virtualnetworkpeerings-write](src/content/events/azure-microsoft-network-virtualnetworkpeerings-write.md) | Required both peering sides Connected; added nontransitivity, address space, routes, NSGs, and authorization checks. |
| [azure-microsoft-operationalinsights-workspaces-delete](src/content/events/azure-microsoft-operationalinsights-workspaces-delete.md) | Distinguished normal 14-day recovery from force=true permanent deletion; moved force into HTTP query rather than resource ID and qualified Sentinel impact. |
| [azure-microsoft-operationalinsights-workspaces-sharedkeys-action](src/content/events/azure-microsoft-operationalinsights-workspaces-sharedkeys-action.md) | Clarified sharedKeys endpoint and ingestion-only legacy capability; documented September 14, 2026 support end with continuing ingestion; removed arbitrary-table/query-access assumptions. |
| [azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete](src/content/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete.md) | Corrected full operation title and changed invalid Azure SQL Database backup chain to a VM backup item; added asynchronous completion, soft-delete and remaining-recovery checks. |
| [azure-microsoft-security-alertssuppressionrules-write](src/content/events/azure-microsoft-security-alertssuppressionrules-write.md) | Clarified dismissal instead of deletion; replaced unverified RDP alert-type/entity combination with documented wildcard/IP scope and removed guaranteed matched-alert claims. |
| [azure-microsoft-security-autoprovisioningsettings-write](src/content/events/azure-microsoft-security-autoprovisioningsettings-write.md) | Identified legacy MMA setting and 2024 auto-provisioning retirement; removed claims that Off universally disables AMA, modern Defender, inventory, or installed sensors. |
| [azure-microsoft-security-pricings-write](src/content/events/azure-microsoft-security-pricings-write.md) | Added prior-tier, plan scope, inheritance/override, extension and actual coverage checks; removed blanket EDR shutdown claim. |
| [azure-microsoft-security-securitysolutions-delete](src/content/events/azure-microsoft-security-securitysolutions-delete.md) | Confirmed operation in Microsoft permission catalog while explicitly limiting fictional integration/vendor lifecycle claims. |
| [azure-microsoft-serialconsole-serialports-connect-action](src/content/events/azure-microsoft-serialconsole-serialports-connect-action.md) | Separated serial connection from guest authentication/execution, removed default-password claim and T1059 mapping; noted documented storage architecture transition. |
| [azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action](src/content/events/azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action.md) | Corrected claim that SAS bypasses network restrictions; added rule rights, local-auth disabling, key rotation and actual messaging checks. |
| [azure-microsoft-sql-servers-databases-delete](src/content/events/azure-microsoft-sql-servers-databases-delete.md) | Distinguished database deletion from permanent loss/logical-server deletion; removed invented Recovery Services dependency and added retained backup recovery checks. |
| [azure-microsoft-sql-servers-databases-export-action](src/content/events/azure-microsoft-sql-servers-databases-export-action.md) | Distinguished accepted export from completion, BACPAC from transactional backup, and destination name from ownership; replaced cloud-storage collection mapping with database collection T1213.006. |

### Primary sources

- [docs.aws.amazon.com/organizations/latest/APIReference/API_CreateAccount.html](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreateAccount.html)
- [docs.aws.amazon.com/accounts/latest/APIReference/API_EnableRegion.html](https://docs.aws.amazon.com/accounts/latest/APIReference/API_EnableRegion.html)
- [docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-multi-region-trails.html](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-multi-region-trails.html)
- [docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-custom-url.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-custom-url.html)
- [docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [repost.aws/knowledge-center/reset-root-user-password-aws-account](https://repost.aws/knowledge-center/reset-root-user-password-aws-account)
- [entra/identity/managed-identities-azure-resources/managed-identities-faq](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq)
- [entra/identity/managed-identities-azure-resources/how-to-configure-managed-identities](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-configure-managed-identities)
- [azure/virtual-network/manage-network-security-group](https://learn.microsoft.com/en-us/azure/virtual-network/manage-network-security-group)
- [azure/virtual-network/network-security-groups-overview](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
- [azure/network-watcher/nsg-flow-logs-manage](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-manage)
- [azure/network-watcher/nsg-flow-logs-migrate](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate)
- [azure/virtual-network/virtual-network-manage-peering](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-manage-peering)
- [azure/virtual-network/virtual-network-peering-overview](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview)
- [azure/azure-monitor/logs/delete-workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/delete-workspace)
- [rest/api/loganalytics/shared-keys/get-shared-keys](https://learn.microsoft.com/en-us/rest/api/loganalytics/shared-keys/get-shared-keys?view=rest-loganalytics-2025-07-01)
- [previous-versions/azure/azure-monitor/logs/data-collector-api](https://learn.microsoft.com/en-us/previous-versions/azure/azure-monitor/logs/data-collector-api)
- [rest/api/backup/protected-items/delete](https://learn.microsoft.com/en-us/rest/api/backup/protected-items/delete?view=rest-backup-2025-02-01)
- [azure/backup/secure-by-default](https://learn.microsoft.com/en-us/azure/backup/secure-by-default)
- [azure/azure-sql/database/recovery-using-backups](https://learn.microsoft.com/en-us/azure/azure-sql/database/recovery-using-backups?view=azuresql)
- [azure/defender-for-cloud/alerts-suppression-rules](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-suppression-rules)
- [rest/api/defenderforcloud/alerts-suppression-rules/update](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts-suppression-rules/update?view=rest-defenderforcloud-2019-01-01-preview)
- [rest/api/defenderforcloud/auto-provisioning-settings/create](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/auto-provisioning-settings/create?view=rest-defenderforcloud-2017-08-01-preview)
- [azure/defender-for-cloud/prepare-deprecation-log-analytics-mma-agent](https://learn.microsoft.com/en-us/azure/defender-for-cloud/prepare-deprecation-log-analytics-mma-agent)
- [rest/api/defenderforcloud/pricings/update](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/update?view=rest-defenderforcloud-2024-01-01)
- [azure/role-based-access-control/permissions/security](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/security)
- [troubleshoot/azure/virtual-machines/windows/serial-console-overview](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/windows/serial-console-overview)
- [azure/service-bus-messaging/service-bus-sas](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-sas)
- [azure/service-bus-messaging/secure-service-bus](https://learn.microsoft.com/en-us/azure/service-bus-messaging/secure-service-bus)
- [rest/api/sql/databases/export](https://learn.microsoft.com/en-us/rest/api/sql/databases/export?view=rest-sql-2023-08-01)
- [azure/azure-sql/database/database-export](https://learn.microsoft.com/en-us/azure/azure-sql/database/database-export?view=azuresql)
- [MITRE ATT&CK: Databases, T1213.006](https://attack.mitre.org/techniques/T1213/006/)

### Validation and remaining limits

Production build passed (391 pages), with whitespace checks passing. Parsed all twenty samples and nested request JSON; checked required sections, technique/tactic alignment, and consistent Azure authorization/operation/message names. All twenty rendered event pages contain exactly one October 5 review note after related events where present. Catalog: **212 reviewed, 50 remaining out of 262**.

The managed-identity entry deliberately uses an API request illustration instead of claiming a standalone assign/action audit event. AWS confirms PasswordRecoveryRequested, but its exact full event schema still requires captured-log validation. Optional request bodies, sign-in/session fields, security-solution integration effects, legacy provisioning applicability, and Serial Console’s storage transition remain environment-dependent. No claims of completed recovery, exports, token use, alert loss, or guest execution were lab-validated. No cloud mutations, credentials retrieval, sample-command execution, deployment, or commits were performed.


## October 5, 2026 — Azure and GCP content review (15 entries)

Reviewed the remaining eleven Azure entries and first four GCP entries against
Microsoft and Google primary documentation. Added investigation guidance, source
references, collection requirements, synthetic-example limits, and bottom-of-page
review provenance. All existing page URLs remain intact.

| Event | Substantive corrections |
| --- | --- |
| [azure-microsoft-storage-storageaccounts-blobservices-containers-delete](src/content/events/azure-microsoft-storage-storageaccounts-blobservices-containers-delete.md) | Qualified container deletion with container soft-delete and retained-copy checks; distinguished ARM from data-plane logging. |
| [azure-microsoft-storage-storageaccounts-delete](src/content/events/azure-microsoft-storage-storageaccounts-delete.md) | Replaced guaranteed permanent-loss claim with conditional, best-effort 14-day account recovery and encryption/private-endpoint dependencies. |
| [azure-microsoft-storage-storageaccounts-listkeys-action](src/content/events/azure-microsoft-storage-storageaccounts-listkeys-action.md) | Qualified Shared Key access by service settings, network restrictions, account state and rotation; removed invented later destruction. |
| [azure-microsoft-storage-storageaccounts-regeneratekey-action](src/content/events/azure-microsoft-storage-storageaccounts-regeneratekey-action.md) | Distinguished selected-key/SAS disruption from every-client outage; removed application-token theft wording and preserved contextual T1552/T1531. |
| [azure-microsoft-storage-storageaccounts-stoplogging-action](src/content/events/azure-microsoft-storage-storageaccounts-stoplogging-action.md) | Could not verify stopLogging/action in current Microsoft operation documentation. Replaced fabricated Activity Log with explicit conceptual Blob service-properties configuration; corrected visible title, preserved slug, and documented separate Azure Monitor collection. |
| [azure-microsoft-web-sites-host-listkeys-action](src/content/events/azure-microsoft-web-sites-host-listkeys-action.md) | Distinguished host/master/system keys from per-function keys; removed internet/network/Entra-auth bypass claims and added runtime controls. |
| [azure-reset-user-password](src/content/events/azure-reset-user-password.md) | Removed tenant-root/IAM terminology, immediate takeover and universal session-termination claims; added target-sensitive authority and authentication checks. |
| [azure-update-conditional-access-policy](src/content/events/azure-update-conditional-access-policy.md) | Qualified exclusion to the edited policy; required all other applicable policies and sign-in outcomes before claiming MFA bypass. |
| [azure-update-named-location](src/content/events/azure-update-named-location.md) | Corrected previous trust state, recorded both changed properties, and tied effects to actual policy references and public-IP evaluation. |
| [azure-update-user-authentication-methods](src/content/events/azure-update-user-authentication-methods.md) | Corrected administrator-role assumptions and guaranteed prompt diversion; added method-policy/strength/default checks and explicit unverified additionalDetails caveat. |
| [azure-vaultpatch](src/content/events/azure-vaultpatch.md) | Removed null purge-protection inference and unnecessary soft-delete fields; qualified network access and removed credential-retrieval mapping. |
| [gcp-add-iam-policy-binding](src/content/events/gcp-add-iam-policy-binding.md) | Distinguished CLI label from SetIamPolicy replacement; aligned full request/response bindings and added a matching delta. Used Editor addition while retaining owner to avoid unsupported unrestricted user Owner-grant assumptions. |
| [gcp-bigquery-jobs-insert](src/content/events/gcp-bigquery-jobs-insert.md) | Changed mismatched JobChange example to JobInsertion/PENDING; corrected query priority field and removed premature start metadata, invented prior token chain and claimed completed export. |
| [gcp-cloudsql-instances-export](src/content/events/gcp-cloudsql-instances-export.md) | Clarified selected databases, instance service-account destination permissions, Data Access enablement and long-running completion; removed incorrect full-instance/bypass claim, response.user attribution and premature startTime. |
| [gcp-compute-disks-setiampolicy](src/content/events/gcp-compute-disks-setiampolicy.md) | Clarified disk-scoped policy replacement versus destination-project authority; corrected snapshot conflation, external project identifier and uint64 disk ID; refined mapping to T1098.003. |

### Primary sources

- [rest/api/storagerp/blob-containers/delete](https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/delete?view=rest-storagerp-2024-01-01)
- [azure/storage/blobs/soft-delete-container-overview](https://learn.microsoft.com/en-us/azure/storage/blobs/soft-delete-container-overview)
- [azure/storage/common/storage-account-recover](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-recover)
- [azure/storage/common/storage-account-keys-manage](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage)
- [azure/storage/common/shared-key-authorization-prevent](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent)
- [rest/api/storagerp/storage-accounts/regenerate-key](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/regenerate-key?view=rest-storagerp-2024-01-01)
- [azure/role-based-access-control/permissions/storage](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage)
- [rest/api/storageservices/set-blob-service-properties](https://learn.microsoft.com/en-us/rest/api/storageservices/set-blob-service-properties)
- [azure/storage/common/storage-analytics-logging](https://learn.microsoft.com/en-us/azure/storage/common/storage-analytics-logging)
- [rest/api/appservice/web-apps/list-host-keys](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/list-host-keys?view=rest-appservice-2024-11-01)
- [azure/azure-functions/function-keys-how-to](https://learn.microsoft.com/en-us/azure/azure-functions/function-keys-how-to)
- [azure/azure-functions/security-concepts](https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts)
- [entra/identity/authentication/howto-mfa-userdevicesettings](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [entra/identity/role-based-access-control/permissions-reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [entra/identity/monitoring-health/reference-audit-activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [entra/identity/conditional-access/concept-conditional-access-policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policies)
- [entra/identity/conditional-access/concept-assignment-network](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network)
- [graph/api/authentication-post-phonemethods](https://learn.microsoft.com/en-us/graph/api/authentication-post-phonemethods?view=graph-rest-1.0)
- [rest/api/keyvault/keyvault/vaults/update](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update?view=rest-keyvault-keyvault-2024-11-01)
- [azure/key-vault/general/network-security](https://learn.microsoft.com/en-us/azure/key-vault/general/network-security)
- [resource-manager/reference/rest/v1/projects/setIamPolicy](https://docs.cloud.google.com/resource-manager/reference/rest/v1/projects/setIamPolicy)
- [resource-manager/docs/audit-logging](https://docs.cloud.google.com/resource-manager/docs/audit-logging)
- [iam/docs/review-iam-policy-history](https://docs.cloud.google.com/iam/docs/review-iam-policy-history?hl=en)
- [bigquery/docs/reference/auditlogs](https://docs.cloud.google.com/bigquery/docs/reference/auditlogs)
- [bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata](https://docs.cloud.google.com/bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata)
- [bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata.JobInsertion.Reason](https://docs.cloud.google.com/bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata.JobInsertion.Reason)
- [bigquery/docs/reference/standard-sql/export-statements](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/export-statements)
- [bigquery/docs/exporting-data](https://docs.cloud.google.com/bigquery/docs/exporting-data)
- [sql/docs/mysql/import-export/import-export-sql](https://docs.cloud.google.com/sql/docs/mysql/import-export/import-export-sql)
- [sql/docs/mysql/audit-logging](https://docs.cloud.google.com/sql/docs/mysql/audit-logging)
- [logging/docs/audit/configure-data-access](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [compute/docs/reference/rest/v1/disks/setIamPolicy](https://docs.cloud.google.com/compute/docs/reference/rest/v1/disks/setIamPolicy)
- [compute/docs/access/iam](https://docs.cloud.google.com/compute/docs/access/iam)
- [compute/docs/logging/audit-logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)

### Validation and remaining limits

Production build passed (391 pages), as did whitespace checks. All fifteen examples and nested request/modified-property JSON parse. Required sections, tactic/technique alignment and ARM operation consistency passed. Targeted checks confirmed identical project-policy binding sets in request/response, a BigQuery JobInsertion/PENDING example with the documented priority field, and a disk ID within uint64 range. All fifteen original URLs render with exactly one October 5 review note after related events where present. Catalog: **227 reviewed, 35 remaining out of 262**.

The historical Azure stopLogging/action label remains unverified; its replacement is explicitly a configuration summary, not a native audit record or executable REST payload. Microsoft documents the actual Blob service-properties request as XML. Entra modified-property/additionalDetails serialization, full phone-number disclosure, GCP protobuf wrappers, optional authorization details, delegation, and completion records still need captured-log validation. No recovery, authentication bypass, export completion or data access was established through lab testing. No cloud changes, credential retrieval, query execution, deployment, or commits were performed.


## October 5, 2026 — GCP Compute Engine content review (5 entries)

Reviewed five Compute Engine entries against Google primary documentation. Preserved URLs and added investigation guidance, sources, synthetic-example limits, and bottom-of-page provenance.

| Event | Substantive corrections |
| --- | --- |
| [gcp-compute-firewalls-delete](src/content/events/gcp-compute-firewalls-delete.md) | Corrected deletion semantics: deleting an allow rule can reduce access; deleting a deny rule only widens access when remaining effective controls permit it. Removed invented prior attack chain. |
| [gcp-compute-firewalls-patch](src/content/events/gcp-compute-firewalls-patch.md) | Removed unsupported old source range and guaranteed SSH exposure; added PATCH target preservation and effective-rule checks. Normalized request to REST allowed with an explicit audit-serialization caveat. |
| [gcp-compute-instances-addaccessconfig](src/content/events/gcp-compute-instances-addaccessconfig.md) | Clarified ephemeral external IPv4 allocation when natIP is omitted and remaining firewall/authentication controls; removed T1133 because no remote-service use is shown. |
| [gcp-compute-instances-setmetadata](src/content/events/gcp-compute-instances-setmetadata.md) | Clarified metadata collection replacement and fingerprint, added OS Login restrictions, distinguished an added metadata property from an appended SSH key, and removed T1021.004. Retained conditional T1098.004; removed universal redaction claim. |
| [gcp-compute-instances-setserviceaccount](src/content/events/gcp-compute-instances-setserviceaccount.md) | Clarified stopped-VM workflow, actAs authority, IAM versus OAuth scopes, and lack of proof of privilege gain or token use. Removed assumed default Editor rights and invented previous account. |

All five examples now distinguish a RUNNING/first operation record from successful completion. Normalized operation/resource IDs to uint64-compatible values, matched target labels, corrected timestamp ordering, used numeric progress, and removed the unsupported selfLinkWithId property. Shared fictional resources use consistent target IDs without asserting an attack chain.

### Primary sources

- [firewall/docs/firewalls](https://docs.cloud.google.com/firewall/docs/firewalls)
- [compute/docs/reference/rest/v1/firewalls/delete](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/delete)
- [compute/docs/logging/audit-logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [compute/docs/api/how-tos/api-requests-responses](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [compute/docs/reference/rest/v1/firewalls/patch](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/patch)
- [compute/docs/reference/rest/v1/instances/addAccessConfig](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/addAccessConfig)
- [compute/docs/metadata/setting-custom-metadata](https://docs.cloud.google.com/compute/docs/metadata/setting-custom-metadata)
- [compute/docs/oslogin/set-up-oslogin](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [compute/docs/instances/change-service-account](https://docs.cloud.google.com/compute/docs/instances/change-service-account)
- [compute/docs/access/service-accounts](https://docs.cloud.google.com/compute/docs/access/service-accounts)

### Validation and remaining limits

Production build passed (390 pages), along with git diff --check. All five JSON samples parse; required sections, tactic/technique alignment, uint64 ranges, resource/operation identity consistency, and timestamp ordering passed. All five original pages render with exactly one review note after related events where present. Catalog: **232 reviewed, 30 remaining out of 262**.

Exact native protobuf/request/response serialization remains unverified against captured logs, especially the metadata delta wrapper and normalized firewall PATCH request. Examples are illustrative, not certified parser fixtures. No successful exposure, SSH access, privilege escalation, or operation completion was lab-validated. No cloud mutations, deployment, or commits were performed.


## October 5, 2026 — GCP IAM, logging, and access content review (20 entries)

Reviewed the next twenty GCP entries against Google primary documentation. Preserved all event URLs and added investigation guidance, primary sources, sample limitations, and bottom-of-page provenance.

| Event | Substantive corrections |
| --- | --- |
| [gcp-compute-projects-setcommoninstancemetadata](src/content/events/gcp-compute-projects-setcommoninstancemetadata.md) | Qualified project SSH key inheritance with OS Login, block-project-ssh-keys, guest and network checks; removed guaranteed login, universal redaction, and T1021.004. |
| [gcp-createrole](src/content/events/gcp-createrole.md) | Distinguished custom-role definition from a binding; removed unsupported account-manipulation mapping and invented later self-grant. |
| [gcp-enableserviceaccount](src/content/events/gcp-enableserviceaccount.md) | Clarified enable versus undelete and current credential/grant state; removed invented disablement history and automatic restoration claims. |
| [gcp-generateaccesstoken](src/content/events/gcp-generateaccesstoken.md) | Distinguished authorized issuance from token theft/use; retained contextual T1548.005 and removed unverified identityDelegationChain metadata. |
| [gcp-google-cloud-securitycenter-v1-securitycenter-setmute](src/content/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute.md) | Corrected muting versus deletion/detector disablement, notification filtering, and supported parent scopes; retained Data Access classification and normalized synthetic finding ID/category. |
| [gcp-google-iam-admin-v1-createserviceaccountkey](src/content/events/gcp-google-iam-admin-v1-createserviceaccountkey.md) | Corrected false Admin Activity versus Data Access create-key distinction; qualified key lifetime, revocation, and permission effects. |
| [gcp-google-iam-admin-v1-deleteserviceaccount](src/content/events/gcp-google-iam-admin-v1-deleteserviceaccount.md) | Added conditional 30-day undelete guidance, unique-ID distinction and retained evidence; removed invented workload outages and responder behavior. |
| [gcp-google-iam-admin-v1-deleteserviceaccountkey](src/content/events/gcp-google-iam-admin-v1-deleteserviceaccountkey.md) | Corrected historical evidence-erasure claim and noted outstanding short-lived credentials survive key deletion; qualified T1070 to evidenced cleanup. |
| [gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy](src/content/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy.md) | Clarified policy on the service account versus roles held by it, replacement/preservation considerations, and revocable impersonation authority; refined to T1098.003 and matched title to documented SetIAMPolicy casing. |
| [gcp-google-iam-admin-v1-uploadserviceaccountkey](src/content/events/gcp-google-iam-admin-v1-uploadserviceaccountkey.md) | Clarified public X.509 certificate upload and externally retained private key; removed invisible/stealthier and rotation-proof claims. |
| [gcp-google-logging-v2-configservicev2-updateexclusion](src/content/events/gcp-google-logging-v2-configservicev2-updateexclusion.md) | Limited UpdateExclusion to the _Default sink; corrected OR-filter coverage and removed claims of total invisibility or historical deletion. |
| [gcp-google-logging-v2-loggingservicev2-deletelog](src/content/events/gcp-google-logging-v2-loggingservicev2-deletelog.md) | Corrected DeleteLog scope to global _Default bucket, timing caveats and surviving copies; removed assumed earlier data theft. |
| [gcp-google-ssh-serialport-v1-connect](src/content/events/gcp-google-ssh-serialport-v1-connect.md) | Corrected serviceName to ssh-serialport.googleapis.com, request type to SerialConsoleSessionBegin, target SerialPort suffix and operation session correlation. Added disconnect/guest-auth checks and removed invented fields and T1059. |
| [gcp-iam-roles-update](src/content/events/gcp-iam-roles-update.md) | Clarified updateMask/etag and effective role bindings; removed wildcard/self-grant and lower-noise claims plus unsupported old-state assertion. |
| [gcp-iam-serviceaccountkeys-implicitdelegation](src/content/events/gcp-iam-serviceaccountkeys-implicitdelegation.md) | Clarified implicitDelegation is a permission within GenerateAccessToken; used service-account caller for documented three-account chain, removed unverified metadata, and retained contextual T1548.005. |
| [gcp-iam-serviceaccounts-actas](src/content/events/gcp-iam-serviceaccounts-actas.md) | Confirmed documented CanActAsServiceAccount audit shape; distinguished attachment authorization from direct token issuance/deployment completion and removed invented malicious function behavior. |
| [gcp-iam-serviceaccounts-signjwt](src/content/events/gcp-iam-serviceaccounts-signjwt.md) | Qualified JWT signing versus OAuth exchange/use; retained contextual T1548.005, removed token-theft claims, corrected numeric iat/exp and omitted unnecessary sub claim. |
| [gcp-logging-projects-exclusions-create](src/content/events/gcp-logging-projects-exclusions-create.md) | Corrected filter coverage to cloud_function AND severity<=INFO AND matching identity; explained _Default routing scope and independent evidence. |
| [gcp-logging-sinks-delete](src/content/events/gcp-logging-sinks-delete.md) | Corrected future routing loss versus deletion of destination history; removed universal 30-day fallback and unsupported destination labels. |
| [gcp-logging-sinks-update](src/content/events/gcp-logging-sinks-update.md) | Clarified filter-only update, missing previous configuration, surviving history/routes, and coverage validation rather than guaranteed evasion. |

Across the batch, normalized request/event/receive timestamp ordering, changed illustrative etags to valid base64, corrected oversized Compute numeric IDs, and replaced unsupported role/logging monitored-resource types or labels with audited_resource service/method context. Audit examples remain synthetic.

### Primary sources

- [compute/docs/metadata/setting-custom-metadata](https://docs.cloud.google.com/compute/docs/metadata/setting-custom-metadata)
- [compute/docs/connect/restrict-ssh-keys](https://docs.cloud.google.com/compute/docs/connect/restrict-ssh-keys)
- [compute/docs/oslogin/set-up-oslogin](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [compute/docs/logging/audit-logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)
- [compute/docs/api/how-tos/api-requests-responses](https://docs.cloud.google.com/compute/docs/api/how-tos/api-requests-responses)
- [iam/docs/creating-custom-roles](https://docs.cloud.google.com/iam/docs/creating-custom-roles)
- [iam/docs/audit-logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [iam/docs/service-accounts-disable-enable](https://docs.cloud.google.com/iam/docs/service-accounts-disable-enable)
- [iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)
- [iam/docs/service-account-impersonation](https://docs.cloud.google.com/iam/docs/service-account-impersonation)
- [iam/docs/audit-logging/audit-logging-iamcreds](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [security-command-center/docs/mute-individual-findings](https://docs.cloud.google.com/security-command-center/docs/mute-individual-findings)
- [security-command-center/docs/how-to-mute-findings](https://docs.cloud.google.com/security-command-center/docs/how-to-mute-findings)
- [security-command-center/docs/audit-logging](https://docs.cloud.google.com/security-command-center/docs/audit-logging)
- [iam/docs/keys-create-delete](https://docs.cloud.google.com/iam/docs/keys-create-delete)
- [iam/docs/audit-logging/examples-service-accounts](https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts)
- [iam/docs/service-accounts-delete-undelete](https://docs.cloud.google.com/iam/docs/service-accounts-delete-undelete)
- [iam/docs/reference/rest/v1/projects.serviceAccounts/setIamPolicy](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/setIamPolicy)
- [iam/docs/service-account-permissions](https://docs.cloud.google.com/iam/docs/service-account-permissions)
- [iam/docs/keys-upload](https://docs.cloud.google.com/iam/docs/keys-upload)
- [logging/docs/reference/v2/rest/v2/projects.exclusions/patch](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.exclusions/patch)
- [logging/docs/routing/overview](https://docs.cloud.google.com/logging/docs/routing/overview)
- [logging/docs/audit-logging](https://docs.cloud.google.com/logging/docs/audit-logging)
- [logging/docs/reference/v2/rest/v2/projects.logs/delete](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.logs/delete)
- [logging/docs/store-log-entries](https://docs.cloud.google.com/logging/docs/store-log-entries)
- [compute/docs/troubleshooting/troubleshooting-using-serial-console](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console)
- [iam/docs/reference/rest/v1/projects.roles/patch](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.roles/patch)
- [iam/docs/create-short-lived-credentials-delegated](https://docs.cloud.google.com/iam/docs/create-short-lived-credentials-delegated)
- [iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/signJwt](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/signJwt)
- [logging/docs/reference/v2/rest/v2/projects.exclusions/create](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.exclusions/create)
- [logging/docs/reference/v2/rest/v2/projects.sinks/delete](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.sinks/delete)
- [logging/docs/reference/v2/rest/v2/projects.sinks/update](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.sinks/update)

### Validation and remaining limits

Production build passed (390 pages), along with git diff --check. All twenty JSON examples parse, including the nested JWT payload. Required sections, tactic/technique alignment, timestamp ordering, policy request/response agreement, corrected Compute ID ranges and operation/session consistency passed. JWT iat/exp now match the illustrated request time and one-hour interval. All twenty original pages render with one review note after related events where present. Catalog: **252 reviewed, 10 remaining out of 262**.

Optional field disclosure, service-specific protobuf serialization, project metadata delta wrappers, and complete permission/delegation traces remain unverified against captured logs. The serial-console request type and actAs request/response shapes are now anchored to explicit Google examples, but these fixtures themselves were not lab-captured. No actual key issuance, token generation, console connection, log deletion, cloud mutation, deployment, or commit was performed.


## October 5, 2026 — Final GCP content review (10 entries)

Completed the documentation review of the final ten entries, covering Secret Manager, legacy SCC settings, Cloud Storage, and OS Login. All existing event URLs remain intact.

| Event | Substantive corrections |
| --- | --- |
| [gcp-secretmanager-secrets-delete](src/content/events/gcp-secretmanager-secrets-delete.md) | Confirmed irreversible whole-secret deletion while distinguishing delayed version destruction; removed invented theft/outage chain and clarified cached copies and external credential validity. |
| [gcp-secretmanagerservice-accesssecretversion](src/content/events/gcp-secretmanagerservice-accesssecretversion.md) | Distinguished payload access from metadata reads, qualified latest alias and delegation, and removed unsupported mid-2022 redaction/date and definite database-password exfiltration claims. |
| [gcp-secretmanagerservice-destroysecretversion](src/content/events/gcp-secretmanagerservice-destroysecretversion.md) | Added delayed destruction and recovery window versus immediate DESTROYED behavior; removed evidence-erasure and invented prior-version-access claims and corrected destroyTime ordering. |
| [gcp-securitycenter-settings-update](src/content/events/gcp-securitycenter-settings-update.md) | Renamed display title to the documented deprecated UpdateOrganizationSettings API; qualified legacy asset-discovery scope versus universal SCC detector shutdown and removed unverified CLI command text. |
| [gcp-storage-buckets-delete](src/content/events/gcp-storage-buckets-delete.md) | Added bucket soft-delete recovery, corrected empty-bucket requirements and removed nonexistent force=true parameter, fixed seven-day name-reuse assertion, and invented prior purge/outage. |
| [gcp-storage-hmackeys-create](src/content/events/gcp-storage-hmackeys-create.md) | Corrected XML API scope and service-account access-ID length to 61 characters, distinguished IAM RSA credentials/OAuth, qualified permissions and key state, and corrected monitored-resource context/timestamps. |
| [gcp-storage-objects-delete](src/content/events/gcp-storage-objects-delete.md) | Added soft delete, version/generation and retention/hold checks; removed irrecoverability based solely on disabled versioning, fabricated archive guarantees, and per-bucket audit-config advice. |
| [gcp-storage-setiampermissions](src/content/events/gcp-storage-setiampermissions.md) | Qualified allUsers exposure with public access prevention and separate actual-access evidence; removed T1530, retained contextual T1098.003, and corrected public-read audit limitation versus configurable usage logs. |
| [gcp-users-importsshpublickey](src/content/events/gcp-users-importsshpublickey.md) | Replaced unsupported cross-user takeover audit fixture with a conceptual same-user import summary; removed malformed key/fingerprint and incorrect response wrapper, removed T1021.004, and explicitly recorded current documentation discrepancy. |
| [gcp-users-sshpublickeys-patch](src/content/events/gcp-users-sshpublickeys-patch.md) | Confirmed UpdateSshPublicKey is explicitly unlogged, retained no native JSON fixture, added expiry-aware authorized snapshot comparison, and removed unsupported blanket organization-policy and cross-user polling assumptions. |

### Primary sources

- [secret-manager/docs/delete-secrets](https://docs.cloud.google.com/secret-manager/docs/delete-secrets)
- [secret-manager/docs/delay-destruction-of-secret-versions](https://docs.cloud.google.com/secret-manager/docs/delay-destruction-of-secret-versions)
- [secret-manager/docs/audit-logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [secret-manager/docs/access-secret-version](https://docs.cloud.google.com/secret-manager/docs/access-secret-version)
- [logging/docs/audit/configure-data-access](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [secret-manager/docs/destroy-secret-version](https://docs.cloud.google.com/secret-manager/docs/destroy-secret-version)
- [security-command-center/docs/reference/rest/v1/organizations/updateOrganizationSettings](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/organizations/updateOrganizationSettings)
- [security-command-center/docs/reference/rest/v1/OrganizationSettings](https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/OrganizationSettings)
- [security-command-center/docs/audit-logging](https://docs.cloud.google.com/security-command-center/docs/audit-logging)
- [storage/docs/json_api/v1/buckets/delete](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/delete)
- [storage/docs/soft-delete](https://docs.cloud.google.com/storage/docs/soft-delete)
- [storage/docs/buckets](https://docs.cloud.google.com/storage/docs/buckets)
- [storage/docs/audit-logging](https://docs.cloud.google.com/storage/docs/audit-logging)
- [storage/docs/authentication/hmackeys](https://docs.cloud.google.com/storage/docs/authentication/hmackeys)
- [storage/docs/json_api/v1/projects/hmacKeys/create](https://docs.cloud.google.com/storage/docs/json_api/v1/projects/hmacKeys/create)
- [storage/docs/json_api/v1/objects/delete](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/delete)
- [storage/docs/object-versioning](https://docs.cloud.google.com/storage/docs/object-versioning)
- [storage/docs/json_api/v1/buckets/setIamPolicy](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/setIamPolicy)
- [storage/docs/public-access-prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention)
- [compute/docs/oslogin/rest/v1/users/importSshPublicKey](https://docs.cloud.google.com/compute/docs/oslogin/rest/v1/users/importSshPublicKey)
- [compute/docs/connect/add-ssh-keys](https://docs.cloud.google.com/compute/docs/connect/add-ssh-keys)
- [compute/docs/oslogin/set-up-oslogin](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [compute/docs/oslogin/view-audit-logs](https://docs.cloud.google.com/compute/docs/oslogin/view-audit-logs)
- [compute/docs/oslogin/view-audit-logs?hl=de](https://docs.cloud.google.com/compute/docs/oslogin/view-audit-logs?hl=de)
- [compute/docs/oslogin/rest/v1/users.sshPublicKeys/patch](https://docs.cloud.google.com/compute/docs/oslogin/rest/v1/users.sshPublicKeys/patch)

### Validation and completion

Production build passed (390 pages), as did git diff --check. The final batch passed required-section, tactic/technique alignment, JSON, timestamp-ordering and HMAC ID consistency checks. The OS Login import illustration is explicitly non-native; the unlogged patch method has no fabricated JSON event. Across the complete catalog, all **262 entries have one reviewNote**, all **261 JSON examples parse**, and all **262 original event pages render with one review note after related events where present**. Catalog: **262 reviewed, 0 remaining out of 262**.

### Unresolved evidence and documentation limits

The English OS Login audit reference, updated October 2, 2026, omits ImportSshPublicKey from both the audited and explicitly unlogged lists. The German reference, updated September 15, still lists it as Data Access (DATA_WRITE). Neither guaranteed emission nor guaranteed absence is established from this discrepancy; the page calls for environment-specific validation and no longer offers a purported native audit fixture. Both references explicitly identify UpdateSshPublicKey as unlogged. The deprecated SCC method remains documented in the audit reference, but its effect on a current deployment must be established separately.

Completion means a primary-documentation review, not captured-log/lab validation. Optional payload disclosure, provider serialization, actual outcomes, recoverability in a particular deployment, and the earlier batch-specific uncertainties remain subject to the limits recorded throughout this log and on individual pages. No secrets or keys were retrieved or created; no cloud changes, deployment, or commits were performed.
