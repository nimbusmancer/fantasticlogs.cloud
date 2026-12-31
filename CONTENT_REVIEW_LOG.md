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


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 1 (1–10 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; not committed or deployed.
- **Review level:** Full forensic audit of AI-generated logs, API semantics, Key Fields spotlight alignment, Sources, and authoritative MITRE ATT&CK Enterprise v19.1 mappings against AWS primary docs. Synthetic samples only; no lab capture performed in this batch.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [AddPermission20150331v2](src/content/events/aws-addpermission20150331v2.md) | Fixed invalid 21-char `ASIA` key + unmotivated `sessionContext` + CLI v1 userAgent to 20-char static `AKIA` `IAMUser` call; expanded Key Fields with full `requestParameters.*`, `responseElements.statement`, and `errorCode`/`errorMessage`; retained `T1098` (Lambda resource-based policy). |
| [AddRoleToInstanceProfile](src/content/events/aws-addroletoinstanceprofile.md) | Upgraded technique mapping `T1098` → `T1098.003` (Additional Cloud Roles) to match MITRE v19.1 and Cross-Cloud Rosetta Stone; fixed 21-char `ASIA` key + `sessionContext` → 20-char `AKIA` `IAMUser` call; added `userIdentity`, `sourceIPAddress`, `userAgent`, and `errorCode`/`errorMessage` to Key Fields; cross-linked `ReplaceIamInstanceProfileAssociation`. |
| [AddUserToGroup](src/content/events/aws-addusertogroup.md) | Upgraded `T1098` → `T1098.003`; removed copy-paste boilerplate claiming nested "policy-document serialization" (API has no policy document); qualified `requestParameters.userName` / `requestParameters.groupName` in Key Fields so click-to-spotlight does not collide with `userIdentity.userName`; fixed 21-char `ASIA` key + `sessionContext`. |
| [ArchiveFindings](src/content/events/aws-archivefindings.md) | Fixed malformed 33-char GuardDuty `findingIds` to valid 32-char lowercase hex strings; fixed 21-char `ASIA` key + `sessionContext`; added `eventID`/`requestID` to Key Fields; retained `T1685` (`defense-impairment`). |
| [AssociateIamInstanceProfile](src/content/events/aws-associateiaminstanceprofile.md) | Upgraded `T1098` → `T1098.003` and added `persistence` alongside `privilege-escalation`; fixed 21-char `ASIA` key + `sessionContext` and normalized `AIPA` ID; expanded Key Fields and explicitly flagged EC2 `requestParameters`/`responseElements` wrapper nesting (`AssociateIamInstanceProfileRequest`) as awaiting lab capture; cross-linked `ReplaceIamInstanceProfileAssociation`. |
| [AssumeRole](src/content/events/aws-assumerole.md) | Fixed impossible `IAMUser` + `ASIA` accessKeyId without `sessionContext` by switching caller to 20-char static `AKIA` key; clarified global (`sts.amazonaws.com` → `us-east-1`) vs. regional STS endpoint logging and `sessionToken` logged / `secretAccessKey` omitted; added MITRE links to Sources; normalized JSON formatting. |
| [AssumeRoleWithSAML](src/content/events/aws-assumerolewithsaml.md) | Added missing `readOnly: true` (read management event) and global vs. regional STS endpoint caveats; noted raw `SAMLAssertion` and `secretAccessKey` omission; fixed duplicate `cloudtrail-integration.html` link in Sources; expanded Key Fields (`principalArn`, `sAMLAssertionID`, `errorCode`/`errorMessage`); normalized `ASIA` (20-char) and `AROA` (21-char) IDs; contextualized Golden SAML redemption under `T1550.001`. |
| [AssumeRoleWithWebIdentity](src/content/events/aws-assumerolewithwebidentity.md) | Fixed invalid 21-char `ASIA0CCAMYP1PESESS01N` → 20-char `ASIA` key; added missing `readOnly: true` (read management event) and raw `WebIdentityToken` omission caveats; fixed duplicate `cloudtrail-integration.html` link in Sources; expanded Key Fields and cross-linked `CreateOpenIDConnectProvider`. |
| [AttachGroupPolicy](src/content/events/aws-attachgrouppolicy.md) | Upgraded `T1098` → `T1098.003`; removed copy-paste "policy-document serialization" boilerplate (API only logs `groupName` and `policyArn`); fixed 21-char `ASIA` key + `sessionContext`; cross-linked `AddUserToGroup`. |
| [AttachRolePolicy](src/content/events/aws-attachrolepolicy.md) | Upgraded `T1098` → `T1098.003` (explicit MITRE AWS example); removed copy-paste "policy-document serialization" boilerplate; fixed 21-char `ASIA` key + `sessionContext`; cross-linked `UpdateAssumeRolePolicy` and `AssumeRole`. |

### Primary sources consulted

- AWS Lambda `AddPermission` API & CloudTrail logging docs (`docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html`, `logging-using-cloudtrail.html`)
- AWS IAM `AddRoleToInstanceProfile`, `AddUserToGroup`, `AttachGroupPolicy`, `AttachRolePolicy` APIs & IAM/STS CloudTrail integration docs (`docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html`)
- AWS GuardDuty `ArchiveFindings` API & CloudTrail docs (`docs.aws.amazon.com/guardduty/latest/APIReference/API_ArchiveFindings.html`)
- AWS EC2 `AssociateIamInstanceProfile` API & CloudTrail docs (`docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateIamInstanceProfile.html`)
- AWS STS `AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity` APIs & SAML/OIDC federation docs
- MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`): `T1098`, `T1098.003`, `T1078.004`, `T1550.001`, `T1685`

### Lab-capture verification requested (Batch 1)

The following Batch 1 events have service-specific CloudTrail serialization details that cannot be guaranteed from API docs alone and should be checked against real captured CloudTrail records when available:

1. **`AssociateIamInstanceProfile`** (HIGH priority) — Verify whether real EC2 CloudTrail nests `requestParameters` under `AssociateIamInstanceProfileRequest` / `associateIamInstanceProfileRequest` and whether `responseElements` wraps `iamInstanceProfileAssociation` under `AssociateIamInstanceProfileResponse`.
2. **`AssumeRoleWithSAML`** (MEDIUM priority) — Verify exact `userIdentity` (`SAMLUser` fields), `requestParameters` (`sAMLAssertionID`, `principalTags`, `transitiveTagKeys`), and `responseElements` (`credentials.sessionToken` presence, `packedPolicySize` type, `subjectType` format).
3. **`AssumeRoleWithWebIdentity`** (MEDIUM priority) — Verify `userIdentity` (`WebIdentityUser`), `responseElements.provider` vs. `providerId`, `credentials.sessionToken`, and `additionalEventData.identityProviderConnectionVerificationMethod` (e.g., GitHub Actions OIDC or EKS IRSA capture).
4. **`ArchiveFindings`** (LOW-MEDIUM priority) — Verify whether `requestParameters` includes path param `detectorId` alongside `findingIds` and whether `responseElements` is `null` or `{}`.
5. **`AddPermission20150331v2`** (LOW priority) — Verify exact `responseElements.statement` escaping and whether `resources` is populated in CloudTrail `1.09`+.

### Validation performed

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` (static site generation check; not a full TypeScript check).
- Verified JSON parsing, Quick Hunt extraction (5 tabs on all 10 events), AWS ID formats (`AKIA`/`ASIA` 20 chars, `AIDA`/`AROA`/`AIPA` 21 chars, GuardDuty hex 32 chars), MITRE v19.1 technique/tactic validity, internal `/events/` cross-links, and duplicate source URLs across all 10 files.
- Progress: **AWS 10 / 144 audited** (Pass 2 total: **10 / 262**).

---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 2 (11–20 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; not committed or deployed.
- **Review level:** Full forensic audit of AI-generated logs, API semantics, Key Fields spotlight alignment, Sources, and authoritative MITRE ATT&CK Enterprise v19.1 mappings against AWS primary docs. Synthetic samples only; no lab capture performed in this batch.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [AttachUserPolicy](src/content/events/aws-attachuserpolicy.md) | Upgraded `T1098` → `T1098.003` (Additional Cloud Roles; explicit MITRE AWS example); removed bogus copy-paste "policy-document serialization" disclaimer; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA` static CLI call; cross-linked `AddUserToGroup`. |
| [AuthorizeDBSecurityGroupIngress](src/content/events/aws-authorizedbsecuritygroupingress.md) | Retained `T1686.001` (`defense-impairment`) and intentional historical 2021 pre-EC2-Classic-retirement scenario; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA` + 2021-era CLI v2 userAgent; added `eventID`/`requestID` to Key Fields. |
| [AuthorizeSecurityGroupEgress](src/content/events/aws-authorizesecuritygroupegress.md) | Retained `T1686.001` (`defense-impairment`); verified EC2 `ipPermissions.items`, `_return: true`, and `securityGroupRuleSet.items` structure; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA`; added `eventID`/`requestID` to Key Fields. |
| [AuthorizeSecurityGroupIngress](src/content/events/aws-authorizesecuritygroupingress.md) | Retained `T1686.001` (`defense-impairment`); fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA`; added `eventID`/`requestID` to Key Fields. |
| [ChangePassword](src/content/events/aws-changepassword.md) | Retained `T1098` (`persistence`) and `T1531` (`impact`); verified `requestParameters: null` password redaction; added `us-east-1` global IAM note and `errorCode`/`errorMessage` to Key Fields; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA`. |
| [ConsoleLogin](src/content/events/aws-consolelogin.md) | Retained `T1078.004` (`initial-access`, `stealth`); verified `readOnly: false`, `MFAIdentifier`, and `AwsConsoleSignIn`; added failed-login behavior (`ConsoleLogin: Failure`, top-level `errorMessage`, `HIDDEN_DUE_TO_SECURITY_REASONS` masking); normalized `AIDA` ID to 21 chars and `eventVersion: 1.09`; added MITRE link to Sources. |
| [CopyObject](src/content/events/aws-copyobject.md) | Retained `T1530` (`collection`) and `T1537` (`exfiltration`); fixed **3 major JSON defects**: (1) `awsRegion: us-east-1` contradicted `us-west-2` destination `Host`/`clientProvidedHostHeader` → aligned to `us-west-2`, (2) `additionalEventData.CipherSuite` TLS 1.2 contradicted `tlsDetails` TLS 1.3 → aligned to `TLS_AES_128_GCM_SHA256`, (3) `bytesTransferredOut: 4827193.0` inflated server-side copy HTTP response → adjusted to `234.0` and documented caveat; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA` while preserving S3 bracketed `[...]` `userAgent`; expanded Key Fields and cross-account visibility notes. |
| [CreateAccessEntry](src/content/events/aws-createaccessentry.md) | Upgraded `T1098` → **`T1098.006`** (Additional Container Cluster Roles — textbook EKS cluster RBAC grant); verified `createdAt: 1776288861.0` matches `2026-04-15T21:34:21Z`; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA`; expanded Key Fields (`requestParameters.*`, `responseElements.accessEntry.*`, `errorCode`/`errorMessage`); documented `AssociateAccessPolicy` follow-up pattern. |
| [CreateAccessKey](src/content/events/aws-createaccesskey.md) | Retained `T1098.001` (`persistence`, `privilege-escalation`); kept valid MFA-authenticated `IAMUser` + 20-char `ASIA` + `sessionContext` scenario and explicitly explained `GetSessionToken` context in prose; normalized `AIDA` (21 chars) and `createDate` formatting; noted `us-east-1` IAM logging and `secretAccessKey` omission; added MITRE link. |
| [CreateAccount](src/content/events/aws-createaccount.md) | Retained `T1136.003` (`persistence`); added `us-east-1` management-account global Organizations logging caveat; replaced generic Key Fields with specific `requestParameters.*` and `responseElements.createAccountStatus.*` paths; normalized `AIDA` ID and clarified MFA temporary session context; added Organizations CloudTrail doc to Sources. |

### Primary sources consulted

- AWS IAM `AttachUserPolicy`, `ChangePassword`, `CreateAccessKey` APIs & IAM CloudTrail integration docs
- AWS RDS `AuthorizeDBSecurityGroupIngress` API & RDS CloudTrail logging docs
- AWS EC2 `AuthorizeSecurityGroupEgress`, `AuthorizeSecurityGroupIngress` APIs & EC2 CloudTrail docs
- AWS CloudTrail Console Sign-In Events reference (`cloudtrail-event-reference-aws-console-sign-in-events.html`)
- AWS S3 `CopyObject` API & S3 CloudTrail data-event logging docs
- AWS EKS `CreateAccessEntry` API & EKS Access Management docs
- AWS Organizations `CreateAccount` API & Organizations CloudTrail logging docs
- MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`): `T1098`, `T1098.001`, `T1098.003`, `T1098.006`, `T1078.004`, `T1136.003`, `T1530`, `T1531`, `T1537`, `T1686.001`

### Lab-capture verification requested (Batch 2)

1. **`CopyObject` cross-account** (HIGH priority) — Capture a real cross-account S3 `CopyObject` CloudTrail data event to verify `recipientAccountId` vs. source/destination bucket trails, `awsRegion`, `resources[]` entries, and `additionalEventData.bytesTransferredIn` / `bytesTransferredOut`.
2. **`CreateAccessEntry`** (MEDIUM priority) — Verify EKS `responseElements.accessEntry.createdAt` / `modifiedAt` encoding (Unix epoch float vs. formatted string) and `accessEntryArn` suffix shape.
3. **`CreateAccount`** (LOW–MEDIUM priority) — Verify `responseElements.createAccountStatus.requestedTimestamp` format and `CreateAccountResult` companion service-event shape.
4. **`AuthorizeDBSecurityGroupIngress`** (LEGACY / N/A) — EC2-Classic is retired; cannot be newly lab-captured on standard VPC-only accounts.

### AWS gap-analysis candidates noted (for post-AWS pass)

- `eks:AssociateAccessPolicy` (EKS — pairs directly with `CreateAccessEntry` to attach `AmazonEKSClusterAdminPolicy`, `T1098.006`).

### Validation performed

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` (static site generation check; not a full TypeScript check).
- Verified JSON parsing, Quick Hunt extraction (5 tabs on all 10 events), AWS ID formats, MITRE v19.1 technique/tactic alignment, internal `/events/` links, zero duplicate Source URLs, rendered `reviewNote`, and `git diff --check`.
- Progress: **AWS 20 / 144 audited** (Pass 2 total: **20 / 262**).

---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 3 (21–30 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; not committed or deployed.
- **Review level:** Full forensic audit of AI-generated logs, API semantics, Key Fields spotlight alignment, Sources, and authoritative MITRE ATT&CK Enterprise v19.1 mappings against AWS primary docs. Synthetic samples only; no lab capture performed in this batch.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [CreateAssociation](src/content/events/aws-createassociation.md) | Retained `T1053`, `T1651` (`persistence`, `execution`); noted SSM CloudTrail redaction of `requestParameters.parameters` requiring `DescribeAssociation` pivot; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA`; expanded Key Fields and cross-linked `SendCommand`/`StartSession`. |
| [CreateDBSnapshot](src/content/events/aws-createdbsnapshot.md) | Added `defense-impairment` + **`T1578.001`** (Create Snapshot) alongside `collection` + `T1530`; flattened RDS `responseElements` (removed AI-invented `dBSnapshot` wrapper to match AWS RDS CloudTrail docs, while flagging wrapper shape for lab capture) and added `dBSnapshotArn`; fixed `IAMUser`/`AKIA`; noted automated backups do not emit this event; cross-linked `RestoreDBInstanceFromDBSnapshot` and added RDS CloudTrail doc. |
| [CreateDevEndpoint](src/content/events/aws-createdevendpoint.md) | Retained `privilege-escalation` + `T1098`; fixed `IAMUser`/`AKIA`; expanded Key Fields (`requestParameters.*`, `responseElements.status`, `errorCode`/`errorMessage`); cross-linked `PassRole` and `UpdateDevEndpoint`. |
| [CreateFilter](src/content/events/aws-createfilter.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` to Key Fields; flagged `findingCriteria` (`equals` vs. `eq`) serialization for lab capture. |
| [CreateImage](src/content/events/aws-createimage.md) | Added `defense-impairment` + **`T1578.001`** (Create Snapshot) alongside `collection` + `T1530`; fixed `IAMUser`/`AKIA`; qualified Key Fields (`requestParameters.instanceId`, `responseElements.imageId`, `errorCode`/`errorMessage`); cross-linked `ModifySnapshotAttribute` and added EC2 CloudTrail doc. |
| [CreateInstanceExportTask](src/content/events/aws-createinstanceexporttask.md) | Retained `collection` + `T1530`; fixed contradictory destination bucket name (`draco-exfil-bucket-666` belonged to external account `555666661337` in `CopyObject`, violating same-account VM Export rules) → `occamy-vm-exports-staging`; fixed `IAMUser`/`AKIA`; added `errorCode`/`errorMessage` and EC2 CloudTrail doc. |
| [CreateIPSet](src/content/events/aws-createipset.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` to Key Fields. |
| [CreateKeyPair](src/content/events/aws-createkeypair.md) | Retained `persistence`, `privilege-escalation` + `T1098.004`; explicitly noted `keyMaterial` (private key) omission in CloudTrail; removed leftover paired-article phrasing ("Neither operation"); fixed `IAMUser`/`AKIA`; added `userIdentity`, `errorCode`/`errorMessage` to Key Fields; cross-linked `ImportKeyPair`. |
| [CreateLoginProfile](src/content/events/aws-createloginprofile.md) | Retained `persistence`, `privilege-escalation` + `T1098.001`; removed bogus copy-paste "policy-document serialization" disclaimer and leftover "Neither operation" phrasing; qualified `requestParameters.userName` so spotlight doesn't collide with `userIdentity.userName`; removed AI-hallucinated `HIDDEN_DUE_TO_SECURITY_REASONS` password string in favor of omitted `password` (flagged for lab capture); added `us-east-1` IAM note; fixed `IAMUser`/`AKIA`; replaced irrelevant Policy Evaluation source link with IAM password management doc. |
| [CreateNetworkAclEntry](src/content/events/aws-createnetworkaclentry.md) | Retained `defense-impairment` + `T1686.001`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` to Key Fields. |

### Primary sources consulted

- AWS SSM `CreateAssociation` API & State Manager docs
- AWS RDS `CreateDBSnapshot` API & RDS CloudTrail logging docs
- AWS Glue `CreateDevEndpoint` API & Glue dev endpoints docs
- AWS GuardDuty `CreateFilter`, `CreateIPSet` APIs & suppression/list docs
- AWS EC2 `CreateImage`, `CreateInstanceExportTask`, `CreateKeyPair`, `CreateNetworkAclEntry` APIs & EC2 CloudTrail / VM Export docs
- AWS IAM `CreateLoginProfile` API, IAM password management & CloudTrail integration docs
- MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`): `T1053`, `T1098`, `T1098.001`, `T1098.004`, `T1530`, `T1578.001`, `T1651`, `T1685`, `T1686.001`

### Lab-capture verification requested (Batch 3)

1. **`CreateAssociation`** (HIGH priority) — Verify whether SSM redacts `requestParameters.parameters` (e.g., `HIDDEN_DUE_TO_SECURITY_REASONS` or omitted) in real CloudTrail captures and verify `responseElements.associationDescription` date formatting.
2. **`CreateDBSnapshot`** (HIGH priority) — Verify whether RDS CloudTrail emits flat `responseElements` snapshot fields (per RDS CloudTrail guide) or wraps them under `dBSnapshot`, and verify `dBSnapshotIdentifier` vs. `dbSnapshotIdentifier` casing.
3. **`CreateLoginProfile`** (MEDIUM priority) — Verify whether `requestParameters` omits `password` completely or logs `HIDDEN_DUE_TO_SECURITY_REASONS`, and confirm `passwordResetRequired` presence when defaulted vs. explicit.
4. **`CreateInstanceExportTask`** (MEDIUM priority) — Verify `requestParameters.exportToS3` vs. `exportToS3Task` field name in EC2 CloudTrail.
5. **`CreateFilter`** (LOW priority) — Verify `requestParameters.findingCriteria.criterion` operator casing (`equals` vs. `eq`).

### AWS gap-analysis candidates noted (for post-AWS pass)

- `rds:CreateDBClusterSnapshot` & `rds:ModifyDBClusterSnapshotAttribute` (Aurora cluster snapshots — distinct from DB instance snapshots; `T1530`, `T1578.001`, `T1537`).
- `ec2:RunInstances` (VM launch / `Create Cloud Instance` `T1578.002`, crypto-mining / rogue VM / key-pair attachment correlation).

### Validation performed

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` (static site generation check; not a full TypeScript check).
- Verified JSON parsing, Quick Hunt extraction (5 tabs on all 10 events), AWS ID formats, MITRE v19.1 technique/tactic alignment, internal `/events/` links, zero duplicate Source URLs, rendered `reviewNote`, and `git diff --check`.
- Progress: **AWS 30 / 144 audited** (Pass 2 total: **30 / 262**).

---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 4 (31–40 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [CreateOpenIDConnectProvider](src/content/events/aws-createopenidconnectprovider.md) | Retained `T1556`, `T1484.002`; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA` + CLI v2; added `userIdentity`, `errorCode`/`errorMessage`, `us-east-1` IAM note, and `CreateRole` cross-link. |
| [CreatePolicy](src/content/events/aws-createpolicy.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles); fixed `IAMUser`/`AKIA`; qualified `requestParameters.*` in Key Fields; added `us-east-1` IAM note and `AttachGroupPolicy` link. |
| [CreatePolicyVersion](src/content/events/aws-createpolicyversion.md) | Upgraded `T1098` → **`T1098.003`** (explicit MITRE AWS example); fixed `IAMUser`/`AKIA`; qualified `requestParameters.*` in Key Fields; added `us-east-1` IAM note and `ListEntitiesForPolicy` pivot. |
| [CreateRole](src/content/events/aws-createrole.md) | Retained `T1098.003`; fixed 20-char `roleId` (`AROA0666BACKDOORROLE` → 21-char `AROA0666BACKDOORROL23`); fixed `IAMUser`/`AKIA`; noted JSON-escaped request vs. URL-encoded response `assumeRolePolicyDocument`; qualified Key Fields. |
| [CreateSAMLProvider](src/content/events/aws-createsamlprovider.md) | Retained `T1556`, `T1484.002`; fixed `IAMUser`/`AKIA`; added `userIdentity`, `errorCode`/`errorMessage`, `us-east-1` IAM note, and `GetSAMLProvider` pivot; flagged `sAMLMetadataDocument` redaction vs. omission for lab capture. |
| [CreateServiceLinkedRole](src/content/events/aws-createservicelinkedrole.md) | Retained `T1098.003`; normalized `AIDA` ID to 21 chars and explicitly documented MFA-authenticated `ASIA` + `sessionContext` scenario; added `errorCode`/`errorMessage` and `us-east-1` IAM note. |
| [CreateSnapshot](src/content/events/aws-createsnapshot.md) | Added `defense-impairment` + **`T1578.001`** (Create Snapshot) alongside `collection` + `T1530`; fixed `IAMUser`/`AKIA`; qualified Key Fields; cross-linked `SharedSnapshotCopyInitiated`, `SharedSnapshotVolumeCreated`, and noted EBS Direct APIs; added EC2 CloudTrail doc. |
| [CreateStack](src/content/events/aws-createstack.md) | Retained `execution` + `T1072`; fixed `IAMUser`/`AKIA`; noted `templateBody` CloudTrail truncation limits; qualified Key Fields (`requestParameters.*`, `responseElements.stackId`, `errorCode`/`errorMessage`); cross-linked `PassRole` and added CloudFormation CloudTrail doc. |
| [CreateUser](src/content/events/aws-createuser.md) | Retained `persistence` + `T1136.003`; removed bogus copy-paste "policy-document serialization" disclaimer; qualified `requestParameters.userName` so spotlight doesn't collide with `userIdentity.userName`; fixed `IAMUser`/`AKIA`; added `us-east-1` IAM note. |
| [CreateVirtualMFADevice](src/content/events/aws-createvirtualmfadevice.md) | Retained `persistence`, `privilege-escalation` + `T1098.005`; noted `base32StringSeed`/`qRCodePNG` omission in CloudTrail; fixed `IAMUser`/`AKIA`; added `userIdentity`, `errorCode`/`errorMessage`, `us-east-1` IAM note, and `DeleteVirtualMFADevice`/`ConsoleLogin` cross-links. |

### Lab-capture verification requested (Batch 4)

1. **`CreateSAMLProvider`** (MEDIUM) — Verify whether `requestParameters.sAMLMetadataDocument` is logged as `HIDDEN_DUE_TO_SECURITY_REASONS`, omitted, or truncated XML.
2. **`CreateStack`** (LOW) — Verify `requestParameters.capabilities` serialization and `templateBody` truncation threshold.

### AWS gap-analysis candidates noted (Batch 4)

- `iam:EnableMFADevice` (`T1098.005` — actually attaches the virtual/hardware MFA device to an IAM user).
- `ebs:ListSnapshotBlocks` / `ebs:GetSnapshotBlock` (`T1530` — EBS Direct APIs exfiltration without mounting volumes).

### Validation performed

- Validated all 10 Batch 4 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 40 / 144 audited** (Pass 2 total: **40 / 262**).

---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 5 (41–50 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [DeactivateMFADevice](src/content/events/aws-deactivatemfadevice.md) | Retained `defense-impairment` + `T1556.006`; fixed `IAMUser`/`AKIA`; added `us-east-1` IAM note, `eventID`/`requestID`, and `CreateVirtualMFADevice` cross-link. |
| [DeleteAccessKey](src/content/events/aws-deleteaccesskey.md) | Retained `impact` + `T1531`; normalized `AIDA` (21 chars) and `AKIA` key; clarified Hermione's MFA-authenticated `ASIA` + `sessionContext` scenario; added `userIdentity`, `errorCode`/`errorMessage`, and `us-east-1` IAM note. |
| [DeleteAlarms](src/content/events/aws-deletealarms.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `StopLogging` cross-link. |
| [DeleteBucket](src/content/events/aws-deletebucket.md) | Retained `impact`, `defense-impairment` + `T1485`, `T1685.002`; fixed TLS 1.2 vs. TLS 1.3 `CipherSuite` contradiction; bracketed S3 `userAgent` (`[...]`); fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DeleteObject`/`PutBucketLifecycleConfiguration`/`DeleteTrail` links. |
| [DeleteBucketPolicy](src/content/events/aws-deletebucketpolicy.md) | Retained `collection` + `T1530`; fixed TLS 1.2 vs. TLS 1.3 `CipherSuite` contradiction; bracketed S3 `userAgent` (`[...]`); added `"policy": ""` S3 query parameter in `requestParameters`; removed duplicate `recipientAccountId` row in Key Fields; fixed `IAMUser`/`AKIA`. |
| [DeleteConfigRule](src/content/events/aws-deleteconfigrule.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `StopConfigurationRecorder` cross-link. |
| [DeleteConfigurationRecorder](src/content/events/aws-deleteconfigurationrecorder.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DeleteDeliveryChannel` cross-link. |
| [DeleteDBCluster](src/content/events/aws-deletedbcluster.md) | Retained `impact` + `T1485`; fixed `IAMUser`/`AKIA`; qualified Key Fields (`requestParameters.*`, `responseElements.*`, `errorCode`/`errorMessage`); cross-linked `DeleteGlobalCluster`; added RDS CloudTrail doc. |
| [DeleteDBInstance](src/content/events/aws-deletedbinstance.md) | Retained `impact` + `T1485`; fixed `IAMUser`/`AKIA`; qualified Key Fields; cross-linked `ModifyDBInstance`; added RDS CloudTrail doc. |
| [DeleteDeliveryChannel](src/content/events/aws-deletedeliverychannel.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DeleteConfigurationRecorder` cross-link. |

### Lab-capture verification requested (Batch 5)

1. **`DeleteBucketPolicy`** (LOW) — Confirm `"policy": ""` subresource marker in `requestParameters` on modern S3 CloudTrail `1.09`+.
2. **`DeleteDBCluster` / `DeleteDBInstance`** (LOW) — Confirm flat `responseElements` field casing (`dBClusterArn`, `dbClusterResourceId`, `dBInstanceStatus`).

### Validation performed

- Validated all 10 Batch 5 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 50 / 144 audited** (Pass 2 total: **50 / 262**).

---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 6 (51–60 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [DeleteDetector](src/content/events/aws-deletedetector.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DisassociateMembers` cross-link. |
| [DeleteEventDataStore](src/content/events/aws-deleteeventdatastore.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID`, `UpdateEventDataStore` pivot, and `StopLogging` cross-link. |
| [DeleteFileSystem](src/content/events/aws-deletefilesystem.md) | Retained `impact` + `T1485`; fixed `IAMUser`/`AKIA`; added EFS CloudTrail logging doc to Sources. |
| [DeleteFlowLogs](src/content/events/aws-deleteflowlogs.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA`; aligned Key Fields to `DeleteFlowLogsRequest`/`DeleteFlowLogsResponse` and `eventID`/`requestID`; cross-linked `DeleteLogGroup`; flagged EC2 Query wrapper for lab capture. |
| [DeleteGlobalCluster](src/content/events/aws-deleteglobalcluster.md) | Retained `impact` + `T1485`; fixed `IAMUser`/`AKIA`; added `errorCode`/`errorMessage` and RDS CloudTrail doc; flagged `globalCluster` response wrapper for lab capture. |
| [DeleteLogGroup](src/content/events/aws-deleteloggroup.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DeleteLogStream` cross-link. |
| [DeleteLoginProfile](src/content/events/aws-deleteloginprofile.md) | Retained `impact` + `T1531`; fixed `IAMUser`/`AKIA`; added `us-east-1` IAM note, `eventID`/`requestID`, and `CreateLoginProfile`/`DeleteAccessKey` links. |
| [DeleteLogStream](src/content/events/aws-deletelogstream.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `StopLogging` link. |
| [DeleteMembers](src/content/events/aws-deletemembers.md) | Retained `defense-impairment` + `T1685`; normalized 20-char `AROA` ID in `AssumedRole` `userIdentity` & `sessionIssuer` to 21 chars; upgraded CLI v1 → CLI v2 `userAgent`; added `eventID`/`requestID` and `DisassociateFromMasterAccount`/`StopMonitoringMembers` links. |
| [DeleteNetworkAclEntry](src/content/events/aws-deletenetworkaclentry.md) | Retained `defense-impairment` + `T1686.001`; fixed `IAMUser`/`AKIA`; added `eventID`/`requestID` and `DeleteNetworkAcl` link. |

### Lab-capture verification requested (Batch 6)

1. **`DeleteFlowLogs`** (MEDIUM) — Verify EC2 Query-style `DeleteFlowLogsRequest.FlowLogId` (`tag`/`content`) and empty `unsuccessful` representation in `DeleteFlowLogsResponse`.
2. **`DeleteGlobalCluster`** (LOW) — Verify whether `responseElements` wraps fields under `globalCluster` or emits flat fields.

### Validation performed

- Validated all 10 Batch 6 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 60 / 144 audited** (Pass 2 total: **60 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 7 (61–70 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [DeleteNetworkAcl](src/content/events/aws-deletenetworkacl.md) | Retained `defense-impairment` + `T1686.001`; fixed 21-char `ASIA` + `sessionContext` → 20-char `AKIA` + CLI v2; added `requestID`/`eventID` to Key Fields. |
| [DeleteObject](src/content/events/aws-deleteobject.md) | Retained `impact` + `T1485`; fixed TLS 1.2 (`ECDHE-RSA-AES128-GCM-SHA256`) vs. TLS 1.3 (`TLS_AES_128_GCM_SHA256`) `CipherSuite` contradiction; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2 `userAgent`; split comma-grouped Key Fields and added `userIdentity`, `resources`, `requestID`, `errorCode`/`errorMessage`. |
| [DeleteObjects](src/content/events/aws-deleteobjects.md) | Retained `impact`, `defense-impairment` + `T1485`, `T1685.002`; fixed TLS 1.2 vs. TLS 1.3 `CipherSuite` contradiction; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2 `userAgent`; added `requestID`/`eventID` and `DeleteObject` link; flagged `requestParameters.delete` XML-body encoding and `resources` batch array for high-priority lab capture. |
| [DeleteRolePermissionsBoundary](src/content/events/aws-deleterolepermissionsboundary.md) | Retained `privilege-escalation` + `T1548`; removed erroneous copy-paste "policy-document serialization" disclaimer (API carries no policy document); fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM global logging note. |
| [DeleteRolePolicy](src/content/events/aws-deleterolepolicy.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles, aligned with IAM policy/role audit standard); fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `requestID`/`eventID`, and `PutRolePolicy` cross-link. |
| [DeleteRuleGroup](src/content/events/aws-deleterulegroup.md) | Retained `defense-impairment` + `T1686.001`; fixed `IAMUser`/`AKIA` + CLI v2; clarified `REGIONAL` vs. `CLOUDFRONT` (`us-east-1`) WAFv2 CloudTrail Regions; added `requestID`/`eventID`. |
| [DeleteSnapshot](src/content/events/aws-deletesnapshot.md) | Retained `impact` + `T1485`, `T1490`; fixed `IAMUser`/`AKIA` + CLI v2; split `responseElements, errorCode` and added `errorMessage` in Key Fields; added EC2 CloudTrail logging doc to Sources. |
| [DeleteTrail](src/content/events/aws-deletetrail.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA` + CLI v2; updated Key Fields from `userIdentity.arn`/`sessionContext` to `userIdentity` (not assuming `sessionContext` on static keys) and added `requestID`/`eventID`. |
| [DeleteUser](src/content/events/aws-deleteuser.md) | Retained `impact` + `T1531`; fixed `IAMUser`/`AKIA` + CLI v2; added missing `userIdentity` row and split `errorCode`/`errorMessage` in Key Fields; added `us-east-1` IAM global logging note. |
| [DeleteUserPermissionsBoundary](src/content/events/aws-deleteuserpermissionsboundary.md) | Retained `privilege-escalation` + `T1548`; removed erroneous copy-paste "policy-document serialization" disclaimer; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM global logging note. |

### Lab-capture verification requested (Batch 7)

1. **`DeleteObjects`** (HIGH) — Verify real S3 CloudTrail `1.09`+ serialization of `requestParameters.delete` (POST `/?delete` XML body vs. query string `""` vs. `{ "Object": [...] }`) and whether `resources` enumerates every deleted object ARN or only the bucket ARN for multi-key batches.

### Validation performed

- Validated all 10 Batch 7 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 70 / 144 audited** (Pass 2 total: **70 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 8 (71–80 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [DeleteUserPolicy](src/content/events/aws-deleteuserpolicy.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles, consistent across IAM policy operations); fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `requestID`/`eventID`, and `PutUserPolicy` cross-link. |
| [DeleteVirtualMFADevice](src/content/events/aws-deletevirtualmfadevice.md) | Retained `persistence`, `defense-impairment` + `T1556.006`; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `requestID`/`eventID`, and `CreateVirtualMFADevice` link. |
| [DeleteVolume](src/content/events/aws-deletevolume.md) | Retained `impact` + `T1485`; fixed broken Source URL (previously linked `ebs-deleting-snapshot.html` instead of `ebs-deleting-volume.html`) and added EC2 CloudTrail doc; fixed `IAMUser`/`AKIA` + CLI v2; split `responseElements`/`errorCode`/`errorMessage` in Key Fields and cross-linked `DeleteSnapshot`. |
| [DeleteWebACL](src/content/events/aws-deletewebacl.md) | Retained `defense-impairment` + `T1686.001`; fixed `IAMUser`/`AKIA` + CLI v2; clarified `REGIONAL` vs. `CLOUDFRONT` (`us-east-1`) WAFv2 logging Regions; added `requestID`/`eventID`. |
| [DetachRolePolicy](src/content/events/aws-detachrolepolicy.md) | Upgraded `T1098` → **`T1098.003`**; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `requestID`/`eventID`, and `AttachRolePolicy`/`DeleteRolePermissionsBoundary` links. |
| [DetachUserPolicy](src/content/events/aws-detachuserpolicy.md) | Upgraded `T1098` → **`T1098.003`**; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `requestID`/`eventID`, and `AttachUserPolicy`/`DeleteUserPermissionsBoundary` links. |
| [DisableKey](src/content/events/aws-disablekey.md) | Retained `impact` + `T1489`; verified against AWS KMS CloudTrail docs that `responseElements.keyId` (ARN) is logged post-Dec 2022 even though the raw HTTP response is empty; fixed `IAMUser`/`AKIA` + CLI v2; split comma-grouped Key Fields, removed duplicate `eventTime`, added `sourceIPAddress`/`userAgent`/`requestID`/`errorCode`/`errorMessage`, and added KMS CloudTrail doc. |
| [DisassociateFromMasterAccount](src/content/events/aws-disassociatefrommasteraccount.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; added `requestID`/`eventID` and explicit `DisassociateFromAdministratorAccount` detection-coverage note. |
| [DisassociateMembers](src/content/events/aws-disassociatemembers.md) | Retained `defense-impairment` + `T1685`; fixed 19-char `AROA` (`AROA0RGACCESS0RG007` → 21-char `AROAORGACCESSORG00723`) and 21-char `ASIA` (`ASIADRAC0PIV0TSESS001` → 20-char `ASIADRACOPIVOTSES001`); upgraded CLI v1 → CLI v2; added `requestID`/`eventID`. |
| [EnableRegion](src/content/events/aws-enableregion.md) | Retained `stealth` + `T1535`; fixed 20-char `AIDA` and 21-char `AKIA` (`AKIADRAC0MALF0YEXAMP5` → 20-char `AKIADRACOMALFOYEXMP5`); replaced generic comma-grouped Key Fields with spotlight-ready `requestParameters.regionName`, `requestParameters.accountId`, and full correlation fields; clarified `account.amazonaws.com` global logging in `us-east-1` and added Account Management CloudTrail doc. |

### AWS gap-analysis candidates noted (Batch 8)

- `guardduty:DisassociateFromAdministratorAccount` (`T1685` — current non-deprecated replacement for `DisassociateFromMasterAccount`).

### Validation performed

- Validated all 10 Batch 8 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 80 / 144 audited** (Pass 2 total: **80 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 9 (81–90 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [EnableSerialConsoleAccess](src/content/events/aws-enableserialconsoleaccess.md) | Upgraded `T1021` → **`T1021.008`** (Direct Cloud VM Connections); fixed 20-char `AIDA` and 21-char `AKIA` + CLI v2; removed duplicate `recipientAccountId` in Key Fields and added `userIdentity`; flagged `EnableSerialConsoleAccessResponse` EC2 wrapper for lab capture. |
| [GetAuthorizationToken](src/content/events/aws-getauthorizationtoken.md) | Retained `T1078.004`; fixed 20-char `AROA` (`AROAOCCAMYP1PEL1NE02` → 21-char `AROAOCCAMYPIPELIN0223`) and 21-char `ASIA` (`ASIAOCCAMY1MDS5SESS01` → 20-char `ASIAOCCAMYIMDSSESS01`) + CLI v2; fixed prose/JSON caller contradiction (prose said "Draco", JSON was EC2 IMDSv2 `OccamyPipelineRole`); added `readOnly: true` write-only trail blind-spot note, `ec2RoleDelivery` IMDS indicator, `errorCode`/`errorMessage`, and ECR CloudTrail doc. |
| [GetFederationToken](src/content/events/aws-getfederationtoken.md) | Retained `T1078.004`; verified against AWS CloudTrail STS docs that `GetFederationToken` logs as **`readOnly: false`** with `responseElements.credentials` (unlike `AssumeRole*`); fixed 20-char `AIDA`, 21-char `AKIA`, and **22-char** response `ASIA` (`ASIADRAC0FED0SESS00666` → 20-char `ASIADRACOFEDSESS0666`) + CLI v2; split comma-grouped Key Fields and noted global vs. regional STS endpoints. |
| [GetObject](src/content/events/aws-getobject.md) | Retained `collection` + `T1530`; fixed 22-char `ASIA` (`ASIADRAC0FED0SESS00666` → 20-char `ASIADRACOFEDSESS0666`) and 20-char `sessionIssuer` `AIDA` + bracketed S3 CLI v2 `userAgent`; highlighted `readOnly: true` S3 Data event requirement and `additionalEventData.bytesTransferredOut`; split Key Fields and added `resources`/`requestID`/`errorCode`/`errorMessage`. |
| [GetParameters](src/content/events/aws-getparameters.md) | Retained `credential-access` + `T1555.006`; fixed 20-char `AROA` and 21-char `ASIA` + CLI v2; fixed prose/JSON caller contradiction ("Draco" vs. EC2 IMDSv2 `OccamyPipelineRole`); added `readOnly: true` write-only trail blind-spot note, `ec2RoleDelivery` IMDS indicator, `awsRegion`, and `errorCode`/`errorMessage`. |
| [GetPasswordData](src/content/events/aws-getpassworddata.md) | Retained `credential-access` + `T1552`; fixed 20-char `AIDA` and 21-char `AKIA` + CLI v2; added `readOnly: true` write-only trail blind-spot note, `userIdentity`, `awsRegion`, and `errorCode`/`errorMessage`. |
| [GetSecretValue](src/content/events/aws-getsecretvalue.md) | Retained `credential-access` + `T1555.006`; fixed 20-char `AIDA` and 21-char `AKIA` + CLI v2; added `readOnly: true` write-only trail blind-spot note, `awsRegion`, `errorCode`/`errorMessage`, and split comma-grouped Key Fields. |
| [GetSessionToken](src/content/events/aws-getsessiontoken.md) | Retained `T1078.004`; **major CloudTrail correction** verified against AWS STS CloudTrail docs: changed `"readOnly": true` → **`"readOnly": false`** and replaced `"responseElements": null` with synthetic `responseElements.credentials` (`accessKeyId`, `expiration`, `sessionToken`, excluding `secretAccessKey`); normalized 20-char `AIDA` → 21-char `AIDAHERMIONE000ADMIN2`; split Key Fields and flagged exact `responseElements` serialization for lab capture. |
| [GetSigninToken](src/content/events/aws-getsignintoken.md) | **Restored ATT&CK mapping** from empty `tactics: []`/`techniques: []` to contextual **`T1078.004`** (`initial-access`, `persistence`, `privilege-escalation`, `stealth`), aligning with `ConsoleLogin`/`GetFederationToken`/`AssumeRole` while preserving Pass-1 caveats against `T1528`/`T1550.001`; fixed **22-char** `AROA` (`AROAEXAMPLE00000000001` → 21-char `AROAEXAMPLE0000000001`) and **22-char** `ASIA` (`ASIADRAC0FED0SESS00666` → 20-char `ASIADRACOFEDSESS0666`); replaced generic Key Fields table with spotlight-ready `signin.amazonaws.com` fields. |
| [ImportKeyPair](src/content/events/aws-importkeypair.md) | Retained `persistence`, `privilege-escalation` + `T1098.004`; fixed 20-char `AIDA` and 21-char `AKIA` + CLI v2; preserved validated ED25519 test-vector public key & SHA-256 fingerprint; split Key Fields and added `userIdentity`, `awsRegion`, `errorCode`/`errorMessage`, and `CreateKeyPair` cross-link. |

### Lab-capture verification requested (Batch 9)

1. **`GetSessionToken`** (MEDIUM) — Confirm `readOnly: false` and exact `responseElements.credentials` field presence/redaction (`sessionToken` length/masking and `expiration` timestamp format) on current CloudTrail `1.09`+.
2. **`EnableSerialConsoleAccess`** (LOW) — Confirm `EnableSerialConsoleAccessResponse` EC2 Query wrapper nesting vs. flat fields.

### AWS gap-analysis candidates noted (Batch 9)

- `ssm:GetParameter` & `ssm:GetParametersByPath` (`T1555.006` — single-parameter and recursive path secret retrieval, very common in attacks alongside `GetParameters`).
- `secretsmanager:ListSecrets` (`T1526` / `T1555.006` — reconnaissance preceding `GetSecretValue` bursts).

### Validation performed

- Validated all 10 Batch 9 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 90 / 144 audited** (Pass 2 total: **90 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 10 (91–100 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Invoke](src/content/events/aws-invoke.md) | Retained `execution` + `T1648`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`), added `resources`/`sourceIPAddress`/`userAgent`/`requestID`/`errorCode`/`errorMessage`, and cross-linked `UpdateFunctionCode20150331v2` and `UpdateFunctionConfiguration20150331v2`. |
| [LeaveOrganization](src/content/events/aws-leaveorganization.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; clarified `organizations.amazonaws.com` global logging in `us-east-1`; removed duplicate `recipientAccountId` in Key Fields and added `requestID`/`eventID`. |
| [ModifyDBInstance](src/content/events/aws-modifydbinstance.md) | Retained `defense-impairment` + `T1686.001`; fixed `IAMUser`/`AKIA` + CLI v2; split comma-grouped Key Fields and added `userIdentity`, `sourceIPAddress`, `userAgent`, `requestID`, `errorCode`/`errorMessage`, `AuthorizeSecurityGroupIngress` cross-link, and RDS CloudTrail doc. |
| [ModifyDBSnapshotAttribute](src/content/events/aws-modifydbsnapshotattribute.md) | Retained `exfiltration` + `T1537`; fixed `IAMUser`/`AKIA` + CLI v2; split Key Fields, added `responseElements.dBSnapshotAttributes` and `errorCode`/`errorMessage`, cross-linked `CreateDBSnapshot`, and added RDS CloudTrail doc. |
| [ModifyImageAttribute](src/content/events/aws-modifyimageattribute.md) | Retained `exfiltration` + `T1537`; fixed `IAMUser`/`AKIA` + CLI v2; added `requestID`/`eventID` and `CreateImage` cross-link. |
| [ModifyInstanceAttribute](src/content/events/aws-modifyinstanceattribute.md) | Retained `defense-impairment`, `execution` + `T1578`, `T1059` (verified `T1578` parent fits per-instance modifications better than `T1578.005` quotas/tenant configs); fixed `IAMUser`/`AKIA` + CLI v2; added `requestID`/`eventID`; flagged `userData.value` redaction marker for lab capture. |
| [ModifySnapshotAttribute](src/content/events/aws-modifysnapshotattribute.md) | Retained `exfiltration` + `T1537`; fixed `IAMUser`/`AKIA` + CLI v2; split Key Fields, added `errorCode`/`errorMessage`, cross-linked `CreateSnapshot`/`SharedSnapshotCopyInitiated`, added EC2 CloudTrail doc, and flagged `attributeType` casing for lab capture. |
| [PassRole](src/content/events/aws-passrole.md) | Retained `privilege-escalation` + `T1548` and kept honest `RunInstances` host-service CloudTrail illustration (no standalone `PassRole` CloudTrail event); **removed duplicate URL in Sources** (`id_roles_use_passrole.html` listed twice); fixed 20-char `AIPA` ID (`AIPAGRAPH0RNINSTPR0F` → 21-char `AIPAGRAPHORNINSTPR023`); fixed `IAMUser`/`AKIA` + CLI v2; split Key Fields and added `userIdentity`/`errorCode`/`errorMessage`. |
| [PasswordRecoveryRequested](src/content/events/aws-passwordrecoveryrequested.md) | **Restored ATT&CK mapping** from empty `tactics: []`/`techniques: []` to contextual **`T1098`** (`persistence`, `privilege-escalation`) while preserving explicit caveats that `T1078.004` does not apply and `userIdentity.type: Root` does not prove root authentication; removed empty `accessKeyId: ""` field; replaced generic Key Fields table with spotlight-ready `signin.amazonaws.com` fields; flagged full event schema as high-priority lab capture. |
| [PutBucketAcl](src/content/events/aws-putbucketacl.md) | Retained `collection` + `T1530`; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2 `userAgent`; split Key Fields, added `userIdentity`/`resources`/`requestID`/`errorCode`/`errorMessage`, cross-linked `PutBucketPublicAccessBlock`/`PutBucketPolicy`, and flagged `x-amz-acl`/`acl` encoding for lab capture. |

### Lab-capture verification requested (Batch 10)

1. **`PasswordRecoveryRequested`** (HIGH) — Verify real AWS CloudTrail `signin.amazonaws.com` schema (`eventVersion`, `userIdentity` fields, `responseElements`, `additionalEventData`, and `requestID` presence) for root password-recovery initiation.
2. **`ModifyInstanceAttribute`** (MEDIUM) — Verify exact CloudTrail redaction marker for `requestParameters.userData.value` (`<sensitiveDataRemoved>` vs. `HIDDEN_DUE_TO_SECURITY_REASONS` vs. base64 truncation).
3. **`ModifySnapshotAttribute`** (LOW) — Verify `requestParameters.attributeType` casing (`CREATE_VOLUME_PERMISSION` vs. `createVolumePermission`).
4. **`PutBucketAcl`** (LOW) — Verify `requestParameters.x-amz-acl` and `acl` array vs. string encoding on CloudTrail `1.09`+.

### AWS gap-analysis candidates noted (Batch 10)

- `signin:PasswordRecoveryCompleted` (`T1098` / `T1531` — confirms an actual root password reset following `PasswordRecoveryRequested`).

### Validation performed

- Validated all 10 Batch 10 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 100 / 144 audited** (Pass 2 total: **100 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 11 (101–110 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [PutBucketLifecycleConfiguration](src/content/events/aws-putbucketlifecycleconfiguration.md) | Retained `impact`, `defense-impairment` + `T1485`, `T1685.002`; preserved CloudTrail `eventName: PutBucketLifecycle` nuance; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2; added `resources`/`requestID`/`eventID` and `PutBucketLifecycle` link; flagged XML-like `LifecycleConfiguration` nesting for lab capture. |
| [PutBucketLifecycle](src/content/events/aws-putbucketlifecycle.md) | Retained `impact` + `T1485`, `T1490`; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2 (`s3api.put-bucket-lifecycle-configuration` reinforcing modern CLI emits `PutBucketLifecycle`); added `userIdentity`, `sourceIPAddress`, `userAgent`, `resources`, `requestID`, `errorCode`/`errorMessage`. |
| [PutBucketPolicy](src/content/events/aws-putbucketpolicy.md) | Retained `exfiltration` + `T1537`; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2; split `requestParameters.bucketName, bucketPolicy` and added `userIdentity`/`sourceIPAddress`/`userAgent`/`requestID`/`errorCode`/`errorMessage`. |
| [PutBucketPublicAccessBlock](src/content/events/aws-putbucketpublicaccessblock.md) | Retained `collection` + `T1530`; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2 (`s3api.put-public-access-block`); clarified `s3.amazonaws.com` bucket vs. `s3control.amazonaws.com` account-level Block Public Access; expanded Key Fields. |
| [PutBucketReplication](src/content/events/aws-putbucketreplication.md) | Retained `exfiltration` + `T1537`; fixed `IAMUser`/`AKIA` + bracketed S3 CLI v2; added `requestParameters.bucketName`, `resources`, `userIdentity`, `sourceIPAddress`, `userAgent`, `requestID`, `errorCode`/`errorMessage`, and `CreateRole`/`PutRolePolicy` cross-links. |
| [PutEventSelectors](src/content/events/aws-puteventselectors.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA` + CLI v2; expanded Key Fields (`userIdentity`, `sourceIPAddress`, `userAgent`, `recipientAccountId`, `requestID`, `eventID`, `errorCode`/`errorMessage`). |
| [PutGroupPolicy](src/content/events/aws-putgrouppolicy.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles); fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM global logging note, `awsRegion`, and `AddUserToGroup` link. |
| [PutImage](src/content/events/aws-putimage.md) | Retained `persistence` + `T1525`; fixed `IAMUser`/`AKIA` + CLI v2; preserved computed manifest digest; split Key Fields, added `userIdentity`/`sourceIPAddress`/`userAgent`/`resources`/`requestID`/`errorCode`/`errorMessage`, and added ECR CloudTrail doc. |
| [PutKeyPolicy](src/content/events/aws-putkeypolicy.md) | Added `persistence` alongside `privilege-escalation` for `T1098` (cross-account KMS key policy grants persist decryption access); fixed `IAMUser`/`AKIA` + CLI v2; split Key Fields, added `userIdentity`/`resources`/`requestID`/`errorCode`/`errorMessage`, cross-linked `ModifySnapshotAttribute`, and added KMS CloudTrail doc. |
| [PutRolePermissionsBoundary](src/content/events/aws-putrolepermissionsboundary.md) | Retained `privilege-escalation` + `T1548`; removed erroneous copy-paste "policy-document serialization" disclaimer (API carries only boundary ARN); fixed 20-char `AIDA` (`AIDAHERM10NE000ADM1N` → 21-char `AIDAHERMIONE000ADMIN2`) and explicitly noted Hermione's MFA-authenticated `GetSessionToken` `ASIA` session; added `us-east-1` IAM note. |

### Lab-capture verification requested (Batch 11)

1. **`PutBucketLifecycle` / `PutBucketLifecycleConfiguration`** (MEDIUM) — Verify XML-decoded `requestParameters.LifecycleConfiguration` structure (especially `Filter` vs. legacy `Prefix` and `Rule` list vs. single-object representation when only one rule is submitted).

### Validation performed

- Validated all 10 Batch 11 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 110 / 144 audited** (Pass 2 total: **110 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 12 (111–120 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [PutRolePolicy](src/content/events/aws-putrolepolicy.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles); fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM global logging note, `awsRegion`, and `DeleteRolePolicy`/`UpdateAssumeRolePolicy` links; noted JSON-escaped vs. URL-encoded `policyDocument` serialization. |
| [PutRule](src/content/events/aws-putrule.md) | Retained `persistence` + `T1546`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`, `responseElements.ruleArn`, `sourceIPAddress`, `userAgent`, `recipientAccountId`, `requestID`, `errorCode`/`errorMessage`); noted `us-east-1` requirement for IAM/global event patterns and added EventBridge CloudTrail doc. |
| [PutTargets](src/content/events/aws-puttargets.md) | Retained `persistence` + `T1546`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`, `responseElements.failedEntryCount`/`failedEntries`, correlation & error fields); cross-linked `PutRule` and `PassRole`; added EventBridge CloudTrail doc. |
| [PutUserPermissionsBoundary](src/content/events/aws-putuserpermissionsboundary.md) | Retained `privilege-escalation` + `T1548`; removed erroneous copy-paste "policy-document serialization" disclaimer; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note and `awsRegion`. |
| [PutUserPolicy](src/content/events/aws-putuserpolicy.md) | Upgraded `T1098` → **`T1098.003`**; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note, `awsRegion`, and `DeleteUserPolicy` link. |
| [RemoveAccountFromOrganization](src/content/events/aws-removeaccountfromorganization.md) | Retained `defense-impairment` + `T1685`; fixed 19-char `AROA` (`AROA0RGACCESS0RG007` → 21-char `AROAORGACCESSORG00723`) in `AssumedRole` `userIdentity` and `sessionIssuer`; upgraded CLI v1 → CLI v2; clarified `organizations.amazonaws.com` global logging in `us-east-1`; added `requestID`/`eventID`. |
| [RemoveUserFromGroup](src/content/events/aws-removeuserfromgroup.md) | Retained `impact` + `T1531`; removed erroneous copy-paste "policy-document serialization" disclaimer; qualified `requestParameters.userName` and `requestParameters.groupName` to prevent spotlight collision with `userIdentity.userName`; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note. |
| [ReplaceIamInstanceProfileAssociation](src/content/events/aws-replaceiaminstanceprofileassociation.md) | Upgraded `T1098` → **`T1098.003`** and added `persistence` alongside `privilege-escalation` (aligned with `AddRoleToInstanceProfile` and `AssociateIamInstanceProfile`); fixed `IAMUser`/`AKIA` + CLI v2; expanded Key Fields; cross-linked `AssociateIamInstanceProfile`/`PassRole`; flagged EC2 Query wrapper for high-priority lab capture. |
| [RestoreDBInstanceFromDBSnapshot](src/content/events/aws-restoredbinstancefromdbsnapshot.md) | Retained `collection` + `T1530`; fixed `IAMUser`/`AKIA` + CLI v2; split comma-grouped Key Fields, added `errorCode`/`errorMessage`, cross-linked `CreateDBSnapshot`/`ModifyDBInstance`, and added RDS CloudTrail doc. |
| [ResumeSession](src/content/events/aws-resumesession.md) | Upgraded `T1021` → **`T1021.008`** (Direct Cloud VM Connections) alongside `T1651`; fixed `IAMUser`/`AKIA` + CLI v2; removed unqualified `StartSession`-only parameters from `ResumeSession` Key Fields and added `StartSession` cross-link and SSM CloudTrail doc. |

### Lab-capture verification requested (Batch 12)

1. **`ReplaceIamInstanceProfileAssociation`** (HIGH) — Verify EC2 Query-style `ReplaceIamInstanceProfileAssociationRequest`/`Response` wrapper nesting vs. flat fields on CloudTrail `1.09`+ (paired with `AssociateIamInstanceProfile`).
2. **`ResumeSession` / `StartSession`** (LOW) — Confirm `HIDDEN_DUE_TO_SECURITY_REASONS` redaction strings on `responseElements.tokenValue` and `streamUrl`.

### Validation performed

- Validated all 10 Batch 12 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 120 / 144 audited** (Pass 2 total: **120 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 13 (121–130 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [ScheduleKeyDeletion](src/content/events/aws-schedulekeydeletion.md) | Retained `impact`, `defense-impairment` + `T1485`, `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; added `resources`/`requestID`/`eventID`, `DisableKey` link, and `excludeManagementEventSources` note; flagged `deletionDate` format for lab capture. |
| [SendCommand](src/content/events/aws-sendcommand.md) | Retained `execution` + `T1651`, `T1059`; **critical CloudTrail correction** verified against AWS/DFIR docs: replaced fabricated plaintext shell commands in `requestParameters.parameters` with real CloudTrail redaction `"HIDDEN_DUE_TO_SECURITY_REASONS"` and documented `commandId` pivot (`ListCommandInvocations`/`GetCommandInvocation`, S3/CW output, host SSM Agent logs); fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields and added SSM CloudTrail doc. |
| [SendSerialConsoleSSHPublicKey](src/content/events/aws-sendserialconsolesshpublickey.md) | Added **`T1021.008`** (Direct Cloud VM Connections) alongside `T1021.004`; fixed copy-paste error in Key Fields (`serialPort` previously described as "guest login account"); fixed `IAMUser`/`AKIA` + CLI v2; added `userIdentity`/`awsRegion`/`errorCode`/`errorMessage` and EC2 Instance Connect CloudTrail doc. |
| [SendSSHPublicKey](src/content/events/aws-sendsshpublickey.md) | Added **`T1021.008`** alongside `T1021.004`; fixed copy-paste error in Key Fields (`instanceOSUser` previously described as "Serial port"); fixed `IAMUser`/`AKIA` + CLI v2; added `availabilityZone`, `userIdentity`, `awsRegion`, `errorCode`/`errorMessage`, `OpenTunnel` pivot, and EC2 Instance Connect CloudTrail doc. |
| [SetDefaultPolicyVersion](src/content/events/aws-setdefaultpolicyversion.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles); removed erroneous copy-paste "policy-document serialization" disclaimer; qualified `requestParameters.policyArn`/`versionId`; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note. |
| [SharedSnapshotCopyInitiated](src/content/events/aws-sharedsnapshotcopyinitiated.md) | Retained `exfiltration` + `T1537`; **removed duplicate Source URL** (`ebs-modifying-snapshot-permissions.html` listed twice) and added EC2 CloudTrail doc; removed duplicate `recipientAccountId` in Key Fields; cross-linked `CreateSnapshot`/`SharedSnapshotVolumeCreated`; flagged `serviceEventDetails` schema as high-priority lab capture. |
| [SharedSnapshotVolumeCreated](src/content/events/aws-sharedsnapshotvolumecreated.md) | Retained `exfiltration` + `T1537`; **removed duplicate Source URL** and fixed copy-paste prose ("no copy completion" → "no volume attachment, mount, or data read"); removed duplicate `recipientAccountId` in Key Fields; cross-linked `CreateSnapshot`/`SharedSnapshotCopyInitiated`; flagged `serviceEventDetails` schema as high-priority lab capture. |
| [StartBuild](src/content/events/aws-startbuild.md) | Retained `execution` + `T1059`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`, `responseElements.build`, correlation/error fields); cross-linked `PassRole`; added CodeBuild CloudTrail doc; flagged `buildspecOverride` CloudTrail logging/truncation for lab capture. |
| [StartExportTask](src/content/events/aws-startexporttask.md) | Retained `exfiltration`, `collection` + `T1537`, `T1530`; fixed `IAMUser`/`AKIA` + CLI v2; split comma-grouped Key Fields, added `errorCode`/`errorMessage`, cross-linked `CreateDBSnapshot`/`CopyObject`, and added RDS CloudTrail doc. |
| [StartSession](src/content/events/aws-startsession.md) | Upgraded `T1021` → **`T1021.008`** (Direct Cloud VM Connections) alongside `T1651`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`, `responseElements.*`), cross-linked `ResumeSession`/`SendCommand`, and added SSM CloudTrail doc. |

### Lab-capture verification requested (Batch 13)

1. **`SharedSnapshotCopyInitiated` & `SharedSnapshotVolumeCreated`** (HIGH) — Verify full `serviceEventDetails` field set (`snapshotId`, `source`, `destination`, `volumeId` if any) and `userIdentity` structure in real owner-side EBS `AwsServiceEvent` captures.
2. **`SendCommand`** (MEDIUM) — Confirm whether `responseElements.command` omits `parameters` completely or also includes `"HIDDEN_DUE_TO_SECURITY_REASONS"` on CloudTrail `1.09`+.
3. **`StartBuild`** (MEDIUM) — Verify whether `requestParameters.buildspecOverride` and `environmentVariablesOverride` are logged verbatim, redacted, or truncated in CloudTrail.
4. **`ScheduleKeyDeletion`** (LOW) — Confirm `responseElements.deletionDate` string vs. epoch timestamp formatting.

### AWS gap-analysis candidates noted (Batch 13)

- `ec2-instance-connect:OpenTunnel` (`T1021.008` / `T1572` — EC2 Instance Connect Endpoint TCP tunneling to private instances without public IPs).

### Validation performed

- Validated all 10 Batch 13 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 130 / 144 audited** (Pass 2 total: **130 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 14 (131–140 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of AWS `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [StopConfigurationRecorder](src/content/events/aws-stopconfigurationrecorder.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; updated Key Fields to `userIdentity` + `requestID`/`eventID` and cross-linked `DeleteDeliveryChannel`. |
| [StopLogging](src/content/events/aws-stoplogging.md) | Retained `defense-impairment` + `T1685.002` (aligned with `aws-key-to-exfil` Attack Path); fixed `IAMUser`/`AKIA` + CLI v2; updated Key Fields to `userIdentity`, `recipientAccountId`, `requestID`, `eventID`; added `UpdateTrail` link and MITRE `T1685.002` source. |
| [StopMonitoringMembers](src/content/events/aws-stopmonitoringmembers.md) | Retained `defense-impairment` + `T1685`; fixed 19-char `AROA` (`AROAERUMPENT1RR0006` → 21-char `AROAERUMPENTIRR000623`) in `AssumedRole` `userIdentity` & `sessionIssuer`; upgraded CLI v1 → CLI v2; added `requestID`/`eventID` and `DeleteMembers` link. |
| [TerminateInstances](src/content/events/aws-terminateinstances.md) | Added `defense-impairment` + **`T1578.003`** (Delete Cloud Instance — anti-forensics removal of rogue/compromised EC2 instances) alongside `impact` + `T1485`; fixed `IAMUser`/`AKIA` + CLI v2; removed duplicate `awsRegion` in Key Fields, added `errorMessage`, cross-linked `DeleteSnapshot`, and added EC2 CloudTrail doc. |
| [UpdateAccessKey](src/content/events/aws-updateaccesskey.md) | Retained `persistence`, `impact` + `T1098`, `T1531`; fixed **21-char** target `AKIA` (`AKIAEXAMPLE0000000001` → 20-char `AKIAHERMIONEEXAMPL01`); fixed `IAMUser`/`AKIA` + CLI v2; added `userIdentity`, `awsRegion`, `errorCode`/`errorMessage`, `DeleteAccessKey` link, and `us-east-1` IAM note. |
| [UpdateAssumeRolePolicy](src/content/events/aws-updateassumerolepolicy.md) | Upgraded `T1098` → **`T1098.003`** alongside `T1484.002` (`persistence`, `privilege-escalation`, `defense-impairment`); qualified `requestParameters.roleName`/`policyDocument`; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note and federated AssumeRole cross-links. |
| [UpdateDetector](src/content/events/aws-updatedetector.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; added `requestID`/`eventID`. |
| [UpdateDevEndpoint](src/content/events/aws-updatedevendpoint.md) | Upgraded `T1098` → **`T1098.004`** (SSH Authorized Keys) and added `persistence` alongside `privilege-escalation` (consistent with `CreateKeyPair`/`ImportKeyPair`); qualified Key Fields (`requestParameters.*`), fixed `IAMUser`/`AKIA` + CLI v2, and added Glue CloudTrail doc. |
| [UpdateFindingsFeedback](src/content/events/aws-updatefindingsfeedback.md) | **Restored ATT&CK mapping** from empty `tactics: []`/`techniques: []` to contextual **`T1685`** (`defense-impairment`), while preserving explicit caveats that feedback alone does not archive/suppress findings and is routine during analyst triage; fixed `IAMUser`/`AKIA` + CLI v2; expanded Key Fields and added GuardDuty CloudTrail doc. |
| [UpdateFunctionCode20150331v2](src/content/events/aws-updatefunctioncode20150331v2.md) | Retained `persistence` + `T1546`; fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.*`, `responseElements.role`/`lastUpdateStatus`/`revisionId`) and cross-linked `Invoke`/`UpdateFunctionConfiguration20150331v2`. |

### Validation performed

- Validated all 10 Batch 14 files with `validate_aws_audit.mjs` (0 errors) and `git diff --check`.
- Progress: **AWS 140 / 144 audited** (Pass 2 total: **140 / 262**).


---

## 2026-11-27 — Full Audit Pass 2: AWS Batch 15 (141–144 of 144)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; final AWS batch of `/goal` run.
- **Review level:** Full forensic audit against AWS primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no lab capture performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [UpdateFunctionConfiguration20150331v2](src/content/events/aws-updatefunctionconfiguration20150331v2.md) | Upgraded `T1098` → **`T1098.003`** (Additional Cloud Roles); fixed `IAMUser`/`AKIA` + CLI v2; qualified Key Fields (`requestParameters.functionName`, `role`, `layers`, `responseElements.*`, correlation/error fields) and cross-linked `PassRole`/`UpdateFunctionCode20150331v2`/`Invoke`. |
| [UpdateIPSet](src/content/events/aws-updateipset.md) | Retained `defense-impairment` + `T1685`; fixed `IAMUser`/`AKIA` + CLI v2; added `requestID`/`eventID`. |
| [UpdateLoginProfile](src/content/events/aws-updateloginprofile.md) | Retained `persistence`, `impact` + `T1098`, `T1531`; removed erroneous copy-paste "policy-document serialization" disclaimer; qualified `requestParameters.userName`/`passwordResetRequired`/`password` to prevent spotlight collision with `userIdentity.userName`; fixed `IAMUser`/`AKIA` + CLI v2; added `us-east-1` IAM note and `CreateLoginProfile`/`ChangePassword` links; paired with `CreateLoginProfile` for password redaction lab capture. |
| [UpdateTrail](src/content/events/aws-updatetrail.md) | Retained `defense-impairment` + `T1685.002`; fixed `IAMUser`/`AKIA` + CLI v2; updated Key Fields to `userIdentity`, `requestParameters.includeGlobalServiceEvents`, `sourceIPAddress`, `userAgent`, `recipientAccountId`, `requestID`, `eventID`. |

### Final AWS validation performed

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **398 static pages built** (Pagefind indexed 395 pages / 9,310 words). Note: `npm run build` validates content collection schemas, Astro builds, and route generation, but is **not** a full standalone TypeScript check.
- Ran `validate_aws_audit.mjs --html` across **all 144 AWS events** — **0 errors, 0 warnings** (frontmatter schema, MITRE ATT&CK v19.1 tactic/technique alignment against `src/data/mitre.ts`, 7 required `###` sections, valid JSON, 5-tab Quick Hunt generation, AWS ID length & `AKIA`/`ASIA`↔`sessionContext` consistency, zero stale CLI v1 user agents, TLS cipher consistency, S3 Host/Region consistency, 32-hex GuardDuty IDs, valid internal `/events/` links, zero duplicate Source URLs, Pass-2 `reviewNote`, and rendered HTML `hunt-bar` + `reviewNote`).
- Ran `git diff --check` — passed with zero whitespace errors.
- Progress: **AWS 144 / 144 audited (100% complete)**; Pass 2 catalog total: **144 / 262** (GCP 39 and Azure 79 pending next phase after user review).

---

## 2026-11-27 — AWS Full Audit Pass 2 Summary, Master Lab-Capture List, and Gap-Analysis Report

### 1. Executive Summary of Systemic Fixes Across All 144 AWS Events

1. **Identity & Credential Realism (`userIdentity`):** Replaced systemic AI-generated invalid IDs across ~115+ AWS files — 21-char `ASIA` keys falsely paired with direct `IAMUser` + `sessionContext` + stale CLI v1 (`aws-cli/1.18.147`), 19–20-char `AIDA`/`AROA`/`AIPA` IDs, and 21–22-char `AKIA`/`ASIA` keys — with spec-valid 21-char `AIDA`/`AROA`/`AIPA` IDs, 20-char `AKIA` (without `sessionContext`) or `ASIA` (with `sessionContext` for `AssumedRole`, `FederatedUser`, and MFA `GetSessionToken` sessions), and modern AWS CLI v2 (`aws-cli/2.15.30`, bracketed `[...]` for S3).
2. **High-Impact CloudTrail Behavioral Corrections:**
   - **`SendCommand`:** Replaced fabricated plaintext shell commands in `requestParameters.parameters` with real CloudTrail redaction (`"HIDDEN_DUE_TO_SECURITY_REASONS"`) and added the `commandId` SSM/S3/host investigation pivot so defenders do not write broken CloudTrail substring rules.
   - **`GetSessionToken`:** Corrected `"readOnly": true` + `"responseElements": null` → `"readOnly": false` + `responseElements.credentials` (`accessKeyId`, `expiration`, `sessionToken`, omitting `secretAccessKey`) per AWS STS CloudTrail documentation.
   - **`DisableKey`:** Verified and preserved post-Dec 2022 `responseElements.keyId` (ARN) logging even though the raw KMS HTTP response is empty.
   - **S3 TLS & Regional Consistency:** Fixed systemic TLS 1.2 (`ECDHE-RSA-AES128-GCM-SHA256`) vs. TLS 1.3 (`TLS_AES_128_GCM_SHA256`) `CipherSuite` contradictions and verified S3 `Host` vs. `awsRegion` alignment.
   - **Global Service & Read-Only Blind Spots:** Explicitly documented `us-east-1` global CloudTrail recording for IAM, Organizations, Account Management, legacy STS, and `CLOUDFRONT`-scoped WAFv2, plus write-only trail blind spots for `readOnly: true` management events (`AssumeRole*`, `GetSecretValue`, `GetParameters`, `GetPasswordData`, `GetAuthorizationToken`) and Data-event selector requirements (`GetObject`, `CopyObject`, `DeleteObject`, `DeleteObjects`, `Invoke`).
   - **Broken/Duplicate Links & Copy-Paste Artifacts:** Removed duplicate Source URLs (`PassRole`, `SharedSnapshotCopyInitiated`, `SharedSnapshotVolumeCreated`), fixed broken doc URL (`DeleteVolume` previously linked to EBS snapshot deletion), stripped bogus `"policy-document serialization"` boilerplate from non-policy IAM APIs (`CreateUser`, `DeleteRolePermissionsBoundary`, `DeleteUserPermissionsBoundary`, `PutRolePermissionsBoundary`, `PutUserPermissionsBoundary`, `RemoveUserFromGroup`, `SetDefaultPolicyVersion`, `UpdateLoginProfile`), fixed prose/JSON caller mismatches (`GetAuthorizationToken`, `GetParameters`), and qualified Key Fields (`requestParameters.*`) so click-to-spotlight highlighting works cleanly without colliding with `userIdentity.*`.
3. **MITRE ATT&CK Enterprise v19.1 Alignment:**
   - Upgraded AWS IAM policy/group/role assignment & manipulation events from parent `T1098` → **`T1098.003`** (Additional Cloud Roles, 21 events total) for cross-cloud Rosetta Stone parity with Azure/GCP.
   - Upgraded EKS cluster RBAC (`CreateAccessEntry`) → **`T1098.006`** (Additional Container Cluster Roles).
   - Upgraded compute/DB snapshotting (`CreateDBSnapshot`, `CreateImage`, `CreateSnapshot`) to include **`T1578.001`** (`defense-impairment`) and EC2 termination (`TerminateInstances`) to include **`T1578.003`** (`defense-impairment`).
   - Upgraded EC2 Serial Console, EC2 Instance Connect, and SSM Session Manager events (`EnableSerialConsoleAccess`, `SendSerialConsoleSSHPublicKey`, `SendSSHPublicKey`, `StartSession`, `ResumeSession`) to **`T1021.008`** (Direct Cloud VM Connections).
   - Upgraded Glue DevEndpoint SSH key injection (`UpdateDevEndpoint`) from `T1098` → **`T1098.004`** (SSH Authorized Keys).
   - Restored contextual ATT&CK mappings on 3 AWS events previously left with empty `tactics: []`/`techniques: []` (`GetSigninToken` → `T1078.004`, `PasswordRecoveryRequested` → `T1098`, `UpdateFindingsFeedback` → `T1685`), so all 144 AWS events appear cleanly in the Matrix and Explore views.

---

### 2. Master Prioritized Lab-Capture Verification List (AWS Batches 1–15)

All 144 AWS samples remain synthetic documentation-reviewed records (no live AWS lab captures were run during this pass). If you capture real CloudTrail JSON samples in a sandbox account, prioritize the following events in order:

#### Priority 1 — HIGH (Exact CloudTrail field shape / wrapper / redaction materially affects detection rules)
1. **`DeleteObjects` (`s3.amazonaws.com`)** — Confirm `requestParameters.delete` encoding on `POST /?delete` (query string `""` vs. XML-decoded `{ "Object": [...] }`) and whether `resources` lists every object ARN or only the bucket ARN.
2. **`CopyObject` (`s3.amazonaws.com`)** — Confirm cross-account `recipientAccountId`, `resources` account attribution, `requestParameters.x-amz-copy-source`, and `additionalEventData.bytesTransferredOut` on source vs. destination trails.
3. **`AssociateIamInstanceProfile` & `ReplaceIamInstanceProfileAssociation` (`ec2.amazonaws.com`)** — Confirm EC2 Query-style `*Request`/`*Response` wrapper nesting vs. flat keys in modern CloudTrail `1.09`+.
4. **`CreateAssociation` (`ssm.amazonaws.com`)** — Confirm whether `requestParameters.parameters` is redacted (`HIDDEN_DUE_TO_SECURITY_REASONS`) or logged verbatim, and verify `responseElements.associationDescription` date formatting.
5. **`CreateDBSnapshot` (`rds.amazonaws.com`)** — Confirm flat `responseElements` fields vs. nested `dBSnapshot` wrapper and exact `dBSnapshotIdentifier` vs. `dbSnapshotIdentifier` casing.
6. **`PasswordRecoveryRequested` (`signin.amazonaws.com`)** — Confirm full real-world `signin.amazonaws.com` schema (`eventVersion`, `userIdentity`, `responseElements`, `additionalEventData`, `requestID` presence).
7. **`SharedSnapshotCopyInitiated` & `SharedSnapshotVolumeCreated` (`ec2.amazonaws.com`)** — Confirm complete `serviceEventDetails` field set (`snapshotId`, `source`, `destination`, `volumeId`) and `userIdentity` structure in owner-side `AwsServiceEvent` records.

#### Priority 2 — MEDIUM (Redaction markers, XML decoding, or timestamp/response details worth verifying)
8. **`SendCommand` (`ssm.amazonaws.com`)** — Confirm whether `responseElements.command` omits `parameters` or also logs `"HIDDEN_DUE_TO_SECURITY_REASONS"`.
9. **`GetSessionToken` (`sts.amazonaws.com`)** — Confirm `readOnly: false` and exact `responseElements.credentials` field presence/redaction (`sessionToken` masking and `expiration` format) on CloudTrail `1.09`+.
10. **`AssumeRoleWithSAML` & `AssumeRoleWithWebIdentity` (`sts.amazonaws.com`)** — Confirm exact redaction of `sAMLAssertion` / `webIdentityToken` and `responseElements.subjectFromWebIdentityToken` / `issuer`.
11. **`CreateLoginProfile` & `UpdateLoginProfile` (`iam.amazonaws.com`)** — Confirm whether `requestParameters.password` is completely omitted vs. logged as `HIDDEN_DUE_TO_SECURITY_REASONS`, and confirm `passwordResetRequired` default presence.
12. **`CreateSAMLProvider` (`iam.amazonaws.com`)** — Confirm whether `requestParameters.sAMLMetadataDocument` is omitted, redacted, or logged verbatim/truncated.
13. **`ModifyInstanceAttribute` (`ec2.amazonaws.com`)** — Confirm exact redaction string on `requestParameters.userData.value` (`<sensitiveDataRemoved>` vs. `HIDDEN_DUE_TO_SECURITY_REASONS`).
14. **`StartBuild` (`codebuild.amazonaws.com`)** — Confirm whether `requestParameters.buildspecOverride` and `environmentVariablesOverride` are logged verbatim, redacted, or truncated.
15. **`PutBucketLifecycle` / `PutBucketLifecycleConfiguration` (`s3.amazonaws.com`)** — Confirm XML-decoded `LifecycleConfiguration` structure (`Rule` array vs. single object, `Filter` vs. legacy `Prefix`).
16. **`CreateAccessEntry` (`eks.amazonaws.com`)** — Confirm exact `requestParameters` / `responseElements` field casing and ARN formatting for modern EKS Access Entries.
17. **`CreateInstanceExportTask` (`ec2.amazonaws.com`)** — Confirm `requestParameters.exportToS3` vs. `exportToS3Task` key naming.
18. **`DeleteFlowLogs` (`ec2.amazonaws.com`)** — Confirm EC2 Query-style `DeleteFlowLogsRequest.FlowLogId` (`tag`/`content`) and empty `unsuccessful` encoding.

#### Priority 3 — LOW (Minor field casing, query markers, or formatting variations)
19. **`ArchiveFindings`, `CreateFilter`, `AddPermission20150331v2`, `CreateAccount`, `CreateStack`, `DeleteBucketPolicy`, `DeleteDBCluster`, `DeleteDBInstance`, `DeleteGlobalCluster`, `EnableSerialConsoleAccess`, `ModifySnapshotAttribute`, `PutBucketAcl`, `ResumeSession`/`StartSession`, `ScheduleKeyDeletion`** — Confirm minor field casing, S3 subresource query-parameter markers (`"policy": ""`, `x-amz-acl` string vs. array), or date string vs. epoch formats. *(Legacy N/A: `AuthorizeDBSecurityGroupIngress` — EC2-Classic retired.)*

---

### 3. AWS Catalog Gap-Analysis Report (Recommended CloudTrail Events to Add)

#### Current AWS Coverage Snapshot (144 events across 26 services, 37 ATT&CK v19.1 techniques)
- **Heavily covered tactics:** Defense Impairment (49), Persistence (47), Privilege Escalation (46), Impact (21).
- **Under-covered / blind-spot tactics:** **Discovery (0)**, **Credential Access (3)**, **Execution (8)**, **Initial Access (8)**, **Lateral Movement (8)**, **Stealth (9)**, **Exfiltration (9)**, **Collection (11)**.
- **Major service blind spots (0 events today):** AWS IAM Identity Center (SSO / Identity Store), Amazon ECS, AWS Backup, AWS Security Hub, IAM Access Analyzer, Amazon Macie, Amazon DynamoDB, Amazon Route 53, AWS Bedrock, EBS Direct APIs, S3 Control (account-level).

#### Tier 1 — Critical Gaps (Highest Detection & Cross-Cloud Value)

| Proposed Event (`eventSource`) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- |
| **`GetCallerIdentity`** (`sts.amazonaws.com`) | `discovery` (`T1087.004`) | First command executed in almost every cloud intrusion/key-validation check (`aws sts get-caller-identity`); anchors our currently empty AWS Discovery column. |
| **`GetAccountAuthorizationDetails`** (`iam.amazonaws.com`) | `discovery` (`T1087.004`, `T1069.003`) | Single-call dump of all IAM users, groups, roles, and policies (used by Pacu, ScoutSuite, BloodHound/Cartography, and real threat actors). |
| **`ListSecrets`** (`secretsmanager.amazonaws.com`) | `discovery` (`T1526`) | Primary reconnaissance precursor before `GetSecretValue` harvesting bursts. |
| **`GetParameter` / `GetParametersByPath`** (`ssm.amazonaws.com`) | `credential-access` (`T1555.006`) | Single-parameter and recursive-path secrets retrieval; `GetParametersByPath` is frequently abused for bulk credential dumping alongside `GetParameters`. |
| **`EnableMFADevice`** (`iam.amazonaws.com`) | `persistence`, `privilege-escalation` (`T1098.005`) | Completes the MFA lifecycle (`CreateVirtualMFADevice` only creates the unassigned resource; `EnableMFADevice` actually binds MFA to a user). |
| **`AssumeRoot`** (`sts.amazonaws.com`) | `privilege-escalation` (`T1078.004`) | AWS Organizations centralized root-session API (`readOnly: false`) enabling task-scoped root privileges on member accounts. |
| **`PasswordRecoveryCompleted`** (`signin.amazonaws.com`) | `persistence`, `impact` (`T1098`, `T1531`) | Confirms an actual root password reset following `PasswordRecoveryRequested`. |
| **`RunInstances`** (`ec2.amazonaws.com`) | `defense-impairment`, `impact` (`T1578.002`, `T1496.001`) | Standalone EC2 launch event for cryptojacking, rogue jump hosts, and shadow compute (currently only shown indirectly inside `PassRole`). |
| **`ModifyInstanceMetadataOptions`** (`ec2.amazonaws.com`) | `defense-impairment`, `credential-access` (`T1685`, `T1552.005`) | Downgrading an EC2 instance from IMDSv2 (`httpTokens: required`) to IMDSv1 (`optional`) or raising hop limit to enable SSRF/container credential theft. |
| **`AssociateAccessPolicy`** (`eks.amazonaws.com`) | `persistence`, `privilege-escalation` (`T1098.006`) | Essential companion to `CreateAccessEntry` — actually binds `AmazonEKSClusterAdminPolicy` to an IAM principal in EKS. |
| **`ExecuteCommand`** (`ecs.amazonaws.com`) | `execution`, `lateral-movement` (`T1609`, `T1021.008`) | ECS Exec interactive shell into running Fargate/EC2 containers (ECS equivalent of `ssm:StartSession`). |
| **`RunTask` / `RegisterTaskDefinition`** (`ecs.amazonaws.com`) | `execution`, `privilege-escalation` (`T1610`, `T1548`) | Container deployment & `iam:PassRole` task-role abuse in ECS/Fargate. |
| **`CreateFunction20150331` & `CreateFunctionUrlConfig`** (`lambda.amazonaws.com`) | `execution`, `persistence` (`T1648`, `T1546`) | New serverless deployment (`PassRole` escalation) and unauthenticated public HTTP Lambda backdoors (`AuthType: NONE`). |
| **`CreateAccountAssignment` & `PutInlinePolicyToPermissionSet`** (`sso.amazonaws.com`) | `persistence`, `privilege-escalation` (`T1098.003`) | Core AWS IAM Identity Center (SSO) privilege escalation and cross-account admin assignment events — critical for modern multi-account AWS estates. |
| **`DetachPolicy` / `UpdatePolicy`** (`organizations.amazonaws.com`) | `defense-impairment` (`T1685`) | Weakening or detaching Organization SCPs / RCPs across accounts or OUs. |
| **`DeleteRecoveryPoint` / `DeleteBackupVault`** (`backup.amazonaws.com`) | `impact` (`T1490`, `T1485`) | Primary cloud-ransomware target to destroy immutable/centralized AWS Backup recovery points. |

#### Tier 2 — High-Value Gaps (Exfiltration, Persistence & Security-Tool Parity)

| Proposed Event (`eventSource`) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- |
| **`ListSnapshotBlocks` / `GetSnapshotBlock`** (`ebs.amazonaws.com`) | `collection` (`T1530`) | EBS Direct APIs data events enabling stealthy raw-block snapshot exfiltration without launching EC2 instances or volumes. |
| **`CreateDBClusterSnapshot` & `ModifyDBClusterSnapshotAttribute`** (`rds.amazonaws.com`) | `collection`, `defense-impairment`, `exfiltration` (`T1530`, `T1578.001`, `T1537`) | Aurora cluster snapshot parity with our existing RDS DB-instance snapshot events. |
| **`PutPublicAccessBlock`** (`s3control.amazonaws.com`) | `collection`, `defense-impairment` (`T1530`, `T1685`) | Disabling *account-level* S3 Block Public Access (high blast radius vs. bucket-level `PutBucketPublicAccessBlock`). |
| **`CreateGrant`** (`kms.amazonaws.com`) | `persistence`, `privilege-escalation` (`T1098`) | Grants cryptographic access to another principal/account without editing the visible KMS key policy. |
| **`GetConsoleOutput`** (`ec2.amazonaws.com`) | `credential-access` (`T1552`) | Serial boot log retrieval that frequently exposes bootstrap secrets, user-data output, or temporary credentials. |
| **`GetFunction20150331v2`** (`lambda.amazonaws.com`) | `credential-access`, `collection` (`T1552`, `T1530`) | Returns a pre-signed code download URL and plaintext Lambda environment variables (common secret-harvesting vector). |
| **`OpenTunnel`** (`ec2-instance-connect.amazonaws.com`) | `lateral-movement` (`T1021.008`) | EC2 Instance Connect Endpoint TCP tunneling into private-subnet instances without public IPs or bastion hosts. |
| **`DisassociateFromAdministratorAccount`** (`guardduty.amazonaws.com`) | `defense-impairment` (`T1685`) | Current non-deprecated replacement for `DisassociateFromMasterAccount`. |
| **`DisableSecurityHub` / `BatchUpdateFindings`** (`securityhub.amazonaws.com`) | `defense-impairment` (`T1685`) | Disabling AWS Security Hub or bulk-suppressing CSPM/GuardDuty alerts. |
| **`UpdateClusterConfig`** (`eks.amazonaws.com`) | `defense-impairment` (`T1685.002`, `T1686.001`) | Opening EKS Kubernetes API publicly (`endpointPublicAccess: true`) or disabling control-plane audit logging. |
| **`ListBuckets` / `DescribeInstances`** (`s3.amazonaws.com` / `ec2.amazonaws.com`) | `discovery` (`T1580`, `T1526`) | Core cloud infrastructure and storage enumeration signals (high-value when combined with anomalous callers). |

#### Tier 3 — Emerging & Specialized Gaps

- **S3 Object Lock / Governance Bypass:** `s3:DeleteObjectRetention`, `s3:PutObjectLegalHold` (`T1490` — tampering with ransomware-resilient Governance-mode WORM locks).
- **DNS & Network Interception:** `route53:ChangeResourceRecordSets` (`T1584` / `T1498`), `ec2:CreateVpcPeeringConnection` / `ec2:CreateRoute` (`T1599`).
- **DynamoDB Exfiltration/Impact:** `dynamodb:ExportTableToPointInTime` (`T1530`), `dynamodb:DeleteTable` / `dynamodb:DeleteBackup` (`T1485`, `T1490`).
- **Generative AI / Bedrock Security:** `bedrock:DeleteModelInvocationLoggingConfiguration` (`T1685.002` — blinding LLM audit logs), `bedrock:InvokeModel` / `bedrock:CreateModelCustomizationJob` (`T1530` / model & training-data abuse).
- **IAM Access Analyzer & Macie Impairment:** `access-analyzer:DeleteAnalyzer`, `macie2:DisableMacie` (`T1685`).

---

## 2026-11-28 — AWS Tier-1 Catalog Expansion (30 new events: Batches A, B, C)

- **Branch:** `content/full-event-audit`
- **Status:** Added 30 new AWS CloudTrail events closing the Tier-1 gaps (plus high-priority Tier-2 reconnaissance, credential-access, account-level S3 BPA, KMS grant, and Security Hub signals) identified in the 2026-11-27 AWS Gap-Analysis Report, organized in 3 batches of 10 per `AGENTS.md`.
- **Review level:** Authored directly to Pass-2 forensic standards against AWS primary API and CloudTrail documentation and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 30 samples are synthetic documentation-reviewed illustrations; no live lab captures were run.

### New AWS Batch A — Discovery, Credential Access & Root/MFA Identity (10 events)

| Event (`eventSource`) | Tactics / MITRE v19.1 | Notes & Key CloudTrail Nuances |
| --- | --- | --- |
| [GetCallerIdentity](src/content/events/aws-getcalleridentity.md) (`sts.amazonaws.com`) | `discovery` / `T1087.004` | Read-only (`readOnly: true`) management event; works even with zero IAM permissions. First AWS Discovery signal. |
| [GetAccountAuthorizationDetails](src/content/events/aws-getaccountauthorizationdetails.md) (`iam.amazonaws.com`) | `discovery` / `T1087.004`, `T1069.003` | Global IAM read-only event logged in `us-east-1`; full IAM policy/user/role/group snapshot used by recon frameworks. |
| [ListSecrets](src/content/events/aws-listsecrets.md) (`secretsmanager.amazonaws.com`) | `discovery` / `T1526` | Read-only Secrets Manager metadata enumeration precursor before `GetSecretValue` bursts. |
| [ListBuckets](src/content/events/aws-listbuckets.md) (`s3.amazonaws.com`) | `discovery` / `T1580` | Read-only S3 account bucket inventory (`ListAllMyBuckets`) typically logged in `us-east-1`. |
| [DescribeInstances](src/content/events/aws-describeinstances.md) (`ec2.amazonaws.com`) | `discovery` / `T1580` | Read-only EC2 instance inventory enumeration; high volume normally, high signal from anomalous callers or multi-Region sweeps. |
| [GetParameter](src/content/events/aws-getparameter.md) (`ssm.amazonaws.com`) | `credential-access` / `T1555.006` | Read-only single SSM parameter read; plaintext value omitted from CloudTrail; correlate `withDecryption` and `kms:Decrypt`. |
| [GetParametersByPath](src/content/events/aws-getparametersbypath.md) (`ssm.amazonaws.com`) | `credential-access` / `T1555.006` | Read-only recursive/hierarchical bulk parameter retrieval; key credential-dumping companion to `GetParameters`. |
| [GetConsoleOutput](src/content/events/aws-getconsoleoutput.md) (`ec2.amazonaws.com`) | `credential-access` / `T1552` | Read-only EC2 serial boot log retrieval; console output is omitted from CloudTrail but frequently contains leaked bootstrap secrets. |
| [EnableMFADevice](src/content/events/aws-enablemfadevice.md) (`iam.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098.005` | Global IAM write event (`us-east-1`) binding a virtual/hardware MFA device to an IAM user (completes `CreateVirtualMFADevice`). Redacted TOTP codes flagged for lab capture. |
| [AssumeRoot](src/content/events/aws-assumeroot.md) (`sts.amazonaws.com`) | `initial-access`, `persistence`, `privilege-escalation`, `stealth` / `T1078.004` | Regional STS (`readOnly: false`) AWS Organizations centralized root-session API (max 900s, task-policy scoped). Flagged HIGH for lab capture. |

### New AWS Batch B — Root Recovery, Compute, Containers & Serverless (10 events)

| Event (`eventSource`) | Tactics / MITRE v19.1 | Notes & Key CloudTrail Nuances |
| --- | --- | --- |
| [PasswordRecoveryCompleted](src/content/events/aws-passwordrecoverycompleted.md) (`signin.amazonaws.com`) | `persistence`, `privilege-escalation`, `impact` / `T1098`, `T1531` | `AwsConsoleSignIn` event in `us-east-1` confirming completion of root password reset after `PasswordRecoveryRequested`. Flagged HIGH for lab capture. |
| [RunInstances](src/content/events/aws-runinstances.md) (`ec2.amazonaws.com`) | `defense-impairment`, `impact` / `T1578.002`, `T1496.001` | Standalone EC2 instance launch event (cryptojacking, rogue jump hosts, `iamInstanceProfile` / `userData` abuse). |
| [ModifyInstanceMetadataOptions](src/content/events/aws-modifyinstancemetadataoptions.md) (`ec2.amazonaws.com`) | `defense-impairment`, `credential-access` / `T1685`, `T1552.005` | Downgrading IMDSv2 (`httpTokens: required`) → IMDSv1 (`optional`) or raising `httpPutResponseHopLimit` to expose role credentials. Flagged HIGH for lab capture. |
| [AssociateAccessPolicy](src/content/events/aws-associateaccesspolicy.md) (`eks.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098.006` | Essential companion to `CreateAccessEntry` that binds AWS-managed Kubernetes policies (e.g., `AmazonEKSClusterAdminPolicy`) with cluster/namespace scope. |
| [ExecuteCommand](src/content/events/aws-executecommand.md) (`ecs.amazonaws.com`) | `execution`, `lateral-movement` / `T1609`, `T1021.008` | First ECS event; interactive ECS Exec container shell via SSM agent. Session transcripts live in CloudWatch/S3, not CloudTrail. |
| [RegisterTaskDefinition](src/content/events/aws-registertaskdefinition.md) (`ecs.amazonaws.com`) | `execution`, `privilege-escalation` / `T1610`, `T1548` | Registers ECS task definitions with `taskRoleArn`/`executionRoleArn` (`iam:PassRole`) and container image/command overrides. |
| [RunTask](src/content/events/aws-runtask.md) (`ecs.amazonaws.com`) | `execution` / `T1610` | Launches standalone ECS/Fargate tasks; inspect `overrides.containerOverrides` (`command`, `environment`) and `enableExecuteCommand`. |
| [CreateFunction20150331](src/content/events/aws-createfunction20150331.md) (`lambda.amazonaws.com`) | `execution`, `privilege-escalation`, `persistence` / `T1648`, `T1548`, `T1546` | Creates a new Lambda function with an execution role (`iam:PassRole`); CloudTrail omits `environment` variables. |
| [CreateFunctionUrlConfig](src/content/events/aws-createfunctionurlconfig.md) (`lambda.amazonaws.com`) | `persistence` / `T1546` | Exposes a Lambda function via dedicated HTTPS endpoint; high-signal when `authType: NONE` is paired with `AddPermission20150331v2`. |
| [GetFunction20150331v2](src/content/events/aws-getfunction20150331v2.md) (`lambda.amazonaws.com`) | `credential-access`, `collection` / `T1552`, `T1530` | Read-only Lambda inspection returning a pre-signed code download URL and plaintext environment variables to the caller (omitted from CloudTrail). |

### New AWS Batch C — IAM Identity Center (SSO), Organizations SCPs, Backup, S3 Account BPA, KMS & Security Hub (10 events)

| Event (`eventSource`) | Tactics / MITRE v19.1 | Notes & Key CloudTrail Nuances |
| --- | --- | --- |
| [CreateAccountAssignment](src/content/events/aws-createaccountassignment.md) (`sso.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098.003` | First IAM Identity Center event; assigns a Permission Set to an Identity Store user/group in a target AWS account (logged in Identity Center home Region). |
| [PutInlinePolicyToPermissionSet](src/content/events/aws-putinlinepolicytopermissionset.md) (`sso.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098.003` | Attaches/replaces an inline IAM policy on an Identity Center Permission Set; takes effect across assigned accounts after `ProvisionPermissionSet`. |
| [AttachManagedPolicyToPermissionSet](src/content/events/aws-attachmanagedpolicytopermissionset.md) (`sso.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098.003` | Attaches AWS-managed policies (such as `AdministratorAccess`) to an Identity Center Permission Set. |
| [DetachPolicy](src/content/events/aws-detachpolicy.md) (`organizations.amazonaws.com`) | `defense-impairment` / `T1685` | Global Organizations event (`us-east-1`) detaching an SCP or RCP from an account, OU, or organization root. |
| [UpdatePolicy](src/content/events/aws-updatepolicy.md) (`organizations.amazonaws.com`) | `defense-impairment` / `T1685` | Global Organizations event (`us-east-1`) modifying an SCP/RCP policy document in place to weaken guardrails without triggering `DetachPolicy`. |
| [DeleteRecoveryPoint](src/content/events/aws-deleterecoverypoint.md) (`backup.amazonaws.com`) | `impact` / `T1490`, `T1485` | First AWS Backup event; permanently deletes a backup recovery point unless blocked by Backup Vault Lock (Compliance mode) or vault access policy. |
| [DeleteBackupVault](src/content/events/aws-deletebackupvault.md) (`backup.amazonaws.com`) | `impact` / `T1490`, `T1485` | Deletes an emptied AWS Backup vault; typically follows bulk `DeleteRecoveryPoint` calls during ransomware recovery inhibition. |
| [PutAccountPublicAccessBlock](src/content/events/aws-putaccountpublicaccessblock.md) (`s3.amazonaws.com`) | `collection`, `defense-impairment` / `T1530`, `T1685` | REST API `s3control:PutPublicAccessBlock`, logged in CloudTrail as `PutAccountPublicAccessBlock`; weakens/disables account-wide S3 Block Public Access. Flagged MEDIUM for lab capture (`eventSource` and `PublicAccessBlockConfiguration` casing). |
| [CreateGrant](src/content/events/aws-creategrant.md) (`kms.amazonaws.com`) | `persistence`, `privilege-escalation` / `T1098` | Delegates KMS cryptographic/management permissions to another principal or external account without modifying the KMS key policy. |
| [DisableSecurityHub](src/content/events/aws-disablesecurityhub.md) (`securityhub.amazonaws.com`) | `defense-impairment` / `T1685` | First Security Hub event; disables AWS Security Hub CSPM and automated security standards/finding aggregation in a Region. |

### Companion Cross-Links Updated (4 existing AWS events)

- [CreateVirtualMFADevice](src/content/events/aws-createvirtualmfadevice.md) → linked `[EnableMFADevice](/events/aws-enablemfadevice/)`.
- [CreateAccessEntry](src/content/events/aws-createaccessentry.md) → linked `[AssociateAccessPolicy](/events/aws-associateaccesspolicy/)`.
- [PasswordRecoveryRequested](src/content/events/aws-passwordrecoveryrequested.md) → linked `[PasswordRecoveryCompleted](/events/aws-passwordrecoverycompleted/)`.
- [PutBucketPublicAccessBlock](src/content/events/aws-putbucketpublicaccessblock.md) → linked `[PutAccountPublicAccessBlock](/events/aws-putaccountpublicaccessblock/)`.

### Additional Lab-Capture Verification Items (from New Tier-1 Events)

- **HIGH:** `AssumeRoot` (`sts.amazonaws.com` — confirm exact `requestParameters.taskPolicyArn` structure and `responseElements.credentials` fields), `PasswordRecoveryCompleted` (`signin.amazonaws.com` — confirm `responseElements` and `additionalEventData` schema), `ModifyInstanceMetadataOptions` (`ec2.amazonaws.com` — confirm EC2 Query-style wrapper vs. flat keys).
- **MEDIUM:** `PutAccountPublicAccessBlock` (`s3.amazonaws.com` vs. `s3control.amazonaws.com` `eventSource` and `PublicAccessBlockConfiguration` XML wrapper), `EnableMFADevice` (`authenticationCode1`/`2` omission vs. `HIDDEN_DUE_TO_SECURITY_REASONS`), `ExecuteCommand` (`responseElements.session` redaction of `tokenValue`), `AssociateAccessPolicy` (EKS timestamp/ARN format), `CreateAccountAssignment` / `PutInlinePolicyToPermissionSet` / `AttachManagedPolicyToPermissionSet` (`sso.amazonaws.com` `requestParameters` casing and async `accountAssignmentCreationStatus`).

### Validation & Updated AWS Coverage Snapshot

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **441 static pages built** (Pagefind indexed 438 pages / 10,200 words). Note: `npm run build` validates content collection schemas, Astro builds, and route generation, but is **not** a full standalone TypeScript check.
- Ran `validate_aws_audit.mjs --html` across **all 174 AWS events** (144 Pass-2 audited + 30 new Tier-1 events) — **0 errors, 0 warnings** (including all generated HTML pages, 5-tab Quick Hunt bars, MITRE ATT&CK v19.1 mappings, AWS ID realism, and internal `/events/` cross-links).
- Updated AWS coverage: **174 AWS events** (total catalog: **292 events** — 174 AWS, 39 GCP, 79 Azure) spanning **30 AWS services** (+4 new: AWS Backup, Amazon ECS, IAM Identity Center, Security Hub) and **46 unique ATT&CK v19.1 techniques** (+9 new), with **all 12 tactics covered** (Discovery: 0 → 5; Credential Access: 3 → 8; Execution: 8 → 12; Persistence: 47 → 57; Privilege Escalation: 46 → 56; Defense Impairment: 49 → 55; Impact: 21 → 25; Collection: 11 → 13; Stealth: 9 → 10; Initial Access: 8 → 9; Lateral Movement: 8 → 9; Exfiltration: 9).

---

## 2026-11-28 — Full Audit Pass 2: GCP Batch 1 (1–10 of 39)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch (awaiting user alignment check before GCP Batches 2–4).
- **Review level:** Full forensic audit against Google Cloud primary API / Cloud Audit Logging documentation and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no live GCP lab captures were run.

### Systemic GCP Issues Identified & Fixed in Batch 1

1. **Operation ID Epoch Drift (7 of 10 events):** Every GCE and Cloud SQL long-running `operation-<epoch>-...` ID had an AI-fabricated timestamp 40–100 minutes off from `timestamp` / `insertTime`. Recomputed mathematically exact epoch milliseconds/seconds matching each record's `insertTime` / `timestamp`.
2. **Generic Copy-Pasted Key Fields Tables (10 of 10 events):** Replaced generic multi-field boilerplate cells (e.g., `` `protoPayload.request, response, metadata, serviceData` ``) with event-specific, separately backticked field paths so the interactive Log Inspector's click-to-spotlight jumps directly to high-signal detection fields.
3. **Stale/Leaked Client Strings & Missing Protobuf `@type` Headers:** Replaced leaked AWS EC2 kernel strings (`Linux 5.15.0-1052-aws`), stale `gcloud/465.0.0`, and `"synthetic-client/1.0"` with modern `gcloud/505.0.0` / `bq/2.1.11` and Debian cloud kernel strings; added missing `protoPayload.request.@type` headers on `compute.disks.setIamPolicy` and `compute.firewalls.patch`; aligned Cloud SQL `v1beta4` URLs with `v1beta4` `@type` fields.
4. **Operational Blind Spots & Log Visibility:** Documented `_Required` (Admin Activity) vs. `_Default` + `roles/logging.privateLogViewer` (Data Access) requirements, highlighting that BigQuery is the sole GCP service with Data Access enabled by default while Cloud SQL `DATA_READ` (`cloudsql.instances.export`) is disabled by default.

### Scope and Substantive Changes

| Event | Substantive corrections |
| --- | --- |
| [add-iam-policy-binding](src/content/events/gcp-add-iam-policy-binding.md) | Retained `privilege-escalation`, `persistence` + `T1098.003` (aligned with `gcp-sa-key-to-log-wipe` Attack Path); clarified `gcloud` CLI command vs. Resource Manager `SetIamPolicy` audit method; replaced generic Key Fields with `serviceData.policyDelta.bindingDeltas` & policy fields; modernized `gcloud` UA; cross-linked IAM/disk/GCS policy events; descriptive Sources titles. |
| [bigquery.jobs.insert](src/content/events/gcp-bigquery-jobs-insert.md) | Retained `collection`, `exfiltration` + `T1213.006`, `T1537`; replaced `"synthetic-client/1.0"` UA with `gcloud/505.0.0 bq/2.1.11`; noted BigQuery default-on Data Access + `roles/logging.privateLogViewer` requirement and legacy `jobservice.insert` format; replaced Key Fields with `BigQueryAuditMetadata` `jobInsertion` paths; cross-linked `GenerateAccessToken`. |
| [cloudsql.instances.export](src/content/events/gcp-cloudsql-instances-export.md) | Confirmed `DATA_READ` Data Access classification (disabled by default) and `roles/logging.privateLogViewer` requirement; fixed `v1beta4` vs. `v1` URL mismatch on `targetLink`/`selfLink`; fixed operation ID timestamp (+6,000s off → exact); modernized `gcloud` UA; replaced Key Fields with `exportContext.uri`/`databases`/`fileType`; cross-linked `GenerateAccessToken` & `storage.setIamPermissions`. |
| [compute.disks.setIamPolicy](src/content/events/gcp-compute-disks-setiampolicy.md) | Retained `persistence`, `privilege-escalation` + `T1098.003`; added missing `request.@type` (`type.googleapis.com/compute.disks.setIamPolicy`); modernized `gcloud` UA; replaced Key Fields with disk policy/delta paths; cross-linked `add-iam-policy-binding`; flagged `zoneSetPolicyRequest` vs. `policy` wrapper for lab capture. |
| [compute.firewalls.delete](src/content/events/gcp-compute-firewalls-delete.md) | Retained `defense-impairment` + `T1686.001`; fixed operation ID epoch (+2,400s off → exact); modernized `gcloud` UA; replaced generic Key Fields with firewall-delete & LRO correlation fields; cross-linked `compute.firewalls.patch` & `compute.instances.addAccessConfig`. |
| [compute.firewalls.patch](src/content/events/gcp-compute-firewalls-patch.md) | Retained `defense-impairment` + `T1686.001`; added missing `request.@type` and restored native GCE Audit Log protobuf pluralized `alloweds` field (documenting `alloweds` vs. REST `allowed` and flagging HIGH for lab capture); fixed operation ID epoch (+3,600s off → exact); modernized `gcloud` UA; event-specific Key Fields & cross-links. |
| [compute.instances.addAccessConfig](src/content/events/gcp-compute-instances-addaccessconfig.md) | **Restored ATT&CK v19.1 mapping** from empty `tactics: []`/`techniques: []` → **`defense-impairment`** + **`T1578.005`** (Modify Cloud Compute Configurations) while keeping the caveat that external IP attachment alone does not prove `T1133` remote authentication; fixed operation ID epoch (+3,600s off → exact); modernized `gcloud` UA; event-specific Key Fields & firewall cross-links. |
| [compute.instances.setMetadata](src/content/events/gcp-compute-instances-setmetadata.md) | Added `privilege-escalation` alongside `persistence` + `T1098.004` (MITRE v19.1 & AWS SSH-key parity; GCE metadata `ssh-keys` grants `google-sudoers` on standard images); documented GCE raw metadata value redaction and `GceInstanceAuditMetadata.instanceMetadataDelta`; fixed operation ID epoch (+2,400s off → exact); modernized `gcloud` UA; cross-linked project metadata & OS Login. |
| [compute.instances.setServiceAccount](src/content/events/gcp-compute-instances-setserviceaccount.md) | Upgraded generic `T1098` (`privilege-escalation` only) → **`persistence`, `privilege-escalation`** + **`T1098.003`, `T1548`** (cross-cloud parity with AWS `AssociateIamInstanceProfile` + `PassRole` via `iam.serviceAccounts.actAs`); replaced AWS-style `i-sandbox-decoy-001` with `niffler-sandbox-vm-01`; fixed operation ID epoch (+3,600s off → exact); modernized `gcloud` UA; event-specific Key Fields & `actAs` cross-link. |
| [compute.projects.setCommonInstanceMetadata](src/content/events/gcp-compute-projects-setcommoninstancemetadata.md) | Added `privilege-escalation` alongside `persistence` + `T1098.004`; corrected `response.operationType` from `"setMetadata"` → `"setCommonInstanceMetadata"`; fixed operation ID epoch (+3,600s off → exact); modernized `gcloud` UA; event-specific Key Fields & instance-metadata / OS Login cross-links; flagged `GceProjectAuditMetadata` delta fields HIGH for lab capture. |

### GCP Batch 1 Lab-Capture Candidates

- **HIGH:** `compute.firewalls.patch` (confirm protobuf `alloweds`/`denieds` vs. REST `allowed`/`denied` in `protoPayload.request`), `compute.projects.setCommonInstanceMetadata` (confirm `GceProjectAuditMetadata` vs. `projectMetadataDelta`/`commonInstanceMetadataDelta` and `operationType`), `cloudsql.instances.export` (confirm `v1beta4` vs. `v1` `SqlInstancesExportRequest` wrappers and `operation` completion shape).
- **MEDIUM:** `compute.disks.setIamPolicy` (`zoneSetPolicyRequest` vs. `policy` and `serviceData.policyDelta`), `compute.instances.setMetadata` (`GceInstanceAuditMetadata.instanceMetadataDelta` key names), `compute.instances.addAccessConfig` (`networkInterface`/`accessConfig` wrapper), `compute.instances.setServiceAccount` (`authorizationInfo` `actAs` resource formatting), `bigquery.jobs.insert` (`BigQueryAuditMetadata` field presence).

### Validation Performed

- Built site with `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **442 static pages built** (Pagefind indexed 439 pages / 10,317 words; new `/tags/t1578-005/` route generated). Note: `npm run build` validates content collection schemas and static generation, not a standalone TypeScript check.
- Validated all 10 GCP Batch 1 files + rendered HTML via `validate_gcp_audit.mjs --html` — **0 errors** (MITRE ATT&CK v19.1 alignment, JSON validity, exact operation-ID timestamps, chronological ordering, Key Fields click-to-spotlight hygiene, internal links, unique Sources URLs, 5-tab Quick Hunt bars, and Pass-2 `reviewNote`).
- Progress: **GCP 10 / 39 audited** (AWS 174 / 174 done; Azure 0 / 79 pending).

---

## 2026-11-28 — Full Audit Pass 2: GCP Batch 2 (11–20 of 39)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits during `/goal` GCP sweep.
- **Review level:** Full forensic audit against Google Cloud primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no live lab captures performed.

### Scope and Substantive Changes

| Event | Substantive corrections |
| --- | --- |
| [CreateRole](src/content/events/gcp-createrole.md) | **Restored ATT&CK v19.1 mapping** from empty `tactics: []`/`techniques: []` → **`persistence`, `privilege-escalation`** + **`T1098.003`** (parity with AWS `CreatePolicy`; preserved caveat that role creation alone grants zero access until bound); replaced generic Key Fields with `includedPermissions` & scope paths; modernized `gcloud` UA; cross-linked `iam.roles.update` & `add-iam-policy-binding`. |
| [EnableServiceAccount](src/content/events/gcp-enableserviceaccount.md) | Retained `persistence`, `privilege-escalation` + `T1098`; replaced generic Key Fields with `email_id`/`unique_id` paths; modernized `gcloud` UA; cross-linked key-creation and impersonation follow-ups. |
| [generateAccessToken](src/content/events/gcp-generateaccesstoken.md) | Retained `privilege-escalation` + `T1548.005`; highlighted critical **`DATA_READ` Data Access** blind spot (disabled by default on `iamcredentials.googleapis.com`, requires `roles/logging.privateLogViewer`); replaced generic Key Fields with `request.name`/`scope`/`lifetime`/`expireTime`; modernized `gcloud` UA; cross-linked `SetIAMPolicy`, `implicitDelegation`, `signJwt`, and `bigquery.jobs.insert`. |
| [google.cloud.securitycenter.v1.SecurityCenter.SetMute](src/content/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute.md) | Confirmed **`DATA_WRITE` Data Access** classification (disabled by default on `securitycenter.googleapis.com`); noted SCC v2 method variant; replaced generic Key Fields with `request.mute`, `response.category`/`severity`/`state`; modernized `gcloud` UA; cross-linked `securitycenter.settings.update`. |
| [google.iam.admin.v1.CreateServiceAccountKey](src/content/events/gcp-google-iam-admin-v1-createserviceaccountkey.md) | Retained `persistence`, `privilege-escalation` + `T1098.001` (aligned with `gcp-sa-key-to-log-wipe`); **fixed 32-char Key ID → spec-valid 40-char lowercase hex Key ID** (`a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4`); noted May 2024 default org-policy constraint `constraints/iam.disableServiceAccountKeyCreation`; event-specific Key Fields & `serviceAccountKeyName` pivot. |
| [google.iam.admin.v1.DeleteServiceAccount](src/content/events/gcp-google-iam-admin-v1-deleteserviceaccount.md) | Retained `impact` + `T1531`; replaced generic Key Fields with `email_id`/`unique_id` (required for 30-day `UndeleteServiceAccount`); modernized `gcloud` UA; cross-linked destructive events. |
| [google.iam.admin.v1.DeleteServiceAccountKey](src/content/events/gcp-google-iam-admin-v1-deleteserviceaccountkey.md) | Added `impact` + `T1531` alongside contextual `stealth` + `T1070` (covers both attacker cleanup and workload disruption); **fixed 32-char Key ID → 40-hex Key ID** matching `CreateServiceAccountKey`; event-specific Key Fields & cross-links. |
| [google.iam.admin.v1.SetIAMPolicy](src/content/events/gcp-google-iam-admin-v1-setiampolicy-or-setiampolicy.md) | Retained `persistence`, `privilege-escalation` + `T1098.003`; clarified service-account trust policy vs. project Resource Manager policy; event-specific `bindingDeltas` & `email_id` Key Fields; modernized `gcloud` UA; cross-linked impersonation & key events. |
| [google.iam.admin.v1.UploadServiceAccountKey](src/content/events/gcp-google-iam-admin-v1-uploadserviceaccountkey.md) | Added `privilege-escalation` alongside `persistence` + `T1098.001`; **fixed 29-char Key ID → spec-valid 40-hex Key ID** (`b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5`); noted May 2024 default `constraints/iam.disableServiceAccountKeyUpload` and flagged `request.publicKeyData` inclusion/redaction for lab capture; event-specific Key Fields. |
| [google.logging.v2.ConfigServiceV2.UpdateExclusion](src/content/events/gcp-google-logging-v2-configservicev2-updateexclusion.md) | Retained `defense-impairment` + `T1685.002`; replaced generic Key Fields with `exclusion.filter`/`updateMask`/`disabled`; modernized `gcloud` UA; cross-linked `CreateExclusion`, `UpdateSink`, `DeleteSink`, and `DeleteLog`. |

### Validation Performed

- Validated all 10 Batch 2 files with `validate_gcp_audit.mjs` — **0 errors**.
- Progress: **GCP 20 / 39 audited**.

---

## 2026-11-28 — Full Audit Pass 2: GCP Batch 3 (21–30 of 39)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits during `/goal` GCP sweep.
- **Review level:** Full forensic audit against Google Cloud primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no live lab captures performed.

### Scope and Substantive Changes

| Event | Substantive corrections |
| --- | --- |
| [google.logging.v2.LoggingServiceV2.DeleteLog](src/content/events/gcp-google-logging-v2-loggingservicev2-deletelog.md) | Retained `defense-impairment` + `T1685.002` (aligned with `gcp-sa-key-to-log-wipe`); replaced generic Key Fields with `protoPayload.request.logName` (`%2Fdata_access`) & `_Required` preservation guidance; modernized `gcloud` UA; cross-linked Logging exclusion/sink tampering events. |
| [google.ssh-serialport.v1.connect](src/content/events/gcp-google-ssh-serialport-v1-connect.md) | Added **`T1021.008`** (Direct Cloud VM Connections) alongside `T1021.004` (`lateral-movement`, cross-cloud parity with AWS serial console); documented VPC firewall bypass via `ssh-serialport.googleapis.com:9600`; replaced generic Key Fields with `request.username`, `operation.id` (`connect`/`disconnect`), and `status.message`; flagged exact `logName` stream (`activity` vs. `system_event`) HIGH for lab capture. |
| [iam.roles.update](src/content/events/gcp-iam-roles-update.md) | Upgraded generic `T1098` → **`T1098.003`** (Additional Cloud Roles, parity with `CreateRole` & AWS `CreatePolicyVersion`); noted silent permission expansion for all principals bound to the custom role without any `SetIamPolicy` log; event-specific `includedPermissions`/`updateMask` Key Fields & modernized `gcloud` UA. |
| [iam.serviceAccounts.implicitDelegation](src/content/events/gcp-iam-serviceaccountkeys-implicitdelegation.md) | Retained `privilege-escalation` + `T1548.005`; replaced `"synthetic-client/1.0"` UA with `google-api-python-client/2.154.0 (gzip)`; highlighted disabled-by-default `DATA_READ` blind spot on `iamcredentials.googleapis.com`; event-specific `request.delegates`/`request.name` Key Fields & cross-links. |
| [iam.serviceAccounts.actAs](src/content/events/gcp-iam-serviceaccounts-actas.md) | Verified standalone `iam.googleapis.com` Admin Activity `CanActAsServiceAccountRequest` emission **and** explained secondary visibility inside `authorizationInfo` on workload APIs (like `compute.instances.setServiceAccount`); retained `privilege-escalation` + `T1548.005`; event-specific Key Fields & modernized `gcloud` UA; flagged `CanActAsServiceAccountRequest` schema MEDIUM for lab capture. |
| [iam.serviceAccounts.signJwt](src/content/events/gcp-iam-serviceaccounts-signjwt.md) | Retained `privilege-escalation` + `T1548.005`; **fixed 32-char `response.keyId` → spec-valid 40-hex Key ID** (`c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6`); highlighted disabled-by-default `DATA_READ` blind spot and Workspace Domain-Wide Delegation `sub`-claim abuse; flagged `request.payload` disclosure/redaction HIGH for lab capture; event-specific Key Fields & modernized `gcloud` UA. |
| [logging.projects.exclusions.create](src/content/events/gcp-logging-projects-exclusions-create.md) | Retained `defense-impairment` + `T1685.002`; event-specific `exclusion.filter`/`disabled` Key Fields; modernized `gcloud` UA; cross-linked full Cloud Logging defense-impairment family. |
| [logging.sinks.delete](src/content/events/gcp-logging-sinks-delete.md) | Retained `defense-impairment` + `T1685.002`; event-specific `request.sinkName` Key Fields; documented project-vs.-organization aggregated sink resilience; modernized `gcloud` UA & cross-links. |
| [logging.sinks.update](src/content/events/gcp-logging-sinks-update.md) | Retained `defense-impairment` + `T1685.002`; event-specific `sink.filter`/`destination`/`disabled`/`updateMask`/`writerIdentity` Key Fields; modernized `gcloud` UA & cross-links. |
| [secretmanager.secrets.delete](src/content/events/gcp-secretmanager-secrets-delete.md) | Retained `impact` + `T1485`; clarified `versionDestroyTtl` protects `DestroySecretVersion` but not whole-secret `DeleteSecret`; event-specific `request.name`/`etag` Key Fields; modernized `gcloud` UA; cross-linked `AccessSecretVersion` & `DestroySecretVersion`. |

### Validation Performed

- Validated all 10 Batch 3 files with `validate_gcp_audit.mjs` — **0 errors**.
- Progress: **GCP 30 / 39 audited**.

---

## 2026-11-28 — Full Audit Pass 2: GCP Batch 4 (31–39 of 39)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; final GCP batch of `/goal` run.
- **Review level:** Full forensic audit against Google Cloud primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples; no live lab captures performed.

### Scope and Substantive Changes

| Event | Substantive corrections |
| --- | --- |
| [SecretManagerService.AccessSecretVersion](src/content/events/gcp-secretmanagerservice-accesssecretversion.md) | Retained `credential-access` + `T1555.006` (aligned with `gcp-sa-key-to-log-wipe`); highlighted disabled-by-default `DATA_READ` blind spot on `secretmanager.googleapis.com` and `roles/logging.privateLogViewer` requirement; replaced generic Key Fields with `serviceAccountDelegationInfo`, `request.name` (`latest`) vs. resolved `response.name`; modernized `gcloud` UA; cross-linked `DeleteSecret`, `DestroySecretVersion`, `GenerateAccessToken`. |
| [SecretManagerService.DestroySecretVersion](src/content/events/gcp-secretmanagerservice-destroysecretversion.md) | Retained `impact` + `T1485`; clarified `DESTROY_SCHEDULED` (`versionDestroyTtl`, recoverable via `EnableSecretVersion`) vs. immediate `DESTROYED`; replaced generic Key Fields with `request.name`, `response.state`, `response.destroyTime`, `request.etag`; modernized `gcloud` UA & cross-links. |
| [SecurityCenter.UpdateOrganizationSettings (deprecated)](src/content/events/gcp-securitycenter-settings-update.md) | Retained `defense-impairment` + `T1685`; replaced `"synthetic-client/1.0"` UA with `google-api-python-client/2.154.0 (gzip)`; replaced generic Key Fields with `enableAssetDiscovery`, `assetDiscoveryConfig`, `updateMask`; cross-linked `SecurityCenter.SetMute`. |
| [storage.buckets.delete](src/content/events/gcp-storage-buckets-delete.md) | Retained `impact` + `T1485`; clarified empty-bucket prerequisite and 7-day soft-delete bucket recovery; event-specific `bucket_name`/`location` Key Fields; modernized `gcloud` UA; cross-linked `storage.objects.delete`, `storage.setIamPermissions`, `logging.sinks.delete`. |
| [storage.hmacKeys.create](src/content/events/gcp-storage-hmackeys-create.md) | Added `privilege-escalation` alongside `persistence` + `T1098.001` (parity with SA key events); highlighted that GCS XML API HMAC keys are **not** blocked by `constraints/iam.disableServiceAccountKeyCreation` and survive IAM RSA key rotation; verified 61-char `GOOG*` SA access ID; event-specific `serviceAccountEmail`/`accessId`/`state` Key Fields; modernized `gcloud` UA. |
| [storage.objects.delete](src/content/events/gcp-storage-objects-delete.md) | Retained `impact` + `T1485`; highlighted disabled-by-default `DATA_WRITE` blind spot on `storage.googleapis.com`; event-specific `resourceName`/`bucket_name` Key Fields; modernized `gcloud` UA; cross-linked `storage.buckets.delete` & `storage.hmacKeys.create`. |
| [storage.setIamPermissions](src/content/events/gcp-storage-setiampermissions.md) | Retained `persistence`, `privilege-escalation` + `T1098.003`; documented GCS `methodName: storage.setIamPermissions` vs. REST `buckets.setIamPolicy`, `serviceData.policyDelta.bindingDeltas` (or `protoPayload.policyDelta`), Public Access Prevention, and the critical caveat that anonymous reads by `allUsers` are **not** logged in Cloud Audit Logs; event-specific Key Fields & modernized `gcloud` UA. |
| [users.importSshPublicKey](src/content/events/gcp-users-importsshpublickey.md) | Added `privilege-escalation` alongside `persistence` + `T1098.004`; **removed non-audit conceptual JSON block** so the event page renders the honest **`No native audit log emitted`** blind-spot panel (matching Google's `compute/docs/oslogin/view-audit-logs` listing `ImportSshPublicKey` as unlogged); added 4 clean compensating-evidence Key Fields (`sshPublicKeys/{fingerprint}`, `expirationTimeUsec`, `loginProfile`, `sshd`) and cross-links. |
| [users.sshPublicKeys.patch](src/content/events/gcp-users-sshpublickeys-patch.md) | Added `privilege-escalation` alongside `persistence` + `T1098.004`; kept no-JSON (`No native audit log emitted`) for documented unlogged `UpdateSshPublicKey`; upgraded Key Fields to 4 clean compensating-evidence rows (`sshPublicKeys/{fingerprint}`, `expirationTimeUsec`, `updateMask`, `sshd`) and cross-links. |

### Final GCP Validation Performed

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **442 static pages built** (Pagefind indexed 439 pages / 10,530 words; `dist/layers/gcp.json` exports 18 ATT&CK v19.1 techniques; `gcp-users-importsshpublickey` renders `No native audit log emitted`). Note: `npm run build` validates content collection schemas and static generation, not a standalone TypeScript check.
- Ran `validate_gcp_audit.mjs --html` across **all 39 GCP events** — **0 errors** (MITRE ATT&CK v19.1 alignment, JSON validity, exact operation-ID timestamps, chronological ordering, Key Fields click-to-spotlight hygiene, internal `/events/` links, unique Sources URLs, 5-tab Quick Hunt bars on all 37 logged events, and rendered Pass-2 `reviewNote`).
- Re-ran `validate_aws_audit.mjs --html` across **all 174 AWS events** — **0 errors** (zero regressions).
- Progress: **GCP 39 / 39 audited (100% complete)**; AWS 174 / 174 done; Azure 0 / 79 pending next phase.

---

## 2026-11-28 — GCP Full Audit Pass 2 Summary, Master Lab-Capture List, and Gap-Analysis Report

### 1. Executive Summary of Systemic Fixes Across All 39 GCP Events

1. **Operation ID Timestamp Math (7 GCE & Cloud SQL events):** Fixed AI-fabricated Unix epoch timestamps inside `operation-<epoch>-...` IDs that drifted 40–100 minutes from `timestamp` / `insertTime`, bringing every long-running operation ID into exact millisecond alignment.
2. **Event-Specific Key Fields & Click-to-Spotlight Hygiene (all 39 events):** Replaced generic copy-pasted multi-field boilerplate tables (`protoPayload.request, response, metadata, serviceData`) with tailored, separately backticked Cloud Audit Log paths so click-to-spotlight highlights exact detection fields.
3. **Identifier, Protobuf & Client-String Realism:**
   - Replaced invalid 29–32-character service-account Key IDs (`CreateServiceAccountKey`, `DeleteServiceAccountKey`, `UploadServiceAccountKey`, `SignJwt`) with spec-valid **40-character lowercase hex** key IDs.
   - Replaced leaked AWS EC2 kernel strings (`Linux 5.15.0-1052-aws`), stale `gcloud/465.0.0`, and `"synthetic-client/1.0"` placeholders with modern `gcloud/505.0.0`, `bq/2.1.11`, and `google-api-python-client/2.154.0`.
   - Added missing `protoPayload.request.@type` headers (`compute.disks.setIamPolicy`, `compute.firewalls.patch`), restored native GCE protobuf pluralized `alloweds` on `compute.firewalls.patch`, aligned Cloud SQL `v1beta4` URLs, and fixed `operationType: setCommonInstanceMetadata`.
4. **GCP Cloud Audit Log Blind Spots Explicitly Documented:**
   - **Data Access disabled by default:** Flagged explicit opt-in + `roles/logging.privateLogViewer` requirements for `cloudsql.instances.export` (`DATA_READ`), `iamcredentials.googleapis.com` (`GenerateAccessToken`, `SignJwt`, `implicitDelegation` — `DATA_READ`), `secretmanager.googleapis.com` (`AccessSecretVersion` — `DATA_READ`), `securitycenter.googleapis.com` (`SetMute` — `DATA_WRITE`), and `storage.googleapis.com` (`storage.objects.delete` — `DATA_WRITE`), contrasting them with BigQuery (sole default-on Data Access service) and `_Required` Admin Activity logs.
   - **Native unlogged methods:** Replaced the fabricated conceptual JSON in `users.importSshPublicKey` with the honest `No native audit log emitted` blind-spot panel (matching `users.sshPublicKeys.patch` per Google's OS Login audit logging docs), and documented that anonymous `allUsers` GCS reads are unlogged by Cloud Audit Logs and GCS HMAC keys bypass `constraints/iam.disableServiceAccountKeyCreation`.
5. **MITRE ATT&CK Enterprise v19.1 Alignment:**
   - Restored ATT&CK mappings on both previously empty GCP entries: `compute.instances.addAccessConfig` → **`T1578.005`** (`defense-impairment`) and `CreateRole` → **`T1098.003`** (`persistence`, `privilege-escalation`).
   - Upgraded `compute.instances.setServiceAccount` (`T1098` → **`T1098.003` + `T1548`**), `iam.roles.update` (`T1098` → **`T1098.003`**), `google.ssh-serialport.v1.connect` (added **`T1021.008`** alongside `T1021.004`), `DeleteServiceAccountKey` (added `impact` / `T1531` alongside contextual `stealth` / `T1070`), and aligned `persistence` + `privilege-escalation` across SSH key (`T1098.004`) and service-account/HMAC key (`T1098.001`) events for AWS cross-cloud parity.

---

### 2. Master Prioritized Lab-Capture Verification List (GCP Batches 1–4)

All 37 logged GCP samples remain synthetic documentation-reviewed illustrations (and 2 OS Login pages document native audit blind spots). If you capture real Cloud Audit Log JSON from a sandbox GCP project, prioritize in this order:

#### Priority 1 — HIGH (Field naming, log stream, or redaction directly affects detection rules)
1. **`compute.firewalls.patch` (`compute.googleapis.com`)** — Confirm protobuf-pluralized `protoPayload.request.alloweds` / `denieds` vs. REST `allowed` / `denied` and `IPProtocol` casing in modern GCE Audit Logs.
2. **`google.ssh-serialport.v1.connect` (`ssh-serialport.googleapis.com`)** — Confirm exact `logName` stream (`activity` vs. `system_event` vs. `data_access`), `callerIp` port suffix, and `SerialConsoleSessionBegin` fields.
3. **`iam.serviceAccounts.signJwt` (`iamcredentials.googleapis.com`)** — Confirm whether `protoPayload.request.payload` (JWT claims including Workspace `sub`) is logged verbatim or redacted/omitted.
4. **`compute.projects.setCommonInstanceMetadata` (`compute.googleapis.com`)** — Confirm `GceProjectAuditMetadata` delta field naming (`commonInstanceMetadataDelta` vs. `projectMetadataDelta`) and `response.operationType`.
5. **`cloudsql.instances.export` (`cloudsql.googleapis.com`)** — Confirm `v1beta4` vs. `v1` `SqlInstancesExportRequest` wrappers and `operation.last: true` completion structure under `DATA_READ`.
6. **`users.importSshPublicKey` (`oslogin.googleapis.com`)** — Confirm empirically with `oslogin.googleapis.com` `DATA_WRITE` enabled whether Google still emits zero audit logs (matching current English docs) or emits a `DATA_WRITE` entry.

#### Priority 2 — MEDIUM (Payload wrappers, policy deltas, or optional metadata disclosure)
7. **`iam.serviceAccounts.actAs` (`iam.googleapis.com`)** — Confirm standalone `CanActAsServiceAccountRequest` `@type` path and fields vs. workload-call `authorizationInfo` entries.
8. **`compute.disks.setIamPolicy` (`compute.googleapis.com`)** — Confirm `zoneSetPolicyRequest` vs. `policy` request nesting and `serviceData.policyDelta` presence.
9. **`storage.setIamPermissions` (`storage.googleapis.com`)** — Confirm `protoPayload.serviceData.policyDelta` vs. `protoPayload.policyDelta` and optional `request`/`response` presence.
10. **`storage.hmacKeys.create` (`storage.googleapis.com`)** — Confirm whether `response.metadata` fields (`accessId`, `serviceAccountEmail`, `state`) appear verbatim or are trimmed.
11. **`google.iam.admin.v1.UploadServiceAccountKey` (`iam.googleapis.com`)** — Confirm whether `request.publicKeyData` is logged verbatim, truncated, or omitted.
12. **`iam.serviceAccounts.implicitDelegation` / `generateAccessToken` (`iamcredentials.googleapis.com`)** — Confirm exact multi-hop `authorizationInfo` array entries when `request.delegates` is populated.
13. **`google.cloud.securitycenter.v1.SecurityCenter.SetMute` (`securitycenter.googleapis.com`)** — Confirm v1 vs. v2 `SetMute` `DATA_WRITE` response `Finding` disclosure.
14. **`compute.instances.setMetadata`, `addAccessConfig`, `setServiceAccount` (`compute.googleapis.com`)** — Confirm `GceInstanceAuditMetadata.instanceMetadataDelta`, `networkInterface`/`accessConfig` wrapper, and `actAs` `authorizationInfo` resource paths.
15. **`bigquery.jobs.insert` (`bigquery.googleapis.com`)** — Confirm `BigQueryAuditMetadata.jobInsertion` fields and `serviceAccountDelegationInfo` nesting.

#### Priority 3 — LOW (Minor optional response/etag fields)
16. **`add-iam-policy-binding` (`SetIamPolicy`), `CreateRole`, `UpdateRole`, `EnableServiceAccount`, `DeleteServiceAccount`, `CreateServiceAccountKey`, `DeleteServiceAccountKey`, `SetIAMPolicy`, Cloud Logging (`DeleteLog`, `CreateExclusion`, `UpdateExclusion`, `DeleteSink`, `UpdateSink`), Secret Manager (`AccessSecretVersion`, `DestroySecretVersion`, `DeleteSecret`), GCS (`buckets.delete`, `objects.delete`), `compute.firewalls.delete`, `UpdateOrganizationSettings`** — Confirm minor optional field presence, `etag` encoding, and `resourceAttributes` population.

---

### 3. GCP Catalog Gap-Analysis Report (Recommended Cloud Audit Log Events to Add)

#### Current GCP Coverage Snapshot (39 events across 10 services, 18 ATT&CK v19.1 techniques)
- **Covered tactics:** Privilege Escalation (19), Persistence (15), Defense Impairment (10), Impact (6), Collection (2), Exfiltration (2), Stealth (1), Lateral Movement (1), Credential Access (1).
- **Completely empty tactics (0 events today):** **Discovery (0)**, **Execution (0)**, **Initial Access (0)**.
- **Severely under-covered tactics (1–2 events):** **Credential Access (1)**, **Lateral Movement (1)**, **Stealth (1)**, **Collection (2)**, **Exfiltration (2)**.
- **Major GCP service blind spots (0 events today):** **Google Kubernetes Engine (GKE)**, **Cloud Functions**, **Cloud Run**, **Cloud Build**, **Cloud KMS**, **Organization Policy (`orgpolicy`)**, **Workload Identity Federation / STS**, **VPC Service Controls (`accesscontextmanager`)**, **Identity-Aware Proxy (IAP)**, **Cloud Asset Inventory**, **Cloud Scheduler**, **Artifact Registry**, **Vertex AI**, and **Google Workspace / Cloud Identity**.

#### Tier 1 — Critical Gaps (30 Highest-Value GCP Detection & Cross-Cloud Parity Events)

| Proposed Event (`serviceName` / `methodName`) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- |
| **`SearchAllResources` / `SearchAllIamPolicies`** (`cloudasset.googleapis.com`) | `discovery` (`T1580`, `T1087.004`, `T1069.003`) | Single-call org/project asset and IAM recon dump — GCP's direct equivalent of AWS `GetAccountAuthorizationDetails`; anchors our empty GCP Discovery column. |
| **`ListServiceAccounts`** (`iam.googleapis.com` / `google.iam.admin.v1.ListServiceAccounts`) | `discovery` (`T1087.004`) | Core IAM identity enumeration (`ADMIN_READ`) preceding key creation or impersonation attacks. |
| **`ListSecrets`** (`secretmanager.googleapis.com` / `SecretManagerService.ListSecrets`) | `discovery` (`T1526`) | Direct reconnaissance precursor before `AccessSecretVersion` harvesting bursts (parity with AWS `ListSecrets`). |
| **`storage.buckets.list`** (`storage.googleapis.com`) | `discovery` (`T1580`) | Account/project Cloud Storage bucket enumeration (parity with AWS `ListBuckets`). |
| **`compute.instances.list`** (`compute.googleapis.com` / `v1.compute.instances.list`) | `discovery` (`T1580`) | Compute VM infrastructure discovery (parity with AWS `DescribeInstances`). |
| **`CreateWorkloadIdentityPoolProvider`** (`iam.googleapis.com`) | `initial-access`, `persistence`, `defense-impairment` (`T1484.002`, `T1556`) | Establishing external OIDC/AWS/GitHub federation trust into GCP (parity with AWS `CreateOpenIDConnectProvider`); anchors our empty GCP Initial Access column. |
| **`ExchangeToken`** (`sts.googleapis.com` / `google.identity.sts.v1.SecurityTokenService.ExchangeToken`) | `initial-access`, `privilege-escalation`, `stealth` (`T1078.004`, `T1550.001`) | Workload Identity Federation external token exchange into GCP federated credentials (parity with AWS `AssumeRoleWithWebIdentity`). |
| **`CreateServiceAccount`** (`iam.googleapis.com` / `google.iam.admin.v1.CreateServiceAccount`) | `persistence` (`T1136.003`) | Creating a new backdoor service account identity (parity with AWS `CreateUser` / `CreateRole`). |
| **`GenerateIdToken`** (`iamcredentials.googleapis.com` / `GenerateIdToken`) | `credential-access`, `privilege-escalation` (`T1548.005`, `T1528`) | Mints OIDC ID tokens for authenticating to IAP-protected apps, Cloud Run, and Cloud Functions without an OAuth access token. |
| **`CreateFunction`** (`cloudfunctions.googleapis.com` / `v2.FunctionService.CreateFunction`) | `execution`, `privilege-escalation`, `persistence` (`T1648`, `T1548`, `T1546`) | Deploying serverless code with an attached privileged service account (`actAs` escalation) or public HTTP trigger — anchors our empty GCP Execution column (parity with AWS `CreateFunction20150331`). |
| **`UpdateFunction`** (`cloudfunctions.googleapis.com` / `v2.FunctionService.UpdateFunction`) | `persistence`, `execution` (`T1546`, `T1648`) | Backdooring an existing Cloud Function's code or runtime service account (parity with AWS `UpdateFunctionCode20150331v2`). |
| **`CreateService`** (`run.googleapis.com` / `google.cloud.run.v2.Services.CreateService`) | `execution`, `privilege-escalation`, `persistence` (`T1610`, `T1548`) | Deploying a container on Cloud Run with an attached privileged service account (`actAs`) or public unauthenticated ingress (`allUsers`). |
| **`CreateBuild`** (`cloudbuild.googleapis.com` / `CloudBuild.CreateBuild`) | `execution`, `privilege-escalation` (`T1648`, `T1548`) | Executing arbitrary build steps as the heavily privileged Cloud Build service account (parity with AWS `codebuild:StartBuild`). |
| **`compute.instances.insert`** (`compute.googleapis.com` / `v1.compute.instances.insert`) | `defense-impairment`, `impact`, `privilege-escalation` (`T1578.002`, `T1496.001`, `T1548`) | Launching new GCE VMs for cryptojacking, rogue jump boxes, or `actAs` + `startup-script` privilege escalation (parity with AWS `RunInstances`). |
| **`io.k8s.core.v1.pods.exec.create`** (`k8s.io` / GKE Audit) | `execution`, `lateral-movement` (`T1609`) | Interactive `kubectl exec` shell into running GKE pods (first GKE event; parity with AWS `ecs:ExecuteCommand`). |
| **`io.k8s.authorization.rbac.v1.clusterrolebindings.create`** (`k8s.io` / GKE Audit) | `persistence`, `privilege-escalation` (`T1098.006`) | Binding `cluster-admin` or privileged RBAC roles inside GKE clusters (parity with AWS `eks:AssociateAccessPolicy`). |
| **`UpdateCluster`** (`container.googleapis.com` / `ClusterManager.UpdateCluster`) | `defense-impairment` (`T1685.002`, `T1686.001`) | Opening GKE master authorized networks, disabling Shielded Nodes, or impairing GKE audit logging. |
| **`AuthorizeUser` / IAP Tunneling** (`iap.googleapis.com` / `iap.tunnelInstances.accessViaIAP`) | `lateral-movement` (`T1021.008`) | Identity-Aware Proxy TCP/SSH/RDP tunneling straight into private-subnet VMs without public IPs (parity with AWS `ssm:StartSession`). |
| **`storage.objects.get`** (`storage.googleapis.com`) | `collection` (`T1530`) | Cloud Storage object reads (`DATA_READ`) — foundational cloud exfiltration signal (parity with AWS `s3:GetObject`). |
| **`compute.snapshots.insert` / `disks.createSnapshot`** (`compute.googleapis.com`) | `collection`, `defense-impairment` (`T1530`, `T1578.001`) | Snapshotting persistent disks for offline extraction or cross-project theft (parity with AWS `ec2:CreateSnapshot`). |
| **`compute.snapshots.setIamPolicy`** (`compute.googleapis.com`) | `exfiltration`, `persistence` (`T1537`, `T1098.003`) | Sharing a persistent disk snapshot with an external GCP project/principal (parity with AWS `ModifySnapshotAttribute`). |
| **`UpdatePolicy` (Org Policy)** (`orgpolicy.googleapis.com` / `OrgPolicy.UpdatePolicy`) | `defense-impairment` (`T1685`) | Weakening Organization Policy guardrails (`disableServiceAccountKeyCreation`, `vmExternalIpAccess`, `allowedPolicyMemberDomains`, `requireOsLogin`) — GCP equivalent of AWS `organizations:UpdatePolicy`. |
| **`DeletePolicy` (Org Policy)** (`orgpolicy.googleapis.com` / `OrgPolicy.DeletePolicy`) | `defense-impairment` (`T1685`) | Deleting an Organization Policy guardrail outright (parity with AWS `organizations:DetachPolicy`). |
| **`UpdateServicePerimeter`** (`accesscontextmanager.googleapis.com`) | `defense-impairment` (`T1685`, `T1686.001`) | Weakening VPC Service Controls perimeters or adding attacker-controlled egress rules/projects to enable data exfiltration. |
| **`compute.firewalls.insert`** (`compute.googleapis.com` / `v1.compute.firewalls.insert`) | `defense-impairment` (`T1686.001`) | Creating brand-new permissive VPC ingress/egress firewall rules (companion to `patch` and `delete`). |
| **`SetIamPolicy` (`auditConfigs` tampering)** (`cloudresourcemanager.googleapis.com`) | `defense-impairment` (`T1685.002`) | Disabling Data Access audit logging (`DATA_READ`/`DATA_WRITE`) or adding `exemptedMembers` inside project/org IAM `auditConfigs` — silent blind-spot creation! |
| **`CreateMuteConfig`** (`securitycenter.googleapis.com`) | `defense-impairment` (`T1685`) | Creating persistent automatic SCC mute rules that silently suppress future findings matching an attacker's filter (modern companion to `SetMute`). |
| **`DestroyCryptoKeyVersion`** (`cloudkms.googleapis.com` / `KeyManagementService.DestroyCryptoKeyVersion`) | `impact` (`T1485`, `T1490`) | Scheduling cryptographic key destruction (`CMEK` crypto-shredding — parity with AWS `kms:ScheduleKeyDeletion`). |
| **`compute.instances.delete`** (`compute.googleapis.com` / `v1.compute.instances.delete`) | `defense-impairment`, `impact` (`T1578.003`, `T1485`) | Deleting rogue/compromised VMs for anti-forensics or destructive impact (parity with AWS `TerminateInstances`). |
| **`compute.snapshots.delete`** (`compute.googleapis.com` / `v1.compute.snapshots.delete`) | `impact` (`T1485`, `T1490`) | Destroying disk backup snapshots during ransomware recovery inhibition (parity with AWS `DeleteSnapshot`). |

#### Tier 2 — High-Value Gaps (Persistence, CI/CD, KMS, Databases & Workspace Identity)

| Proposed Event (`serviceName` / `methodName`) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- |
| **`CloudScheduler.CreateJob`** (`cloudscheduler.googleapis.com`) | `persistence`, `execution` (`T1053`) | Scheduled HTTP/Pub/Sub triggers executing payloads as a service account (parity with AWS `events:PutRule`). |
| **`ArtifactRegistry` image push (`Docker-PutManifest` / `UploadArtifact`)** (`artifactregistry.googleapis.com`) | `persistence`, `initial-access` (`T1525`) | Implanting malicious container images consumed by GKE/Cloud Run (parity with AWS `ecr:PutImage`). |
| **`KeyManagementService.SetIamPolicy`** (`cloudkms.googleapis.com`) | `persistence`, `privilege-escalation` (`T1098.003`) | Granting `roles/cloudkms.cryptoKeyDecrypter` to an external identity for cross-project CMEK decryption (parity with AWS `kms:PutKeyPolicy`). |
| **`cloudsql.backupRuns.delete` & `cloudsql.instances.delete`** (`cloudsql.googleapis.com`) | `impact` (`T1490`, `T1485`) | Destroying Cloud SQL backups or production database instances (parity with AWS `DeleteDBInstance`). |
| **`cloudsql.instances.update`** (`cloudsql.googleapis.com`) | `defense-impairment` (`T1686.001`) | Adding `0.0.0.0/0` to Cloud SQL `authorizedNetworks` or disabling SSL (`requireSsl: false`) (parity with AWS `ModifyDBInstance`). |
| **`bigquery.tables.setIamPolicy` / `datasets.patch`** (`bigquery.googleapis.com`) | `persistence`, `exfiltration` (`T1098.003`, `T1537`) | Sharing BigQuery datasets/tables directly with external Google accounts or `allUsers`. |
| **`SignBlob`** (`iamcredentials.googleapis.com`) | `credential-access`, `privilege-escalation` (`T1548.005`) | Signing arbitrary bytes (including GCS V4 signed URLs for unauthenticated object exfiltration!). |
| **`Google Workspace / Cloud Identity Login & Admin Audit`** (`login.googleapis.com` / `admin.googleapis.com`) | `initial-access`, `persistence`, `defense-impairment` (`T1078.004`, `T1098.005`, `T1556`) | Human identity sign-ins, Super Admin role grants, 2SV disablement, and Domain-Wide Delegation OAuth client authorization (the identity front door for every GCP estate!). |
| **`DisableService` / `EnableService`** (`serviceusage.googleapis.com`) | `defense-impairment` (`T1685`) | Enabling attacker-needed APIs (`cloudfunctions`, `cloudbuild`) or disabling security APIs (`securitycenter`, `accesscontextmanager`). |

#### Tier 3 — Emerging & Specialized Gaps

- **Vertex AI / Generative AI Abuse:** `aiplatform.googleapis.com` (`NotebookService.CreateInstance`, `EndpointService.DeployModel`, `JobService.CreateCustomJob` — GPU cryptojacking, custom-container `actAs` escalation, and model/training-data exfiltration).
- **Pub/Sub & Eventarc Backdoors:** `pubsub.googleapis.com` (`CreateSubscription` with push endpoint — silently teeing sensitive event streams to an attacker HTTPS endpoint), `eventarc.googleapis.com` (`CreateTrigger` — triggering Cloud Run/Functions on audit events).
- **Cloud DNS & VPC Routing Interception:** `dns.googleapis.com` (`changes.create`), `compute.googleapis.com` (`routes.insert`, `networks.addPeering`).
- **Cloud Storage Retention Lock & Soft-Delete Weakening:** `storage.buckets.update` (disabling `softDeletePolicy` or `versioning` prior to ransomware wiping — `T1490`).
- **Backup and DR Service:** `backupdr.googleapis.com` (`DeleteBackup`, `DeleteBackupVault` — parity with AWS Backup `DeleteRecoveryPoint` / `DeleteBackupVault`).

---

## 2026-11-28 — GCP Tier-1 Catalog Expansion (30 new events: Batches A, B, C)

- **Branch:** `content/full-event-audit`
- **Status:** Added all 30 Tier-1 GCP Cloud Audit Log events from the 2026-11-28 GCP Gap-Analysis Report in 3 batches of 10 per `AGENTS.md`, plus updated 8 existing GCP companion pages with clickable cross-links.
- **Review level:** Authored directly to Pass-2 forensic standards against Google Cloud primary API / Cloud Audit Logging docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 30 samples are synthetic documentation-reviewed records; no live GCP lab captures were run.

### New GCP Batch A — Discovery, Federation, Identity & Serverless Start (10 events)

| Event (`serviceName`) | Tactics / MITRE v19.1 | Notes & Key Cloud Audit Nuances |
| --- | --- | --- |
| [AssetService.SearchAllIamPolicies](src/content/events/gcp-cloudasset-searchalliampolicies.md) (`cloudasset.googleapis.com`) | `discovery` / `T1087.004`, `T1069.003` | First Cloud Asset Inventory event; `ADMIN_READ` (disabled by default); single-call org/folder/project IAM policy recon dump. |
| [google.iam.admin.v1.ListServiceAccounts](src/content/events/gcp-iam-listserviceaccounts.md) (`iam.googleapis.com`) | `discovery` / `T1087.004` | `ADMIN_READ` (disabled by default); project service-account enumeration preceding impersonation/key theft. |
| [SecretManagerService.ListSecrets](src/content/events/gcp-secretmanagerservice-listsecrets.md) (`secretmanager.googleapis.com`) | `discovery` / `T1526` | `ADMIN_READ` (disabled by default); secret inventory recon precursor to `AccessSecretVersion` bursts. |
| [storage.buckets.list](src/content/events/gcp-storage-buckets-list.md) (`storage.googleapis.com`) | `discovery` / `T1580` | `ADMIN_READ` (disabled by default); Cloud Storage bucket enumeration. |
| [compute.instances.list](src/content/events/gcp-compute-instances-list.md) (`compute.googleapis.com`) | `discovery` / `T1580` | `ADMIN_READ` (disabled by default); GCE VM enumeration (also note `aggregatedList`); returns custom metadata to caller. |
| [WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider](src/content/events/gcp-iam-createworkloadidentitypoolprovider.md) (`iam.googleapis.com`) | `defense-impairment`, `persistence`, `privilege-escalation` / `T1484.002`, `T1556` | Admin Activity; external OIDC/AWS/SAML federation trust backdoor bypassing SA key org policies. |
| [SecurityTokenService.ExchangeToken](src/content/events/gcp-sts-exchangetoken.md) (`sts.googleapis.com`) | `initial-access`, `privilege-escalation`, `stealth`, `lateral-movement` / `T1078.004`, `T1550.001` | First STS event; Data Access (disabled by default); external-to-GCP Workload Identity token exchange (`metadata.mapped_principal`). |
| [google.iam.admin.v1.CreateServiceAccount](src/content/events/gcp-iam-createserviceaccount.md) (`iam.googleapis.com`) | `persistence` / `T1136.003` | Admin Activity; creating a new backdoor service account identity. |
| [iamcredentials.GenerateIdToken](src/content/events/gcp-iamcredentials-generateidtoken.md) (`iamcredentials.googleapis.com`) | `privilege-escalation` / `T1548.005` | `DATA_READ` (disabled by default); mints Google-signed OIDC ID tokens for IAP/Cloud Run/Functions auth or cross-cloud federation. |
| [FunctionService.CreateFunction](src/content/events/gcp-cloudfunctions-createfunction.md) (`cloudfunctions.googleapis.com`) | `execution`, `privilege-escalation`, `persistence` / `T1648`, `T1548`, `T1546` | First Cloud Functions event; Admin Activity LRO; serverless code execution + `actAs` privilege escalation. |

### New GCP Batch B — Serverless, Containers, GKE, Compute/IAP & Collection (10 events)

| Event (`serviceName`) | Tactics / MITRE v19.1 | Notes & Key Cloud Audit Nuances |
| --- | --- | --- |
| [FunctionService.UpdateFunction](src/content/events/gcp-cloudfunctions-updatefunction.md) (`cloudfunctions.googleapis.com`) | `execution`, `persistence` / `T1648`, `T1546` | Admin Activity LRO; trojanizing an existing Cloud Function's code or attached service account. |
| [run.Services.CreateService](src/content/events/gcp-run-services-create.md) (`run.googleapis.com`) | `execution`, `privilege-escalation` / `T1610`, `T1548` | First Cloud Run event; Admin Activity LRO; serverless container deployment + `actAs` escalation. |
| [CloudBuild.CreateBuild](src/content/events/gcp-cloudbuild-createbuild.md) (`cloudbuild.googleapis.com`) | `execution`, `privilege-escalation` / `T1648`, `T1548` | First Cloud Build event; Admin Activity LRO; arbitrary build steps running as default/custom Cloud Build service account. |
| [compute.instances.insert](src/content/events/gcp-compute-instances-insert.md) (`compute.googleapis.com`) | `defense-impairment`, `impact`, `privilege-escalation` / `T1578.002`, `T1496.001`, `T1548` | Admin Activity LRO; VM creation for cryptojacking, rogue jump hosts, or `actAs` + `startup-script` escalation. |
| [io.k8s.core.v1.pods.exec.create](src/content/events/gcp-gke-pods-exec-create.md) (`k8s.io`) | `execution` / `T1609` | First GKE event; Kubernetes API Data Access log (`resource.type: k8s_cluster`) for interactive `kubectl exec` into containers. |
| [io.k8s.authorization.rbac.v1.clusterrolebindings.create](src/content/events/gcp-gke-clusterrolebindings-create.md) (`k8s.io`) | `persistence`, `privilege-escalation` / `T1098.006` | GKE Kubernetes API Admin Activity log for `cluster-admin` / cluster-wide RBAC persistence. |
| [ClusterManager.UpdateCluster](src/content/events/gcp-container-updatecluster.md) (`container.googleapis.com`) | `defense-impairment` / `T1685.002`, `T1686.001` | GKE control-plane Admin Activity LRO; opening master authorized networks (`0.0.0.0/0`) or weakening cluster logging/security posture. |
| [iap.AuthorizeUser](src/content/events/gcp-iap-authorizeuser.md) (`iap.googleapis.com`) | `lateral-movement` / `T1021.008` | First IAP event; `DATA_READ` (disabled by default); IAP TCP/SSH tunneling directly into private VMs (`iap.tunnelInstances.accessViaIAP`). |
| [storage.objects.get](src/content/events/gcp-storage-objects-get.md) (`storage.googleapis.com`) | `collection` / `T1530` | `DATA_READ` (disabled by default); authenticated GCS object download (anonymous `allUsers` reads are unlogged). |
| [compute.snapshots.insert](src/content/events/gcp-compute-snapshots-insert.md) (`compute.googleapis.com`) | `collection`, `defense-impairment` / `T1530`, `T1578.001` | Admin Activity LRO (also monitor `disks.createSnapshot`); point-in-time persistent disk snapshotting. |

### New GCP Batch C — Snapshot Sharing, Org Policies, VPC-SC, Firewalls, Audit Configs, SCC, KMS & Impact (10 events)

| Event (`serviceName`) | Tactics / MITRE v19.1 | Notes & Key Cloud Audit Nuances |
| --- | --- | --- |
| [compute.snapshots.setIamPolicy](src/content/events/gcp-compute-snapshots-setiampolicy.md) (`compute.googleapis.com`) | `exfiltration`, `persistence`, `privilege-escalation` / `T1537`, `T1098.003` | Admin Activity; cross-project persistent disk snapshot sharing to external accounts. |
| [OrgPolicy.UpdatePolicy](src/content/events/gcp-orgpolicy-updatepolicy.md) (`orgpolicy.googleapis.com`) | `defense-impairment` / `T1685` | First Organization Policy event; Admin Activity; weakening org/folder/project guardrails (`disableServiceAccountKeyCreation`, `vmExternalIpAccess`, etc.). |
| [OrgPolicy.DeletePolicy](src/content/events/gcp-orgpolicy-deletepolicy.md) (`orgpolicy.googleapis.com`) | `defense-impairment` / `T1685` | Admin Activity; deleting organization-wide security policy constraints outright. |
| [AccessContextManager.UpdateServicePerimeter](src/content/events/gcp-accesscontextmanager-updateserviceperimeter.md) (`accesscontextmanager.googleapis.com`) | `defense-impairment` / `T1685`, `T1686.001` | First VPC Service Controls event; Admin Activity LRO; weakening VPC-SC boundaries or adding external `egressPolicies`. |
| [compute.firewalls.insert](src/content/events/gcp-compute-firewalls-insert.md) (`compute.googleapis.com`) | `defense-impairment` / `T1686.001` | Admin Activity LRO; creating permissive new VPC firewall rules (`alloweds` protobuf array flagged for lab capture). |
| [SetIamPolicy (auditConfigs)](src/content/events/gcp-resourcemanager-setiampolicy-auditconfigs.md) (`cloudresourcemanager.googleapis.com`) | `defense-impairment` / `T1685.002` | Admin Activity; disabling Data Access audit logs or adding `exemptedMembers` inside IAM `auditConfigs` (`auditConfigDeltas`). |
| [SecurityCenter.CreateMuteConfig](src/content/events/gcp-securitycenter-createmuteconfig.md) (`securitycenter.googleapis.com`) | `defense-impairment` / `T1685` | Admin Activity; creating persistent automatic SCC mute rules silencing future threat findings. |
| [KeyManagementService.DestroyCryptoKeyVersion](src/content/events/gcp-cloudkms-destroycryptokeyversion.md) (`cloudkms.googleapis.com`) | `impact` / `T1485`, `T1490` | First Cloud KMS event; Admin Activity; scheduling CMEK key destruction (crypto-shredding, recoverable via `RestoreCryptoKeyVersion` until `destroyTime`). |
| [compute.instances.delete](src/content/events/gcp-compute-instances-delete.md) (`compute.googleapis.com`) | `defense-impairment`, `impact` / `T1578.003`, `T1485` | Admin Activity LRO; anti-forensic VM deletion and destructive server removal. |
| [compute.snapshots.delete](src/content/events/gcp-compute-snapshots-delete.md) (`compute.googleapis.com`) | `impact` / `T1485`, `T1490` | Admin Activity LRO; permanent deletion of disk backup snapshots (no recycle bin). |

### Companion Cross-Links Updated (8 existing GCP events)

- [compute.disks.setIamPolicy](src/content/events/gcp-compute-disks-setiampolicy.md) → linked `[compute.snapshots.insert](/events/gcp-compute-snapshots-insert/)`.
- [compute.firewalls.delete](src/content/events/gcp-compute-firewalls-delete.md) → linked `[compute.firewalls.insert](/events/gcp-compute-firewalls-insert/)`.
- [SecurityCenter.SetMute](src/content/events/gcp-google-cloud-securitycenter-v1-securitycenter-setmute.md) & [SecurityCenter.UpdateOrganizationSettings](src/content/events/gcp-securitycenter-settings-update.md) → linked `[SecurityCenter.CreateMuteConfig](/events/gcp-securitycenter-createmuteconfig/)`.
- [SecretManagerService.AccessSecretVersion](src/content/events/gcp-secretmanagerservice-accesssecretversion.md) → linked `[SecretManagerService.ListSecrets](/events/gcp-secretmanagerservice-listsecrets/)`.
- [storage.buckets.delete](src/content/events/gcp-storage-buckets-delete.md), [storage.hmacKeys.create](src/content/events/gcp-storage-hmackeys-create.md), and [storage.objects.delete](src/content/events/gcp-storage-objects-delete.md) → linked `[storage.objects.get](/events/gcp-storage-objects-get/)`.

### Additional GCP Lab-Capture Verification Items (from New Tier-1 Events)

- **HIGH:** `SecurityTokenService.ExchangeToken` (`sts.googleapis.com` — confirm `metadata.mapped_principal` & `authenticationInfo.principalSubject`), `SetIamPolicy (auditConfigs)` (`auditConfigDeltas` key names), `compute.firewalls.insert` (`alloweds` vs. `allowed`), `iap.AuthorizeUser` (TCP-tunnel `resource` & `authorizationInfo` shape), `io.k8s.core.v1.pods.exec.create` (`k8s.io` query-string & `request` logging).
- **MEDIUM:** `WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider` (`v1` vs. `admin.v1` `methodName`), `FunctionService.CreateFunction`/`UpdateFunction` (v2 LRO fields), `run.Services.CreateService` (v2 LRO fields), `CloudBuild.CreateBuild` (`build.steps` logging vs. truncation), `AccessContextManager.UpdateServicePerimeter` (`servicePerimeter.status` nesting), `compute.snapshots.setIamPolicy` (`globalSetPolicyRequest` vs. `policy`).

### Validation & Updated GCP Coverage Snapshot

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **483 static pages built** (Pagefind indexed 480 pages / 11,723 words; `dist/layers/gcp.json` exports **38** ATT&CK v19.1 techniques). Note: `npm run build` validates content collection schemas and static generation, not a standalone TypeScript check.
- Ran `validate_gcp_audit.mjs --html` across **all 69 GCP events** (39 Pass-2 audited + 30 new Tier-1 events) — **0 errors** (including 5-tab Quick Hunt bars on all 67 logged events, honest unlogged panels on both OS Login pages, exact LRO timestamps, and Pass-2 `reviewNote`).
- Re-ran `validate_aws_audit.mjs --html` across **all 174 AWS events** — **0 errors** (zero regressions).
- Updated GCP coverage: **69 GCP events** (total catalog: **322 events** — 174 AWS, 69 GCP, 79 Azure) spanning **20 GCP services** (doubled from 10 → 20; +10 new: Cloud Asset Inventory, Cloud Build, Cloud Functions, Cloud KMS, Cloud Run, GKE, Identity-Aware Proxy, Organization Policy, Security Token Service, VPC Service Controls) and **38 unique ATT&CK v19.1 techniques** (more than doubled from 18 → 38), with **all 12 tactics now covered** (Privilege Escalation: 19 → 28; Defense Impairment: 10 → 21; Persistence: 15 → 21; Impact: 6 → 10; Discovery: 0 → 5; Execution: 0 → 5; Collection: 2 → 4; Exfiltration: 2 → 3; Lateral Movement: 1 → 3; Stealth: 1 → 2; Credential Access: 1; Initial Access: 0 → 1).


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 1 (1–10 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Entra ID Audit and Azure Activity Log samples, API semantics, Key Fields spotlight alignment, Sources, and authoritative MITRE ATT&CK Enterprise v19.1 mappings (`src/data/mitre.ts`) against Microsoft Learn docs. Synthetic samples only; no live Azure/Entra lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Add App Role Assignment To Service Principal](src/content/events/azure-add-app-role-assignment-to-service-principal.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); expanded Key Fields from 2 grouped rows to 6 single-focus rows; modernized CLI user-agent (removed leaked `-aws-` kernel and `AZURECLI/2.56.0` → `azure` / `2.67.0`); cross-linked `Add Service Principal`, `Consent To Application`, and `Add Service Principal Credentials`; replaced generic `[Microsoft documentation]` Source labels. |
| [Add Application](src/content/events/azure-add-application.md) | Retained `T1136.003` (`persistence`); expanded Key Fields to 6 single-focus rows; modernized CLI user-agent (`AZURECLI/2.67.0`); cross-linked `Add Owner To Application` and `Add Federated Identity Credential`; replaced generic Source labels. |
| [Add Eligible Member To Role In PIM Completed](src/content/events/azure-add-eligible-member-to-role-in-pim-completed.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); normalized display title casing (`Pim` → `PIM`, preserving slug); expanded Key Fields to 6 rows; added PIM request/timebound/activation variant context; modernized CLI user-agent; cross-linked `Add Member To Role` and `Elevate Access`; replaced generic Source labels + added Graph `directoryAudit` reference. |
| [Add Federated Identity Credential](src/content/events/azure-add-federated-identity-credential.md) | Upgraded mapping `T1098.001` (`persistence`) → **`T1098.001`, `T1484.002`** (`persistence`, `privilege-escalation`, `defense-impairment`) for cross-cloud parity with GCP `CreateWorkloadIdentityPoolProvider` and AWS `CreateOpenIDConnectProvider`; expanded Key Fields to 6 individual rows; modernized CLI user-agent; added MITRE `T1484.002` source link. |
| [Add Member To Role](src/content/events/azure-add-member-to-role.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); **fixed Entra `id` GUID mismatch** (`Directory_10000000-...` conflicted with `correlationId: 90000000-...` → aligned to `Directory_90000000-...`); expanded Key Fields to 6 rows; modernized Chrome `121` → `131`; cross-linked `Add Eligible Member To Role In PIM Completed` and `Elevate Access`; replaced generic Source labels. |
| [Add Owner To Application](src/content/events/azure-add-owner-to-application.md) | Retained `T1098` (`privilege-escalation`, `persistence`); expanded Key Fields to 6 rows; modernized CLI user-agent; cross-linked `Add Federated Identity Credential` and `Add Service Principal Credentials`; replaced generic Source labels. |
| [Add Owner To Group](src/content/events/azure-add-owner-to-group.md) | Retained `T1098` (`privilege-escalation`, `persistence`); expanded Key Fields to 6 rows; modernized CLI user-agent; cross-linked `Add Member To Group`; replaced generic Source labels. |
| [Add Role Definition (Azure RBAC)](src/content/events/azure-add-role-definition.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); verified ARM Activity Log `eventTimestamp`/`submissionTimestamp`/`createdOn` chronology and Azure CLI public client `appid`; expanded Key Fields from 3 grouped rows to 6 rows; cross-linked `Update Role Definition`; replaced generic Source labels. |
| [Add Service Principal](src/content/events/azure-add-service-principal.md) | Retained `T1136.003` (`persistence`); expanded Key Fields to 6 rows; modernized Chrome `121` → `131`; cross-linked `Add Application`, `Add App Role Assignment To Service Principal`, `Consent To Application`, and `Add Service Principal Credentials`; replaced generic Source labels. |
| [Add User](src/content/events/azure-add-user.md) | Retained `T1136.003` (`persistence`); expanded Key Fields to 6 rows; modernized Chrome `121` → `131`; cross-linked `Invite External User`, `Add Member To Role`, and `Admin Registered Security Info`; replaced generic Source labels. |

### Lab-capture verification requested (Batch 1)

1. **`Add Federated Identity Credential`** (HIGH priority) — Confirm actual Entra `activityDisplayName` (`Update application - Certificates and secrets management` vs. dedicated federated credential string) and `FederatedIdentityCredentials` `modifiedProperties` JSON shape on real Graph `POST /applications/{id}/federatedIdentityCredentials` calls.
2. **`Add Eligible Member To Role In PIM Completed`** (HIGH priority) — Confirm exact `loggedByService` (`PIM`), `activityDisplayName` suffix, and `modifiedProperties` names (`Assignment.Scope`, `Assignment.IsPermanent`) in real Entra PIM eligibility captures.
3. **`Add Role Definition (Azure RBAC)`** (MEDIUM priority) — Verify whether Azure Activity Log exports include `properties.requestbody` / `properties.responseBody` on `Microsoft.Authorization/roleDefinitions/write` or omit bodies by default.
4. **`Add App Role Assignment To Service Principal`** (LOW–MEDIUM priority) — Verify whether `targetResources[]` includes a second entry for the resource service principal (`resourceId`) alongside the client service principal.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 1 (10 / 10 events) — **0 errors** (MITRE v19.1 alignment, 6-row Key Fields hygiene, UUID/timestamp/`Directory_<correlationId>` consistency, Entra/Activity Quick Hunt recognition, internal cross-links, descriptive Source titles).
- Progress: **Azure 10 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 2 (11–20 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Entra ID Audit, Azure Storage (`StorageBlobLogs`), and Azure Activity Log records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Add Verified Domain](src/content/events/azure-add-verified-domain.md) | **Restored ATT&CK mapping** from empty `[]` → **`T1484.002`** (`defense-impairment`, `privilege-escalation`) as a contextual prerequisite for domain trust modification / backdoor federation (preserving accurate `Managed` vs. `Federated` caveat); expanded Key Fields from 1 to 6 rows; modernized Chrome `121` → `131`; cross-linked `Add Federated Identity Credential` and `Add User`; replaced generic Source labels + added Graph `directoryAudit` & `T1484.002`. |
| [Admin Registered Security Info](src/content/events/azure-admin-registered-security-info.md) | Upgraded `T1098` → **`T1098.005`** (*Device Registration*, cross-cloud parity with AWS `EnableMFADevice`) alongside `T1556.006`, expanding tactics to `persistence`, `privilege-escalation`, `defense-impairment`; expanded Key Fields to 6 rows; modernized Chrome `121` → `131`; cross-linked `Update User Authentication Methods`, `Reset User Password`, and `Disable Strong Authentication`; replaced generic Source labels. |
| [Consent To Application](src/content/events/azure-consent-to-application.md) | Retained `T1528`, `T1098` (`persistence`, `privilege-escalation`, `credential-access`); expanded Key Fields to 6 rows; modernized Chrome `121` → `131`; cross-linked `Elevate Access`, `Add Service Principal`, and `Add App Role Assignment To Service Principal`; replaced generic Source labels. |
| [CopyBlob](src/content/events/azure-copyblob.md) | **Normalized fragmented service** `Azure - Azure Blob Storage` → **`Azure - Azure Storage`** (`tags: ["Azure", "Azure Storage", "Blob Storage"]`); modernized `UserAgentHeader` (`azsdk-python-storage-blob/12.24.0`, removed leaked `-aws-` kernel); expanded Key Fields to 7 rows preserving the `TenantId` (workspace ID) vs. `RequesterTenantId` (Entra tenant) distinction; cross-linked `storageAccounts/listKeys` and `stopLogging`; replaced generic Source labels. |
| [Disable Strong Authentication](src/content/events/azure-disable-strong-authentication.md) | Added **`defense-impairment`** tactic alongside `persistence` (`T1556.006`); expanded Key Fields to 6 rows; cross-linked `Update Conditional Access Policy`, `Admin Registered Security Info`, and `Elevate Access`; replaced generic Source labels + added Graph `directoryAudit`. |
| [Invite External User](src/content/events/azure-invite-external-user.md) | Retained `T1136.003` (`persistence`); expanded Key Fields from 1 grouped row to 6 rows; modernized CLI user-agent (removed leaked `-aws-` kernel and `AZURECLI/2.56.0` → `2.67.0`); cross-linked `Add User` and `Add Member To Role`; replaced generic Source labels. |
| [Microsoft.AppConfiguration/configurationStores/listKeys/action](src/content/events/azure-microsoft-appconfiguration-configurationstores-listkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 rows; added `disableLocalAuth` check and cross-links to `Key Vault Secrets Read` and `storageAccounts/listKeys`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Authorization/elevateAccess/action](src/content/events/azure-microsoft-authorization-elevateaccess-action.md) | Retained `T1098.003` (`privilege-escalation`); validated authentic tenant-level Directory Activity (`subscriptionId: ""`, Global Admin `wids` `62e90394-69f5-4237-9190-012177145e10`); expanded Key Fields to 6 rows; cross-linked `Add Eligible Member To Role In PIM Completed`, `Add Member To Role`, and `roleAssignments/write`; replaced generic Source labels. |
| [Microsoft.Authorization/locks/delete](src/content/events/azure-microsoft-authorization-locks-delete.md) | Retained contextual `T1485` (`impact`); expanded Key Fields to 6 rows; cross-linked destructive companions (`storageAccounts/delete`, `vaults/delete`, `virtualMachines/delete`); replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Authorization/roleAssignments/delete](src/content/events/azure-microsoft-authorization-roleassignments-delete.md) | Retained `T1531` (`impact`); **fixed invalid Entra JWT `wids` claim** (removed Azure RBAC User Access Administrator GUID `18d7d88d-...` which does not appear in Entra directory-role `wids` claims); verified authentic built-in Reader role GUID `acdd72a7-...`; expanded Key Fields to 6 rows; cross-linked `roleAssignments/write`; replaced generic Source labels. |

### Lab-capture verification requested (Batch 2)

1. **`CopyBlob` (`StorageBlobLogs`)** (HIGH priority) — Capture a real cross-account `CopyBlob` diagnostic record to verify `SourceUri`/`DestinationUri` population, SAS query-parameter scrubbing, and `RequesterTenantId` vs. Log Analytics `TenantId`.
2. **`Microsoft.Authorization/elevateAccess/action`** (HIGH priority) — Verify tenant-level Directory Activity routing into Log Analytics `AzureActivity` vs. Entra Audit `User elevated access` companion record.
3. **`Admin Registered Security Info`** (MEDIUM priority) — Verify `additionalDetails` key casing (`UserAgent` vs. `User-Agent`, `AuthenticationMethod` values for Phone/Authenticator/FIDO2).
4. **`Consent To Application`** (MEDIUM priority) — Verify `ConsentAction.Permissions` and `ConsentContext.*` string serialization across delegated vs. app-only admin consent.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 2 (10 / 10 events) — **0 errors** (updated validator to explicitly permit empty `subscriptionId` on tenant-level Directory Activity logs).
- Progress: **Azure 20 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 3 (21–30 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Azure Authorization, Automation, Batch, and Compute Activity Log records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.Authorization/roleAssignments/write](src/content/events/azure-microsoft-authorization-roleassignments-write.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`, `azure-entra-to-secrets` Attack Path anchor); **fixed 1-day `.NET ticks` error** in `id` (`639118829225172938` → `639119693225172938` matching `2026-04-15T20:48:42.5172938Z`); tightened Key Fields to single-focus rows; cross-linked `Add Role Definition` and `Elevate Access`; added MITRE `T1098.003` link. |
| [Microsoft.Automation/automationAccounts/credentials/read](src/content/events/azure-microsoft-automation-automationaccounts-credentials-read.md) | **Eliminated non-native `OTHER_JSON` fixture & restored ATT&CK mapping**: confirmed ARM `GET /credentials/{name}` is not emitted to the default Azure Activity Log (only Automation `AuditEvent` diagnostic logs capture credential operations); removed fabricated synthetic JSON so the page renders an honest unlogged-API notice, restored contextual **`T1526`** (`discovery`) distinguishing metadata enumeration from runtime `Get-AutomationPSCredential` password access, expanded Key Fields, and cross-linked `runbooks/write` & `jobs/write`. |
| [Microsoft.Automation/automationAccounts/jobs/write](src/content/events/azure-microsoft-automation-automationaccounts-jobs-write.md) | Added **`T1651`** (*Cloud Administration Command*) alongside `T1072` (`execution`) to reflect both cloud sandbox and Hybrid Runbook Worker execution; expanded Key Fields to 6 rows; cross-linked `runbooks/write`, `webhooks/write`, and `credentials/read`; replaced generic Source labels + added Activity Log schema & `T1651`. |
| [Microsoft.Automation/automationAccounts/runbooks/write](src/content/events/azure-microsoft-automation-automationaccounts-runbooks-write.md) | Retained contextual `T1072` (`execution`); expanded Key Fields to 6 rows; cross-linked `webhooks/write` and `jobs/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Automation/automationAccounts/webhooks/action](src/content/events/azure-microsoft-automation-automationaccounts-webhooks-action.md) | **Restored ATT&CK mapping** from empty `[]` → contextual **`T1546`** (`persistence`, *Event Triggered Execution* — explicitly framing `POST .../webhooks/generateUri` as the required precursor step to `webhooks/write`, not execution); expanded Key Fields to 6 rows; cross-linked `runbooks/write` and `jobs/write`; replaced generic Source labels. |
| [Microsoft.Automation/automationAccounts/webhooks/write](src/content/events/azure-microsoft-automation-automationaccounts-webhooks-write.md) | Retained `T1546` (`persistence`); expanded Key Fields to 6 rows; cross-linked `webhooks/action`, `runbooks/write`, and `jobs/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Batch/batchAccounts/listKeys/action](src/content/events/azure-microsoft-batch-batchaccounts-listkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 rows; cross-linked `storageAccounts/listKeys/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Compute/disks/beginGetAccess/action](src/content/events/azure-microsoft-compute-disks-begingetaccess-action.md) | Retained contextual `T1530` (`collection`); expanded Key Fields to 6 rows; added `endGetAccess` & `networkAccessPolicy` notes and cross-linked `snapshots/beginGetAccess/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Compute/snapshots/beginGetAccess/action](src/content/events/azure-microsoft-compute-snapshots-begingetaccess-action.md) | Retained contextual `T1530` (`collection`); expanded Key Fields to 6 rows; cross-linked `disks/beginGetAccess/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Compute/sshPublicKeys/write](src/content/events/azure-microsoft-compute-sshpublickeys-write.md) | **Restored ATT&CK mapping** from empty `[]` → contextual **`T1098.004`** (`persistence`, `privilege-escalation`, cross-cloud parity with AWS `CreateKeyPair`/`ImportKeyPair`, preserving caveat that creating the ARM resource alone does not edit existing VMs' `authorized_keys`); expanded Key Fields from 1 to 6 rows; cross-linked `virtualMachines/extensions/write` and `runCommand/action`; replaced generic Source labels. |

### Lab-capture verification requested (Batch 3)

1. **`Microsoft.Automation/automationAccounts/credentials/read`** (HIGH priority) — Capture Azure Automation `AuditEvent` diagnostic logs (`AzureDiagnostics`) during credential metadata read and runbook `Get-AutomationPSCredential` execution to verify exact diagnostic schema and whether any ARM `GET` telemetry appears in `AuditEvent`.
2. **`Microsoft.Compute/disks/beginGetAccess/action` & `snapshots/beginGetAccess/action`** (MEDIUM priority) — Verify whether `properties.requestbody` (`access`, `durationInSeconds`, `getSecureVMGuestStateSAS`) is emitted in Activity Logs and verify the follow-up completion record after HTTP `202 Accepted`.
3. **`Microsoft.Automation/automationAccounts/webhooks/action`** (LOW–MEDIUM priority) — Verify exact `operationName.value` (`Microsoft.Automation/automationAccounts/webhooks/action`) and `httpRequest.url` on real `POST .../webhooks/generateUri` Activity Log records.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 3 (10 / 10 events) — **0 errors**.
- Progress: **Azure 30 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 4 (31–40 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Azure Compute, Container Registry, AKS, and Entra Directory Audit records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.Compute/virtualMachines/delete](src/content/events/azure-microsoft-compute-virtualmachines-delete.md) | Retained `T1485`, `T1578.003` (`impact`, `defense-impairment`, cross-cloud parity with AWS `TerminateInstances` & GCP `compute.instances.delete`); expanded Key Fields to 6 rows; cross-linked `locks/delete`, `disks/beginGetAccess`, and `virtualMachines/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Compute/virtualMachines/extensions/write](src/content/events/azure-microsoft-compute-virtualmachines-extensions-write.md) | Retained `T1651` (`execution`); documented `protectedSettings` encryption/omission in Activity Logs; expanded Key Fields from 4 comma-grouped rows to 6 single-focus rows; cross-linked `runCommand/action` and `virtualMachines/write`; replaced generic Source labels. |
| [Microsoft.Compute/virtualMachines/runCommand/action](src/content/events/azure-microsoft-compute-virtualmachines-runcommand-action.md) | Retained `T1651`, `T1059` (`execution`); expanded Key Fields to 6 single-focus rows; cross-linked `extensions/write`, `sshPublicKeys/write`, and `serialPorts/connect/action`; replaced generic Source labels. |
| [Microsoft.Compute/virtualMachines/write](src/content/events/azure-microsoft-compute-virtualmachines-write-(customscript).md) | **Restored ATT&CK mapping** from empty `[]` → **`T1578.002`** (`defense-impairment`, *Create Cloud Instance* — cross-cloud parity with AWS `RunInstances` & GCP `compute.instances.insert`) while preserving filename/URL slug and Pass-1 clarification that extensions are separate child resources; expanded Key Fields to 6 single-focus rows; cross-linked `sshPublicKeys/write` and `virtualMachines/delete`; replaced generic Source labels. |
| [Microsoft.ContainerRegistry/registries/listCredentials/action](src/content/events/azure-microsoft-containerregistry-registries-listcredentials-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 single-focus rows; added ACR diagnostic table (`ContainerRegistryLoginEvents`, `ContainerRegistryRepositoryEvents`) guidance and cross-linked AKS `runCommand`; replaced generic Source labels. |
| [Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action](src/content/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action.md) | **Normalized fragmented service** `Azure - Container Service` → **`Azure - AKS`** (`tags: ["Azure", "AKS", "Container Service"]`); expanded Key Fields to 6 single-focus rows; cross-linked `listClusterUserCredential` and AKS `runCommand`; replaced generic Source labels. |
| [Microsoft.ContainerService/managedClusters/listClusterUserCredential/action](src/content/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action.md) | **Normalized fragmented service** `Azure - Container Service` → **`Azure - AKS`** (`tags: ["Azure", "AKS", "Container Service"]`); expanded Key Fields to 6 single-focus rows; cross-linked `listClusterAdminCredential` and AKS `runCommand`; replaced generic Source labels. |
| [Microsoft.ContainerService/managedClusters/runCommand/action](src/content/events/azure-microsoft-containerservice-managedclusters-runcommand-action.md) | Upgraded mapping `[T1059]` → **`[T1609, T1059]`** (`execution`, adding *Container Administration Command* for cross-cloud parity with AWS ECS `ExecuteCommand` and GCP GKE `pods.exec.create`); expanded Key Fields to 6 single-focus rows; cross-linked both AKS kubeconfig credential events; replaced generic Source labels + added `T1609`. |
| [Microsoft.Directory/groups/members/update](src/content/events/azure-microsoft-directory-groups-members-update.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); **fixed copy-paste Key Fields error** ("distinguish applications from service principals" on a group-membership page) and expanded to 6 group-specific rows; modernized CLI user-agent (removed `-aws-` kernel and `AZURECLI/2.56.0` → `2.67.0`); cross-linked `Add Owner To Group` and `Add Member To Role`; replaced generic Source labels. |
| [Microsoft.Directory/servicePrincipals/credentials/update](src/content/events/azure-microsoft-directory-serviceprincipals-credentials-update.md) | Retained `T1098.001` (`persistence`, `privilege-escalation`); expanded Key Fields to 6 single-focus rows; modernized CLI user-agent (`AZURECLI/2.67.0`); cross-linked `Add Service Principal`, `Add Owner To Application`, `Add Federated Identity Credential`, and `Add App Role Assignment To Service Principal`; replaced generic Source labels. |

### Lab-capture verification requested (Batch 4)

1. **`Microsoft.Compute/virtualMachines/runCommand/action`** (HIGH priority) — Verify whether Azure Activity Log captures `properties.requestbody` (`commandId`, `script` array) or redacts/omits script contents in real captures.
2. **`Microsoft.Compute/virtualMachines/extensions/write`** (MEDIUM priority) — Verify `properties.requestbody` inclusion for CustomScript `settings.fileUris` vs. omission of `protectedSettings`.
3. **`Microsoft.ContainerService/managedClusters/runCommand/action`** (MEDIUM priority) — Verify whether `properties.requestbody.command` appears in real Activity Log exports and verify the companion `commandResults/read` / completion records.
4. **`Microsoft.Directory/servicePrincipals/credentials/update`** (MEDIUM priority) — Verify exact `KeyDescription` string format in `modifiedProperties` for password vs. X.509 certificate credentials.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 4 (10 / 10 events) — **0 errors**.
- Progress: **Azure 40 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 5 (41–50 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Azure Event Hubs, Azure Arc, Azure Monitor, and Azure Key Vault (Activity & `AuditEvent` diagnostic) records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.EventHub/namespaces/eventhubs/delete](src/content/events/azure-microsoft-eventhub-namespaces-eventhubs-delete.md) | Retained `T1485`, `T1685.002` (`impact`, `defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `diagnosticSettings/delete`; replaced generic Source labels. |
| [Microsoft.HybridCompute/machines/extensions/delete](src/content/events/azure-microsoft-hybridcomputer-machines-extensions-delete.md) | Retained contextual `T1685` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `autoProvisioningSettings/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Insights/activityLogAlerts/delete](src/content/events/azure-microsoft-insights-activitylogalerts-delete.md) | Retained `T1685` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `metricAlerts/delete`, `diagnosticSettings/delete`, and `locks/delete`; replaced generic Source labels. |
| [Microsoft.Insights/diagnosticSettings/delete](src/content/events/azure-microsoft-insights-diagnosticsettings-delete.md) | Retained `T1685.002` (`defense-impairment`, `azure-entra-to-secrets` Attack Path anchor); **fixed future-dated JWT `iat`/`nbf`/`exp` claims** (`1776592800` was 4 days *after* `2026-04-15T17:38:11Z` with a bogus 24.6h TTL → aligned to realistic 1-hour token `1776273600`–`1776277200`); **removed invalid Azure RBAC GUID** (`f58310d9-...` RBAC Administrator) mistakenly placed in Entra directory-role `claims.wids`; expanded Key Fields to 6 single-focus rows; cross-linked `elevateAccess`, `eventhubs/delete`, and `workspaces/delete`; replaced generic Source labels. |
| [Microsoft.Insights/metricAlerts/delete](src/content/events/azure-microsoft-insights-metricalerts-delete.md) | Retained `T1685` (`defense-impairment`); **fixed future-dated JWT `iat`/`nbf`/`exp` claims** (`1776592800`–`1776681600` → `1776273600`–`1776277200`); expanded Key Fields to 6 single-focus rows; cross-linked `activityLogAlerts/delete` and `diagnosticSettings/delete`; replaced generic Source labels. |
| [Microsoft.KeyVault/vaults/accessPolicies/write](src/content/events/azure-microsoft-keyvault-vaults-accesspolicies-write.md) | Upgraded `T1098` → **`T1098.003`** (*Additional Cloud Roles*, `persistence`, `privilege-escalation`); expanded Key Fields to 6 single-focus rows; cross-linked `VaultPatch`, `secrets/read`, `certificates/read`, and `keys/read`; replaced generic Source labels + added Activity Log schema & `T1098.003`. |
| [Microsoft.KeyVault/vaults/certificates/read](src/content/events/azure-microsoft-keyvault-vaults-certificates-read.md) | **Restored ATT&CK mapping** from empty `[]` → contextual **`T1526`** (`discovery`, *Cloud Service Discovery* — preserving accurate nuance that `CertificateGet` returns public X.509 metadata and backing secret/key references rather than private keys); modernized `clientInfo` (removed leaked `-aws-` kernel and `AZURECLI/2.56.0` → `azure` / `2.67.0`); expanded Key Fields to 6 single-focus rows; cross-linked `accessPolicies/write` and `secrets/read`; replaced generic Source labels. |
| [Microsoft.KeyVault/vaults/delete](src/content/events/azure-microsoft-keyvault-vaults-delete.md) | Retained contextual `T1485` (`impact`); expanded Key Fields to 6 single-focus rows; cross-linked `locks/delete` and `secrets/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.KeyVault/vaults/keys/read](src/content/events/azure-microsoft-keyvault-vaults-keys-read.md) | **Restored ATT&CK mapping** from empty `[]` → contextual **`T1526`** (`discovery`, preserving nuance that `KeyGet` returns public key/metadata only); modernized `clientInfo` (`azure` / `2.67.0`); expanded Key Fields to 6 single-focus rows; cross-linked `accessPolicies/write` and `secrets/read`; replaced generic Source labels. |
| [Microsoft.KeyVault/vaults/secrets/delete](src/content/events/azure-microsoft-keyvault-vaults-secrets-delete.md) | Retained contextual `T1485` (`impact`); modernized `clientInfo` (`azure` / `2.67.0`); expanded Key Fields to 6 single-focus rows; cross-linked `vaults/delete` and `secrets/read`; replaced generic Source labels. |

### Lab-capture verification requested (Batch 5)

1. **`Microsoft.KeyVault/vaults/certificates/read`, `keys/read`, `secrets/delete`** (MEDIUM priority) — Verify exact Key Vault `AuditEvent` (`AzureDiagnostics`) field nesting (`identity.claim` keys, `properties.id` version formatting, uppercase `resourceId`) on real Key Vault diagnostic captures.
2. **`Microsoft.KeyVault/vaults/accessPolicies/write`** (MEDIUM priority) — Verify whether `properties.requestbody` is captured in Activity Log exports and whether `operationKind` (`add`/`replace`/`remove`) appears in `httpRequest.url`.
3. **`Microsoft.Insights/diagnosticSettings/delete`** (LOW priority) — Verify whether `properties` omits prior destination workspace/Event Hub details on real deletion records.

### Validation performed

- Added JWT `claims.iat`/`nbf`/`exp` vs. `eventTimestamp` chronological validator check to `validate_azure_audit.mjs`.
- Ran `validate_azure_audit.mjs` across Batch 5 (10 / 10 events) — **0 errors**.
- Progress: **Azure 50 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 6 (51–60 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Azure Key Vault (`SecretGet`), Managed Identity, Networking, Log Analytics, Backup, and Defender for Cloud records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.KeyVault/vaults/secrets/read](src/content/events/azure-microsoft-keyvault-vaults-secrets-read.md) | Retained `T1555.006` (`credential-access`, `azure-entra-to-secrets` Attack Path anchor); modernized `clientInfo` (removed leaked `-aws-` kernel and `AZURECLI/2.56.0` → `azure` / `2.67.0`); expanded Key Fields to 6 single-focus rows; cross-linked `accessPolicies/write`, `VaultPatch`, `certificates/read`, and `secrets/delete`; replaced generic Source labels. |
| [Microsoft.ManagedIdentity/userAssignedIdentities/assign/action](src/content/events/azure-microsoft-managedidentity-userassignedidentities-assign-action.md) | **Eliminated non-native `OTHER_JSON` & upgraded ATT&CK mapping**: upgraded `T1098` → **`T1098.003`, `T1548`** (`privilege-escalation`, `persistence`, cross-cloud parity with AWS `PassRole`/`AssociateIamInstanceProfile` & GCP `compute.instances.setServiceAccount`); replaced fabricated `{method, url, body}` snippet with a genuine synthetic host-resource `Microsoft.Compute/virtualMachines/write` Activity Log attaching `umi-graphorn-admin` (explicitly documenting `assign/action` has no standalone Activity Log event and emits `LinkedAuthorizationFailed` on denial, enabling full 4-tab Quick Hunt); expanded Key Fields to 6 rows; cross-linked `virtualMachines/write`, `runCommand/action`, and `roleAssignments/write`. |
| [Microsoft.Network/networkSecurityGroups/delete](src/content/events/azure-microsoft-network-networksecuritygroups-delete.md) | Retained `T1686.001` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `securityRules/write` and `flowLogs/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Network/networkSecurityGroups/securityRules/write](src/content/events/azure-microsoft-network-networksecuritygroups-securityrules-write.md) | Retained `T1686.001` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `networkSecurityGroups/delete` and `virtualNetworkPeerings/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Network/networkWatchers/flowLogs/delete](src/content/events/azure-microsoft-network-networkwatchers-flowlogs-delete.md) | Retained `T1685.002` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `diagnosticSettings/delete` and `networkSecurityGroups/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write](src/content/events/azure-microsoft-network-virtualnetworkpeerings-write.md) | Retained contextual `T1599` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `securityRules/write` and `flowLogs/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.OperationalInsights/workspaces/delete](src/content/events/azure-microsoft-operationalinsights-workspaces-delete.md) | Retained `T1685.002`, `T1485` (`defense-impairment`, `impact`); expanded Key Fields to 6 single-focus rows highlighting `httpRequest.url` (`force=true`); cross-linked `diagnosticSettings/delete` and `eventhubs/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.OperationalInsights/workspaces/sharedKeys/action](src/content/events/azure-microsoft-operationalinsights-workspaces-sharedkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 single-focus rows; cross-linked `workspaces/delete` and `diagnosticSettings/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/delete](src/content/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete.md) | Retained `T1485`, `T1490` (`impact`); expanded Key Fields to 6 single-focus rows; cross-linked `locks/delete`, `virtualMachines/delete`, and `databases/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Security/alertsSuppressionRules/write](src/content/events/azure-microsoft-security-alertssuppressionrules-write.md) | Retained `T1685` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `pricings/write`, `autoProvisioningSettings/write`, and `securitySolutions/delete`; replaced generic Source labels + added Activity Log schema doc. |

### Lab-capture verification requested (Batch 6)

1. **`Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`** (HIGH priority) — Capture a real `PATCH .../virtualMachines/{vmName}` attaching a user-assigned managed identity to verify whether `properties.requestbody` includes `identity.userAssignedIdentities` in `AzureActivity` and capture a denied `LinkedAuthorizationFailed` record.
2. **`Microsoft.OperationalInsights/workspaces/delete`** (MEDIUM priority) — Verify whether `httpRequest.url` retains the `&force=true` query parameter in exported Activity Logs.
3. **`Microsoft.KeyVault/vaults/secrets/read` (`SecretGet`)** (MEDIUM priority) — Verify exact `AzureDiagnostics` vs. resource-specific `KeyVaultAuditLogs` column mappings on real captures.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 6 (10 / 10 events) — **0 errors**.
- Progress: **Azure 60 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 7 (61–70 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; part of Azure `/goal` run.
- **Review level:** Full forensic audit of Azure Defender for Cloud, Serial Console, Service Bus, Azure SQL, and Azure Storage Activity Log records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.Security/autoProvisioningSettings/write](src/content/events/azure-microsoft-security-autoprovisioningsettings-write.md) | Retained contextual `T1685` (`defense-impairment`, preserving MMA 2024 retirement nuance vs. modern AMA/DCRs); expanded Key Fields to 6 single-focus rows; cross-linked `pricings/write`, `alertsSuppressionRules/write`, and Arc `extensions/delete`; replaced generic Source labels. |
| [Microsoft.Security/pricings/write](src/content/events/azure-microsoft-security-pricings-write.md) | Retained `T1685` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `alertsSuppressionRules/write`, `autoProvisioningSettings/write`, and `securitySolutions/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Security/securitySolutions/delete](src/content/events/azure-microsoft-security-securitysolutions-delete.md) | Retained contextual `T1685` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `pricings/write` and `alertsSuppressionRules/write`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.SerialConsole/serialPorts/connect/action](src/content/events/azure-microsoft-serialconsole-serialports-connect-action.md) | Upgraded `T1021` → **`T1021.008`** (*Direct Cloud VM Connections*, `lateral-movement` — cross-cloud parity with AWS EC2 Serial Console and GCP `ssh-serialport`); verified authentic Azure Portal `claims.appid` (`c44b4083-...`); expanded Key Fields to 6 single-focus rows; cross-linked `virtualMachines/runCommand/action` and `extensions/write`; replaced generic Source labels + added `T1021.008`. |
| [Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action](src/content/events/azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 single-focus rows; cross-linked `storageAccounts/listKeys/action` and `appConfiguration/listKeys/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Sql/servers/databases/delete](src/content/events/azure-microsoft-sql-servers-databases-delete.md) | Retained contextual `T1485` (`impact`); expanded Key Fields to 6 single-focus rows; cross-linked `locks/delete`, `databases/export/action`, and `backupprotecteditems/delete`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Sql/servers/databases/export/action](src/content/events/azure-microsoft-sql-servers-databases-export-action.md) | Retained `T1213.006`, `T1537` (`collection`, `exfiltration`); expanded Key Fields to 6 single-focus rows (explicitly noting credential redaction/omission in `properties.requestbody`); cross-linked `databases/delete` and `CopyBlob`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Storage/storageAccounts/blobServices/containers/delete](src/content/events/azure-microsoft-storage-storageaccounts-blobservices-containers-delete.md) | Retained contextual `T1485` (`impact`); expanded Key Fields to 6 single-focus rows; cross-linked `locks/delete`, `storageAccounts/delete`, and `CopyBlob`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Storage/storageAccounts/delete](src/content/events/azure-microsoft-storage-storageaccounts-delete.md) | Retained `T1485` (`impact`); expanded Key Fields to 6 single-focus rows; cross-linked `locks/delete`, `containers/delete`, and `storageAccounts/listKeys/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Microsoft.Storage/storageAccounts/listKeys/action](src/content/events/azure-microsoft-storage-storageaccounts-listkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 single-focus rows; cross-linked `regenerateKey/action`, `CopyBlob`, and `storageAccounts/delete`; replaced generic Source labels + added Activity Log schema doc. |

### Lab-capture verification requested (Batch 7)

1. **`Microsoft.Sql/servers/databases/export/action`** (HIGH priority) — Verify whether `properties.requestbody` is omitted entirely or selectively redacted (`storageUri` preserved, `storageKey`/`administratorLoginPassword` stripped) in real Azure Activity Log captures.
2. **`Microsoft.Security/pricings/write`** (MEDIUM priority) — Verify whether `properties.requestbody` captures `pricingTier`, `subPlan`, and `extensions[]` on modern `2024-01-01` API calls.
3. **`Microsoft.SerialConsole/serialPorts/connect/action`** (LOW priority) — Verify exact `resourceId` suffix (`serialPorts/0`) and `operationName.value` in real Azure Serial Console Activity Log captures.

### Validation performed

- Ran `validate_azure_audit.mjs` across Batch 7 (10 / 10 events) — **0 errors**.
- Progress: **Azure 70 / 79 audited**.


---

## 2026-11-29 — Full Audit Pass 2: Azure Batch 8 (71–79 of 79)

- **Branch:** `content/full-event-audit`
- **Status:** Local audit edits on branch; completes Pass-2 forensic audit across all 79 existing Azure & Entra ID events.
- **Review level:** Full forensic audit of Azure Storage, Azure Web/Functions, Azure Authorization, Azure Key Vault, and Entra ID Audit records against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). Synthetic samples only; no live lab captures performed.

### Scope and substantive changes

| Event | Substantive corrections |
| --- | --- |
| [Microsoft.Storage/storageAccounts/regenerateKey/action](src/content/events/azure-microsoft-storage-storageaccounts-regeneratekey-action.md) | Retained `T1552`, `T1531` (`credential-access`, `impact`); expanded Key Fields to 6 single-focus rows; cross-linked `storageAccounts/listKeys/action` and `CopyBlob`; replaced generic Source labels + added Activity Log schema doc. |
| [Storage Analytics Logging Disabled (SetBlobServiceProperties)](src/content/events/azure-microsoft-storage-storageaccounts-stoplogging-action.md) | **Eliminated final non-native `OTHER_JSON` fixture**: replaced fabricated configuration-summary JSON with a genuine synthetic `StorageBlobLogs` (`StorageWrite`, `OperationName: SetBlobServiceProperties`) diagnostic sample while keeping the slug intact and explicitly noting `Microsoft.Storage/storageAccounts/stopLogging/action` is not a real ARM operation (and modern Azure Monitor logging is impaired via `Microsoft.Insights/diagnosticSettings/delete` or `/write`); unlocked 3-tab Azure Storage Quick Hunt (`Fields`, `Sentinel KQL`, `Splunk`); expanded Key Fields to 6 rows; cross-linked `diagnosticSettings/delete`, `CopyBlob`, `listKeys`, and `containers/delete`. |
| [Microsoft.Web/sites/host/listKeys/action](src/content/events/azure-microsoft-web-sites-host-listkeys-action.md) | Retained `T1552` (`credential-access`); expanded Key Fields to 6 single-focus rows; cross-linked `storageAccounts/listKeys/action` and `appConfiguration/listKeys/action`; replaced generic Source labels + added Activity Log schema doc. |
| [Reset User Password](src/content/events/azure-reset-user-password.md) | Retained `T1098` (`persistence`); modernized CLI user-agent (removed leaked `-aws-` kernel and `AZURECLI/2.56.0` → `azure` / `2.67.0`); expanded Key Fields to 6 single-focus rows; cross-linked `Admin Registered Security Info`, `Update User Authentication Methods`, and `Disable Strong Authentication`; replaced generic Source labels + added Graph `directoryAudit`. |
| [Update Conditional Access Policy](src/content/events/azure-update-conditional-access-policy.md) | Retained `T1556.009` (`defense-impairment`, `azure-entra-to-secrets` Attack Path anchor); verified all 4 built-in Entra directory-role template GUIDs in `includeRoles`; modernized Chrome `121` → `131`; expanded Key Fields to 6 single-focus rows; cross-linked `Update Named Location` and `Disable Strong Authentication`; replaced generic Source labels. |
| [Update Named Location](src/content/events/azure-update-named-location.md) | **Fixed malformed service & comma-broken tag URL**: normalized `service: Azure - Conditional Access, Named Locations` → **`Azure - Microsoft Entra ID`** and `tags: ["Azure", "Conditional Access, Named Locations"]` → **`["Azure", "Microsoft Entra ID", "Conditional Access"]`** (eliminated broken `/tags/conditional-access,-named-locations/` route); normalized title casing; modernized Chrome `121` → `131`; expanded Key Fields to 6 single-focus rows; cross-linked `Update Conditional Access Policy`; replaced generic Source labels. |
| [Update Role Definition (Azure RBAC)](src/content/events/azure-update-role-definition.md) | Retained `T1098.003` (`privilege-escalation`, `persistence`); expanded Key Fields from 3 grouped rows to 6 single-focus rows; cross-linked `Add Role Definition` alongside `roleAssignments/write`; replaced generic Source labels. |
| [Update User Authentication Methods](src/content/events/azure-update-user-authentication-methods.md) | Upgraded `T1098` → **`T1098.005`** (*Device Registration*, cross-cloud parity with `Admin Registered Security Info` & AWS `EnableMFADevice`) alongside `T1556.006`, expanding tactics to `persistence`, `privilege-escalation`, `defense-impairment`; modernized Chrome `121` → `131`; expanded Key Fields to 6 single-focus rows; cross-linked `Admin Registered Security Info`, `Reset User Password`, and `Disable Strong Authentication`; replaced generic Source labels. |
| [VaultPatch](src/content/events/azure-vaultpatch.md) | **Normalized fragmented service** `Azure - Azure Key Vault` → **`Azure - Key Vault`** (`tags: ["Azure", "Key Vault"]`, unifying all 7 Key Vault events); retained `T1686.001` (`defense-impairment`); expanded Key Fields to 6 single-focus rows; cross-linked `accessPolicies/write`, `vaults/delete`, and `secrets/read`; replaced generic Source labels + added Activity Log schema doc. |

### Lab-capture verification requested (Batch 8)

1. **`Storage Analytics Logging Disabled (SetBlobServiceProperties)`** (HIGH priority) — Capture a real `StorageBlobLogs` record for `PUT .../?restype=service&comp=properties` to verify `OperationName: SetBlobServiceProperties`, `StatusCode: 202`, and `Uri` query-parameter logging.
2. **`Update User Authentication Methods`** (MEDIUM priority) — Verify whether Entra `Authentication Methods` audit logs actually emit cleartext `PhoneNumber` in `additionalDetails` or redact/mask phone digits in current tenants.
3. **`Update Conditional Access Policy` & `Update Named Location`** (MEDIUM priority) — Verify `ConditionalAccessPolicy` and `ipRanges`/`isTrusted` `modifiedProperties` JSON structure in Microsoft Graph vs. Log Analytics `AuditLogs`.
4. **`VaultPatch` (`Microsoft.KeyVault/vaults/write`)** (LOW priority) — Verify `localizedValue: VaultPatch` vs. `Create or Update Key Vault` and `properties.requestbody` inclusion on real `PATCH` updates.

### Validation performed

- Ran `validate_azure_audit.mjs` across **all 79 / 79 Azure events** — **0 errors**.
- Progress: **Azure 79 / 79 audited (100%)**.

---

## 2026-11-29 — Master Azure Pass-2 Audit Summary, Lab-Capture Queue & Azure/Entra ID Gap-Analysis Report

### 1. Pass-2 Azure Audit Summary (79 / 79 Events Complete)

All **79 existing Azure & Microsoft Entra ID event records** have been forensically audited against Microsoft Learn REST/Graph/Monitor documentation and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`), with every existing filename and public URL preserved:

- **Eliminated 100% of empty ATT&CK mappings (7 → 0):** Restored authoritative, accurately contextualized MITRE v19.1 mappings across all 7 previously unmapped (invisible-on-Matrix) Azure pages:
  - `Add Verified Domain` → `T1484.002` (`defense-impairment`, `privilege-escalation`, contextual federation prerequisite)
  - `Microsoft.Automation/automationAccounts/credentials/read` → `T1526` (`discovery`, metadata enumeration)
  - `Microsoft.Automation/automationAccounts/webhooks/action` → `T1546` (`persistence`, precursor `generateUri`)
  - `Microsoft.Compute/sshPublicKeys/write` → `T1098.004` (`persistence`, `privilege-escalation`, cross-cloud parity with AWS `CreateKeyPair`/`ImportKeyPair`)
  - `Microsoft.Compute/virtualMachines/write` → `T1578.002` (`defense-impairment`, cross-cloud parity with AWS `RunInstances` & GCP `compute.instances.insert`)
  - `Microsoft.KeyVault/vaults/certificates/read` (`CertificateGet`) → `T1526` (`discovery`, public cert/backing-secret ref discovery)
  - `Microsoft.KeyVault/vaults/keys/read` (`KeyGet`) → `T1526` (`discovery`, public key/metadata discovery)
- **Eliminated 100% of `OTHER_JSON` Quick Hunt failures (3 → 0):**
  - `Microsoft.Automation/automationAccounts/credentials/read`: confirmed ARM `GET` reads emit no default Azure Activity Log; removed fabricated non-native JSON so the page renders an honest unlogged-API notice and guides defenders to Automation `AuditEvent` diagnostic logs.
  - `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`: confirmed linked-scope RBAC permission has no standalone Activity Log event; replaced fabricated `{method, url, body}` snippet with a genuine synthetic host-resource `Microsoft.Compute/virtualMachines/write` Activity Log sample (matching AWS `PassRole`) with 4-tab Quick Hunt.
  - `Storage Analytics Logging Disabled (SetBlobServiceProperties)`: confirmed `stopLogging/action` is nonexistent in ARM; replaced configuration-summary blob with a genuine `StorageBlobLogs` `SetBlobServiceProperties` diagnostic sample unlocking 3-tab Quick Hunt.
- **High-impact forensic JSON & claims bug fixes:**
  - Fixed **future-dated Entra JWT claims (`iat`/`nbf`/`exp` 4 days ahead of `eventTimestamp` with bogus 24.6h TTL)** in `Microsoft.Insights/diagnosticSettings/delete` and `Microsoft.Insights/metricAlerts/delete` (and added an automated JWT chronology check to `validate_azure_audit.mjs`).
  - Removed **invalid Azure RBAC role GUIDs erroneously placed in Entra JWT `claims.wids`** on `Microsoft.Authorization/roleAssignments/delete` (`18d7d88d-...` User Access Administrator) and `Microsoft.Insights/diagnosticSettings/delete` (`f58310d9-...` RBAC Administrator).
  - Fixed **Entra `id` GUID mismatch** against `correlationId` in `Add Member To Role`.
  - Fixed **1-day `.NET ticks` mismatch** in `Microsoft.Authorization/roleAssignments/write` (`639118829225172938` → `639119693225172938`).
  - Scrubbed all **leaked AWS Linux kernel strings (`-aws-`) and stale `AZURECLI/2.56.0` / Chrome `121` user-agents** across Entra Audit, Key Vault `AuditEvent`, and `StorageBlobLogs` records.
- **Cross-cloud MITRE ATT&CK v19.1 upgrades:**
  - `Add Federated Identity Credential`: added `T1484.002` (`privilege-escalation`, `defense-impairment`) alongside `T1098.001`.
  - `Admin Registered Security Info` & `Update User Authentication Methods`: upgraded `T1098` → `T1098.005` (*Device Registration*) alongside `T1556.006`.
  - `Disable Strong Authentication`: added `defense-impairment` alongside `persistence` (`T1556.006`).
  - `Microsoft.Automation/automationAccounts/jobs/write`: added `T1651` alongside `T1072`.
  - `Microsoft.ContainerService/managedClusters/runCommand/action`: added `T1609` (*Container Administration Command*) alongside `T1059`.
  - `Microsoft.KeyVault/vaults/accessPolicies/write`: upgraded `T1098` → `T1098.003` (*Additional Cloud Roles*).
  - `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`: upgraded `T1098` → `T1098.003`, `T1548`.
  - `Microsoft.SerialConsole/serialPorts/connect/action`: upgraded `T1021` → `T1021.008` (*Direct Cloud VM Connections*).
- **Service & UX hygiene across all 79 files:**
  - Consolidated **27 fragmented Azure service labels → 23 clean services** (`Azure - Azure Key Vault` → `Azure - Key Vault`; `Azure - Azure Blob Storage` → `Azure - Azure Storage`; `Azure - Container Service` → `Azure - AKS`; `Azure - Conditional Access, Named Locations` → `Azure - Microsoft Entra ID` + eliminated broken comma tag URL).
  - Expanded all **78 thin/comma-grouped `Key Fields` tables** to 4–7 single-focus rows for Log Inspector click-to-spotlight precision (and fixed copy-paste Key Fields error on `groups/members/update`).
  - Replaced every generic `[Microsoft documentation]` Sources label across all 79 files with descriptive page titles and added clickable internal `/events/` cross-links throughout.
  - Verified all 4 `azure-entra-to-secrets` Attack Path anchors (`Update Conditional Access Policy`, `roleAssignments/write`, `KeyVault/vaults/secrets/read`, `diagnosticSettings/delete`).

### 2. Master Prioritized Azure Lab-Capture Verification List

Because Pass 2 is a **primary-documentation forensic audit** (synthetic samples only; no live Azure/Entra tenant mutations performed), the following prioritized items should be verified against real captured Azure Monitor / Microsoft Entra logs in a lab subscription:

#### HIGH Priority (Schema, Routing, or Redaction Uncertainty)
1. **`Add Federated Identity Credential`** — Confirm real Entra `activityDisplayName` (`Update application - Certificates and secrets management` vs. dedicated string) and `FederatedIdentityCredentials` `modifiedProperties` JSON on `POST /applications/{id}/federatedIdentityCredentials`.
2. **`Add Eligible Member To Role In PIM Completed`** — Confirm `loggedByService: PIM`, exact permanent/timebound `activityDisplayName` suffixes, and `modifiedProperties` keys (`Assignment.Scope`, `Assignment.IsPermanent`).
3. **`Microsoft.Authorization/elevateAccess/action`** — Confirm tenant-level Directory Activity routing into Log Analytics `AzureActivity` (`subscriptionId: ""`) alongside Entra's companion `User elevated access` audit record.
4. **`CopyBlob` & `SetBlobServiceProperties` (`StorageBlobLogs`)** — Capture live cross-account `CopyBlob` and `PUT .../?restype=service&comp=properties` records to verify `SourceUri`/`DestinationUri` population, SAS query-string scrubbing, `StatusCode: 202`, and `RequesterTenantId` vs. Log Analytics `TenantId`.
5. **`Microsoft.Automation/automationAccounts/credentials/read`** — Capture Azure Automation `AuditEvent` diagnostic logs (`AzureDiagnostics`) during ARM credential GET and runtime `Get-AutomationPSCredential` execution to confirm whether diagnostic telemetry logs metadata reads.
6. **`Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`** — Capture real `PATCH .../virtualMachines/{vmName}` attaching a user-assigned managed identity to verify `properties.requestbody` inclusion in `AzureActivity` and capture a denied `LinkedAuthorizationFailed` error payload.
7. **`Microsoft.Compute/virtualMachines/runCommand/action`** — Verify whether `AzureActivity` logs `properties.requestbody` (`commandId`, `script` array) in cleartext or omits/redacts script bodies in default diagnostic exports.
8. **`Microsoft.Sql/servers/databases/export/action`** — Verify whether `properties.requestbody` preserves `storageUri` while stripping `storageKey` and `administratorLoginPassword`, or omits `requestbody` completely.

#### MEDIUM Priority (Payload Serialization & Export Variance)
9. **`Microsoft.Authorization/roleDefinitions/write` & `roleAssignments/write` / `delete`** — Confirm `properties.requestbody` and `properties.responseBody` presence across Activity Log JSON vs. `AzureActivity` Log Analytics table exports.
10. **`Admin Registered Security Info` & `Update User Authentication Methods`** — Confirm `additionalDetails` key naming (`UserAgent` vs. `User-Agent`, `AuthenticationMethod`) and whether real tenants redact/omit `PhoneNumber` digits.
11. **`Consent To Application`** — Verify `ConsentAction.Permissions` and `ConsentContext.*` string serialization across user consent vs. tenant-wide admin consent (`AllPrincipals`).
12. **`Microsoft.Directory/servicePrincipals/credentials/update`** — Verify exact `KeyDescription` string format for password vs. X.509 certificate credentials.
13. **`Microsoft.Compute/disks/beginGetAccess/action` & `snapshots/beginGetAccess/action`** — Verify `properties.requestbody` (`access`, `durationInSeconds`, `getSecureVMGuestStateSAS`) and follow-up async completion record after HTTP `202`.
14. **`Microsoft.Compute/virtualMachines/extensions/write` & AKS `runCommand/action`** — Verify `properties.requestbody` capture (`settings.fileUris`, `command`) vs. omission of `protectedSettings` / cluster tokens.
15. **Key Vault `AuditEvent` (`SecretGet`, `SecretDelete`, `CertificateGet`, `KeyGet`) & `accessPolicies/write`** — Verify `AzureDiagnostics` vs. resource-specific `KeyVaultAuditLogs` schemas (`identity.claim` keys, uppercase `resourceId`) and `operationKind` (`add`/`replace`/`remove`) in Activity Log URLs.
16. **`Microsoft.OperationalInsights/workspaces/delete` & `Microsoft.Security/pricings/write`** — Verify `&force=true` URL query preservation on workspace delete and modern `2024-01-01` `subPlan`/`extensions[]` body logging on Defender pricing writes.
17. **`Update Conditional Access Policy` & `Update Named Location`** — Verify `ConditionalAccessPolicy` and `ipRanges`/`isTrusted` `modifiedProperties` formatting in Graph vs. Log Analytics `AuditLogs`.

#### LOW Priority (Minor Field Formatting Verification)
18. **`Add App Role Assignment To Service Principal`** — Verify whether `targetResources[]` emits a second entry for the resource service principal (`resourceId`).
19. **`Microsoft.Automation/automationAccounts/webhooks/action`** — Verify `operationName.value` and `httpRequest.url` on `POST .../webhooks/generateUri`.
20. **`Microsoft.SerialConsole/serialPorts/connect/action` & `VaultPatch`** — Verify `serialPorts/0` `resourceId` suffix and `localizedValue: VaultPatch` vs. `Create or Update Key Vault`.

---

### 3. Comprehensive Azure & Microsoft Entra ID Gap-Analysis Report

#### Current Azure Coverage Snapshot (Post Pass-2 Audit)
- **79 Azure events** spanning **23 services** and **32 unique ATT&CK v19.1 techniques**, across **52 Azure Activity Log**, **20 Entra ID Audit Log**, **4 Key Vault `AuditEvent` Diagnostic**, **2 `StorageBlobLogs`**, and **1 unlogged ARM `GET`** records.
- **Tactic distribution (10 / 12 covered — 2 tactics at ZERO!):**
  - Persistence: 25 | Defense Impairment: 25 | Privilege Escalation: 19 | Credential Access: 12 | Impact: 12 | Execution: 5 | Collection: 4 | Discovery: 3 | Exfiltration: 2 | Lateral Movement: 1 | **Initial Access: 0** | **Stealth: 0**.
- **Critical Architectural Blind Spots (0 events today):**
  1. **Microsoft Entra ID Sign-In Logs** (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`) — zero visibility into interactive logins, device-code phishing, token replay, service-principal credential use, or IMDS managed-identity token issuance (leaving **Initial Access** and **Stealth** completely empty!).
  2. **Microsoft Graph Activity Logs (`MicrosoftGraphActivityLogs`)** — zero visibility into AzureHound / ROADtools / GraphRunner identity reconnaissance or M365 Graph data harvesting (`GET /users`, `GET /messages`, `GET /files`).
  3. **Entra Domain Federation & Cross-Tenant Access** (`Set federation settings on domain`, `Set domain authentication`, `Update cross-tenant access policy`, `Delete conditional access policy`).
  4. **Entra PIM Activation & Policy Weakening** (`Add member to role completed (PIM activation)`, `Update role setting in PIM`).
  5. **Azure Policy & Management Group Governance** (`Microsoft.Authorization/policyAssignments/delete`, `policyExemptions/write`, `managementGroups/write` — parity with AWS Organizations SCP & GCP Org Policy).
  6. **Microsoft Sentinel SIEM Tampering** (`Microsoft.SecurityInsights/alertRules/delete`, `automationRules/delete`, `dataConnectors/delete`).
  7. **AKS Kubernetes Audit Logs (`kube-audit` / `kube-audit-admin`)** — zero pod-level execution, RBAC binding, or cluster secret reads (parity with AWS EKS & GCP GKE).
  8. **Azure Serverless, PaaS & ARM Deployment Execution** (Azure Functions / App Service code deployment & Kudu, Logic Apps, Container Instances, ARM Deployment Scripts).
  9. **Azure Resource Graph & Storage Data-Plane Exfiltration / SAS Minting** (`Microsoft.ResourceGraph/resources/action`, `StorageBlobLogs` `GetBlob`, `listAccountSas/action` / `listServiceSas/action`, `storageAccounts/write` firewall/public-access weakening, Key Vault `SecretList` & `SecretPurge`).

> [!NOTE]
> Adding `SigninLogs` / `AADServicePrincipalSignInLogs` / `MicrosoftGraphActivityLogs` / AKS `kube-audit` events in a future Tier-1 expansion will also benefit from a small, targeted extension to `src/utils/logInspector.ts` so Quick Hunt emits exact `SigninLogs`, `AADServicePrincipalSignInLogs`, `MicrosoftGraphActivityLogs`, and `AKSAuditAdmin` Sentinel KQL queries automatically.

#### Tier 1 — Critical Gaps (30 Highest-Value Azure & Entra ID Events to Add Next)

| # | Proposed Event (`Log Source` / Operation) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- | --- |
| 1 | **`SigninLogs` — Interactive User Sign-In (Device Code / Legacy Auth / MFA Anomaly)** (`Entra SignInLogs`) | `initial-access`, `stealth`, `credential-access` (`T1078.004`, `T1528`) | Anchors empty Azure **Initial Access** and **Stealth** columns; captures user authentication, device-code phishing (`authenticationProtocol: deviceCode`), Conditional Access outcome, and risk signals (parity with AWS `ConsoleLogin`). |
| 2 | **`AADNonInteractiveUserSignInLogs` — Token Refresh / Replay Anomaly** (`Entra NonInteractiveSignInLogs`) | `initial-access`, `stealth`, `lateral-movement` (`T1078.004`, `T1550.001`) | Detects stolen refresh-token / PRT replay from anomalous IPs, ASNs, or FOCI clients (`tokenIssuerType`, `originalTransferMethod`, `sessionId`) without interactive prompts. |
| 3 | **`AADServicePrincipalSignInLogs` — Workload Identity Authentication** (`Entra ServicePrincipalSignInLogs`) | `initial-access`, `stealth` (`T1078.004`, `T1550.001`) | Closes the critical blind spot after `Add Service Principal Credentials` or `Add Federated Identity Credential` — proves actual secret, certificate, or federated OIDC token exchange! |
| 4 | **`AADManagedIdentitySignInLogs` — Managed Identity Token Issuance** (`Entra ManagedIdentitySignInLogs`) | `credential-access`, `privilege-escalation`, `stealth` (`T1528`, `T1078.004`) | Directly follows `userAssignedIdentities/assign/action` — records when a VM, Function, or Automation Account exchanges IMDS tokens for ARM/Graph/Key Vault access. |
| 5 | **`Set federation settings on domain` / `Set domain authentication`** (`Entra AuditLogs`) | `defense-impairment`, `privilege-escalation`, `persistence` (`T1484.002`, `T1556`) | Direct follow-up to `Add Verified Domain` — configuring a malicious SAML/WS-Fed IdP signing certificate enables Golden SAML / federated domain backdooring (parity with AWS `CreateSAMLProvider`). |
| 6 | **`Update cross-tenant access policy`** (`Entra AuditLogs`) | `defense-impairment`, `persistence`, `initial-access` (`T1484.002`, `T1556`) | Weakening B2B inbound/outbound trust or trusting external MFA/device claims from an attacker-controlled Entra tenant. |
| 7 | **`Delete conditional access policy`** (`Entra AuditLogs`) | `defense-impairment` (`T1556.009`) | Outright removal of MFA/device-compliance Conditional Access policies (companion to `Update Conditional Access Policy`). |
| 8 | **`Add member to role completed (PIM activation)`** (`Entra AuditLogs`) | `privilege-escalation` (`T1098.003`, `T1548`) | Records actual just-in-time activation of Global Admin / Privileged Role Admin eligibility (closes the gap after `Add Eligible Member To Role In PIM Completed`). |
| 9 | **`Update role setting in PIM`** (`Entra AuditLogs`) | `defense-impairment`, `privilege-escalation` (`T1556.006`, `T1685`) | Weakening PIM activation guardrails (disabling MFA-on-activation, removing approval requirements, or extending max activation duration). |
| 10 | **`Update application - Certificates and secrets management` (Client Secret / Cert Added)** (`Entra AuditLogs`) | `persistence`, `privilege-escalation` (`T1098.001`) | Dedicated page for password/X.509 secret backdooring on an Entra **Application Registration** object (distinct from `Add service principal credentials` and federated credentials). |
| 11 | **`Register device` / `Add registered owner to device`** (`Entra AuditLogs`) | `persistence`, `privilege-escalation`, `defense-impairment` (`T1098.005`) | Enrolling a rogue Entra Joined / Registered device to satisfy device-based Conditional Access or obtain a Primary Refresh Token (PRT). |
| 12 | **`MicrosoftGraphActivityLogs` — Directory & Role Reconnaissance (`GET /users`, `/servicePrincipals`, `/roleAssignments`)** (`MicrosoftGraphActivityLogs`) | `discovery` (`T1087.004`, `T1069.003`) | Captures AzureHound, ROADrecon, and GraphRunner directory enumeration bursts — Azure's direct equivalent of AWS `GetAccountAuthorizationDetails` and GCP `SearchAllIamPolicies`. |
| 13 | **`Microsoft.ResourceGraph/resources/action`** (`AzureActivity` / Resource Graph) | `discovery` (`T1580`) | Single-call subscription/tenant-wide Azure resource and RBAC inventory query used heavily by cloud recon tooling (parity with GCP `SearchAllResources`). |
| 14 | **`Microsoft.Authorization/policyAssignments/delete`** (`AzureActivity`) | `defense-impairment` (`T1685`) | Deleting Azure Policy security guardrails (for example, denying public storage, enforcing Defender/AMA deployment, or restricting allowed VM SKUs) — parity with AWS SCP `DetachPolicy` & GCP `OrgPolicy.DeletePolicy`. |
| 15 | **`Microsoft.Authorization/policyExemptions/write`** (`AzureActivity`) | `defense-impairment` (`T1685`) | Stealthier alternative to policy deletion — carving out specific subscriptions, resource groups, or resources from Azure Policy enforcement. |
| 16 | **`Microsoft.SecurityInsights/alertRules/delete`** (`AzureActivity` / Sentinel) | `defense-impairment` (`T1685`) | Deleting Microsoft Sentinel scheduled/NRT analytics detection rules to blind the SOC during an intrusion. |
| 17 | **`Microsoft.SecurityInsights/dataConnectors/delete`** (`AzureActivity` / Sentinel) | `defense-impairment` (`T1685.002`) | Disconnecting Entra ID, Defender, or Azure Activity telemetry feeds from Microsoft Sentinel. |
| 18 | **`Microsoft.Web/sites/config/write` & `publishxml/action`** (`AzureActivity` / App Service & Functions) | `execution`, `persistence`, `credential-access` (`T1648`, `T1552`, `T1546`) | Deploying malicious serverless code, reading `appSettings` secrets, or downloading FTP/Kudu publishing credentials on Azure Functions & App Services (parity with AWS Lambda `CreateFunction`/`UpdateFunctionCode` & GCP Cloud Functions). |
| 19 | **`Microsoft.Logic/workflows/write`** (`AzureActivity` / Logic Apps) | `execution`, `persistence`, `privilege-escalation` (`T1648`, `T1546`, `T1548`) | Creating or trojanizing an Azure Logic App workflow with HTTP triggers and an attached privileged Managed Identity or OAuth API connection. |
| 20 | **`Microsoft.ContainerInstance/containerGroups/write`** (`AzureActivity` / ACI) | `execution`, `defense-impairment`, `impact` (`T1610`, `T1578.002`, `T1496.001`) | Launching serverless containers for cryptojacking, C2, or VNet-injected internal scanning with an attached Managed Identity (parity with AWS ECS `RunTask` & GCP Cloud Run `CreateService`). |
| 21 | **`Microsoft.Resources/deployments/write` (ARM/Bicep Deployment & `deploymentScripts`)** (`AzureActivity`) | `execution`, `persistence` (`T1072`, `T1651`) | Deploying malicious ARM/Bicep templates or `Microsoft.Resources/deploymentScripts` containers running arbitrary PowerShell/CLI code under an attached Managed Identity (parity with AWS CloudFormation `CreateStack`). |
| 22 | **AKS `kube-audit-admin`: `pods/exec` (`create`)** (`AzureDiagnostics` / `AKSAuditAdmin`) | `execution`, `lateral-movement` (`T1609`) | Interactive `kubectl exec` into running AKS pods (first AKS Kubernetes API audit event; parity with AWS ECS `ExecuteCommand` & GCP GKE `pods.exec.create`). |
| 23 | **AKS `kube-audit-admin`: `clusterrolebindings` (`create`)** (`AzureDiagnostics` / `AKSAuditAdmin`) | `persistence`, `privilege-escalation` (`T1098.006`) | Binding `cluster-admin` or privileged Kubernetes RBAC inside AKS (parity with AWS EKS `AssociateAccessPolicy` & GCP GKE `clusterrolebindings.create`). |
| 24 | **`StorageBlobLogs` — `GetBlob`** (`StorageBlobLogs` / `StorageRead`) | `collection` (`T1530`) | Foundational Azure Blob Storage object read signal for data exfiltration detection (parity with AWS `s3:GetObject` & GCP `storage.objects.get`). |
| 25 | **`Microsoft.Storage/storageAccounts/listAccountSas/action` & `listServiceSas/action`** (`AzureActivity`) | `credential-access`, `collection` (`T1552`, `T1530`) | Minting long-lived Account or Service SAS tokens via ARM without calling `listKeys` — bypasses alerts tuned solely on `listKeys/action`. |
| 26 | **`Microsoft.Storage/storageAccounts/write` (Public Blob Access / Firewall / SharedKey Weakening)** (`AzureActivity`) | `defense-impairment`, `exfiltration` (`T1686.001`, `T1537`) | Enabling `allowBlobPublicAccess: true`, re-enabling `allowSharedKeyAccess: true`, or flipping `networkAcls.defaultAction` to `Allow` (companion to Key Vault `VaultPatch` & AWS S3 `PutBucketPublicAccessBlock`). |
| 27 | **`Microsoft.KeyVault/vaults/secrets/read` companion: `SecretList` & `SecretPurge`** (`AzureDiagnostics` / Key Vault `AuditEvent`) | `discovery`, `impact` (`T1526`, `T1485`, `T1490`) | `SecretList` captures secret enumeration bursts prior to `SecretGet` (parity with AWS/GCP `ListSecrets`); `SecretPurge` captures irreversible post-delete destruction of soft-deleted secrets. |
| 28 | **`Microsoft.Compute/snapshots/write`** (`AzureActivity`) | `collection`, `defense-impairment` (`T1530`, `T1578.001`) | Creating a managed-disk snapshot (the step directly preceding `snapshots/beginGetAccess/action` — parity with AWS `CreateSnapshot` & GCP `compute.snapshots.insert`). |
| 29 | **`Microsoft.Sql/servers/firewallRules/write`** (`AzureActivity` / Azure SQL) | `defense-impairment` (`T1686.001`) | Adding permissive `0.0.0.0`–`255.255.255.255` or attacker IP rules on Azure SQL logical servers prior to data extraction (parity with AWS RDS `ModifyDBInstance` & GCP Cloud SQL). |
| 30 | **`Microsoft.Network/bastionHosts` / `Microsoft.Compute/virtualMachines/login` (Azure Bastion / Entra SSH)** (`AzureActivity` / `BastionAuditLogs`) | `lateral-movement` (`T1021.008`) | Out-of-band browser/native SSH/RDP tunneling into private-subnet VMs without public IPs (parity with AWS SSM `StartSession` & GCP IAP `AuthorizeUser`). |

#### Tier 2 — High-Value Gaps (Entra Governance, Key Vault Crypto, Sentinel Automation, Hybrid & Databases)

| Proposed Event (`Log Source` / Operation) | Primary ATT&CK v19.1 Mapping | Why It Should Be Added |
| --- | --- | --- |
| **`Microsoft.KeyVault/vaults/keys/decrypt` (`KeyDecrypt` / `KeyUnwrap`)** (`Key Vault AuditEvent`) | `credential-access`, `collection` (`T1555.006`) | Detects cryptographic misuse of CMEK / data-encryption keys via Key Vault data plane (distinct from metadata-only `KeyGet`). |
| **`Microsoft.KeyVault/vaults/write` (`enableRbacAuthorization` / `enablePurgeProtection`)** (`AzureActivity`) | `defense-impairment`, `persistence` (`T1098.003`, `T1685`) | Switching a vault between Access Policy and Azure RBAC models to bypass existing access controls or review assumptions. |
| **`Microsoft.Authorization/managementGroups/write` & `subscriptions/write`** (`AzureActivity`) | `privilege-escalation`, `defense-impairment` (`T1098.003`, `T1685`) | Moving a subscription out of a guarded Management Group to escape inherited Azure Policies or Defender/Sentinel governance. |
| **`Microsoft.SecurityInsights/automationRules/delete` & `watchlists/delete`** (`AzureActivity` / Sentinel) | `defense-impairment` (`T1685`) | Disabling automated SOAR containment playbooks or alert enrichment watchlists inside Microsoft Sentinel. |
| **`Microsoft.Authorization/denyAssignments` / `Microsoft.Insights/diagnosticSettings/write`** (`AzureActivity`) | `defense-impairment` (`T1685.002`) | Stealthy modification of existing diagnostic settings (removing `Administrative` / `Security` categories or redirecting to an attacker workspace without triggering `diagnosticSettings/delete`). |
| **`Microsoft.ContainerRegistry/registries/importImage/action` & `ContainerRegistryRepositoryEvents` (`Push`)** (`AzureActivity` / `ACR`) | `persistence`, `initial-access` (`T1525`) | Pushing or importing backdoored container images into ACR consumed by AKS/App Service/ACI (parity with AWS ECR `PutImage`). |
| **`Microsoft.Sql/servers/administrators/write`** (`AzureActivity` / Azure SQL) | `privilege-escalation`, `persistence` (`T1098.003`) | Replacing the Azure SQL logical server's Microsoft Entra Administrator with an attacker-controlled user, group, or service principal. |
| **`Microsoft.DocumentDB/databaseAccounts/listKeys/action` & `listConnectionStrings/action`** (`AzureActivity` / Cosmos DB) | `credential-access` (`T1552`) | Retrieving Cosmos DB master read-write keys / connection strings (high-value data plane credential harvest). |
| **`Microsoft.HybridCompute/machines/extensions/write` (Arc Run Command / Custom Script)** (`AzureActivity` / Azure Arc) | `execution`, `lateral-movement` (`T1651`, `T1072`) | Executing arbitrary scripts from Azure control plane onto on-premises or AWS/GCP servers enrolled in Azure Arc (major cloud-to-on-prem pivot!). |
| **`Update authorization policy` & `Update consent policy`** (`Entra AuditLogs`) | `defense-impairment`, `persistence` (`T1556`, `T1098`) | Loosening tenant-wide guest invitation rules, default user app-registration permissions, or user OAuth consent restrictions. |
| **`Microsoft.Web/sites/extensions/write` / `Kudu` SCM deployment** (`AzureActivity` / App Service) | `execution`, `persistence` (`T1648`, `T1505.003`) | Installing malicious site extensions or triggering zip/Kudu deployments to execute code inside App Services & Functions with Managed Identity access. |
| **`Microsoft.RecoveryServices/vaults/backupconfig/write` (Disable Soft-Delete / Security Settings)** (`AzureActivity` / Azure Backup) | `impact`, `defense-impairment` (`T1490`, `T1685`) | Weakening Recovery Services vault soft-delete or security PIN settings before deleting backup items (classic ransomware precursor). |

#### Tier 3 — Emerging & Specialized Gaps

- **Azure AI Foundry / Azure OpenAI & Machine Learning (`Microsoft.CognitiveServices/accounts/listKeys/action`, `Microsoft.MachineLearningServices/workspaces/computes/write`):** Harvesting OpenAI API keys (`T1552`), spinning up GPU ML compute instances (`T1496.001`), or executing notebooks under privileged ML Managed Identities (`T1548`).
- **Azure Data Factory & Synapse Analytics (`Microsoft.DataFactory/factories/pipelines/createRun/action`, `linkedservices/write`):** Abusing Self-Hosted Integration Runtimes (SHIR) to pivot into on-premises networks and extract linked-service credentials (`T1072`, `T1552`).
- **Azure DevOps Audit Logs (`Pipelines`, `Library.VariableGroup`, `ServiceConnection`):** Backdooring CI/CD pipelines and Federated Service Connections that hold subscription `Owner`/`Contributor` roles into Azure.
- **Azure Firewall & Route Tables (`Microsoft.Network/azureFirewalls/write`, `routeTables/routes/write`):** Modifying UDRs (`0.0.0.0/0` next-hop) or Azure Firewall policy rules to bypass hub inspection (`T1599`, `T1686.001`).
- **Entra Connect / Hybrid Sync Abuse (`Set-ADSync` / `Update synchronization` / `On-Premises Directory Synchronization Service Account`):** Detecting Seamless SSO (`AZUREADSSOACC`) tampering, PTA agent registration (`Add/Update agent`), and password hash sync abuse in hybrid estates.
- **Microsoft 365 Unified Audit Log Boundary (Optional Future Scope):** Exchange (`New-InboxRule`, `Add-MailboxPermission`, `MailItemsAccessed`), SharePoint/OneDrive (`FileDownloaded`, `SharingSet`), and Teams — tightly coupled to Entra ID compromises (`Consent To Application`, `SigninLogs`), worth deciding explicitly whether M365 stays out of IaaS/Entra scope or joins as a dedicated future section.

### 4. Final Build & All-322-Event Validation

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **481 static pages built** (Pagefind indexed 478 pages / 11,856 words; `dist/layers/azure.json` exports **32** unique ATT&CK v19.1 techniques; `dist/layers/combined.json` exports **53**). Note: `npm run build` validates content collection schemas and static generation, not a standalone TypeScript check.
- Ran `validate_azure_audit.mjs --html` across **all 79 Azure events** — **0 errors** (caught and fixed 3 internal links referencing raw filename parentheses on `azure-microsoft-compute-virtualmachines-write-(customscript).md` vs. Astro's normalized `/events/azure-microsoft-compute-virtualmachines-write-customscript/` route; confirmed 0 broken `/events/` hrefs across all built Azure HTML pages).
- Re-ran `validate_aws_audit.mjs --html` across **all 174 AWS events** — **0 errors** (zero regressions).
- Re-ran `validate_gcp_audit.mjs --html` across **all 69 GCP events** — **0 errors** (zero regressions).
- Ran `git diff --check` — **0 whitespace/EOF issues**.


---

## 2026-11-29 — Azure & Entra ID Tier-1 Catalog Expansion (30 new events: Batches A, B, C)

- **Branch:** `content/full-event-audit`
- **Status:** Added all 30 Tier-1 Azure & Microsoft Entra ID events from the 2026-11-29 Azure/Entra ID Gap-Analysis Report in 3 batches of 10 per `AGENTS.md`, extended `src/utils/logInspector.ts` with native Quick Hunt query generators for 4 newly added Azure diagnostic streams (`Entra ID Sign-In Logs`, `Microsoft Graph Activity Logs`, `AKS Kubernetes Audit`, and `Azure Bastion Audit Logs`), and updated 11 existing Azure companion pages with clickable cross-links.
- **Review level:** Authored directly to Pass-2 forensic standards against Microsoft Learn primary API/logging docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 30 samples are synthetic documentation-reviewed records; no live Azure/Entra lab captures were run.

### `src/utils/logInspector.ts` Quick Hunt Extension

- Added detection labels and multi-SIEM Quick Hunt starter queries (preserving all existing AWS, GCP, Entra Audit, Azure Activity, Storage, and Resource Diagnostic paths) for:
  - **Entra ID Sign-In Logs** (`SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`) → 4 tabs (`Fields`, `Sentinel KQL` targeting `SigninLogs` / `AADNonInteractiveUserSignInLogs` / `AADServicePrincipalSignInLogs` / `AADManagedIdentitySignInLogs`, `Splunk`, `Sigma`).
  - **Microsoft Graph Activity Logs** (`Category: MicrosoftGraphActivityLogs`) → 4 tabs (`Fields`, `Sentinel KQL` on `MicrosoftGraphActivityLogs`, `Splunk`, `Sigma`).
  - **AKS Kubernetes Audit Logs** (`Category: kube-audit-admin` / `kube-audit`) → 4 tabs (`Fields`, `Sentinel KQL` on `AKSAuditAdmin` / `AKSAudit`, `Splunk`, `Sigma`).
  - **Azure Bastion Audit Logs** (`Category: BastionAuditLogs`) → 3 tabs (`Fields`, `Sentinel KQL` on `MicrosoftAzureBastionAuditLogs`, `Splunk`).

### New Azure Batch A — Entra Sign-In Logs, Federation, Conditional Access, PIM & App Credentials (10 events)

| Event (`Log Source`) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [Entra ID Interactive User Sign-In (SigninLogs)](src/content/events/azure-entra-signinlogs-interactive.md) (`Entra SignInLogs`) | `initial-access`, `stealth`, `credential-access` / `T1078.004`, `T1528` | First Entra interactive sign-in record; anchors Azure Initial Access & Stealth; covers `deviceCode` phishing, Conditional Access evaluation, and `sessionId`. |
| [Entra ID Non-Interactive User Sign-In (AADNonInteractiveUserSignInLogs)](src/content/events/azure-entra-signinlogs-noninteractive.md) (`Entra NonInteractiveSignInLogs`) | `initial-access`, `stealth`, `lateral-movement` / `T1078.004`, `T1550.001` | Silent refresh-token / PRT replay and FOCI lateral pivots; highlights `incomingTokenType`, `sessionId` IP drift, and `uniqueTokenIdentifier`. |
| [Entra ID Service Principal Sign-In (AADServicePrincipalSignInLogs)](src/content/events/azure-entra-signinlogs-serviceprincipal.md) (`Entra ServicePrincipalSignInLogs`) | `initial-access`, `stealth`, `lateral-movement` / `T1078.004`, `T1550.001` | Workload identity auth using client secret, X.509 cert, or OIDC federation; matches `servicePrincipalCredentialKeyId` directly to credential-add audit logs. |
| [Entra ID Managed Identity Sign-In (AADManagedIdentitySignInLogs)](src/content/events/azure-entra-signinlogs-managedidentity.md) (`Entra ManagedIdentitySignInLogs`) | `credential-access`, `stealth`, `privilege-escalation` / `T1528`, `T1078.004` | IMDS/runtime token acquisition; clarifies that token issuance logs Azure fabric IP while external replay appears via `uniqueTokenIdentifier` in downstream logs. |
| [Set Federation Settings On Domain](src/content/events/azure-set-federation-settings-on-domain.md) (`Entra AuditLogs`) | `defense-impairment`, `privilege-escalation`, `persistence` / `T1484.002`, `T1556` | Converting verified domain to federated (`Set domain authentication`) or editing IdP signing certs (`Set federation settings on domain`); Golden SAML backdoor. |
| [Update Cross-Tenant Access Policy](src/content/events/azure-update-cross-tenant-access-policy.md) (`Entra AuditLogs`) | `defense-impairment`, `privilege-escalation`, `persistence` / `T1484.002`, `T1556` | Trusting external tenant MFA/device claims (`isMfaAccepted`, `isCompliantDeviceAccepted`) or expanding B2B collaboration trust. |
| [Delete Conditional Access Policy](src/content/events/azure-delete-conditional-access-policy.md) (`Entra AuditLogs`) | `defense-impairment` / `T1556.009` | Permanent removal of Conditional Access enforcement policies (`oldValue` JSON diff). |
| [Add Member To Role Completed (PIM Activation)](src/content/events/azure-pim-role-activation-completed.md) (`Entra AuditLogs` / `PIM`) | `privilege-escalation` / `T1098.003`, `T1548` | Just-in-time elevation of eligible Entra roles (`Global Administrator`, etc.) with activation window & justification context. |
| [Update Role Setting In PIM](src/content/events/azure-update-role-setting-in-pim.md) (`Entra AuditLogs` / `PIM`) | `defense-impairment` / `T1556.006`, `T1685` | Weakening PIM role activation guardrails (`ApprovalRule`, `MfaRule`, `NotificationRule`). |
| [Update Application - Certificates And Secrets Management](src/content/events/azure-update-application-certificates-and-secrets.md) (`Entra AuditLogs`) | `persistence`, `privilege-escalation` / `T1098.001` | Adding client secrets or X.509 certificates directly on `Application` registration objects (distinct from `ServicePrincipal` credentials). |

### New Azure Batch B — Device Registration, Graph/ARG Discovery, Azure Policy, Sentinel & Serverless/Container Execution (10 events)

| Event (`Log Source`) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [Add Device (Entra ID Device Registration)](src/content/events/azure-register-device.md) (`Entra AuditLogs`) | `persistence`, `privilege-escalation` / `T1098.005` | Rogue Entra Joined (`AzureAd`) or Registered (`Workplace`) device enrollment for PRT persistence and device-based CA bypass. |
| [Microsoft Graph Activity Logs - Directory Reconnaissance](src/content/events/azure-microsoftgraphactivitylogs-directory-recon.md) (`MicrosoftGraphActivityLogs`) | `discovery` / `T1087.004`, `T1069.003` | First Graph Activity log event; captures AzureHound/ROADrecon/GraphRunner read sweeps (`GET /roleManagement/directory/roleAssignments`, `/users`, `/$batch`); requires P1/P2 + opt-in Diagnostic Settings. |
| [Microsoft.ResourceGraph/resources/action](src/content/events/azure-microsoft-resourcegraph-resources-action.md) (`AzureActivity` / Resource Graph) | `discovery` / `T1580` | First Resource Graph event; cross-subscription KQL asset inventory; includes explicit telemetry caveat that ARM read-style queries may bypass subscription Activity Logs and omit KQL query bodies. |
| [Microsoft.Authorization/policyAssignments/delete](src/content/events/azure-microsoft-authorization-policyassignments-delete.md) (`AzureActivity` / Policy) | `defense-impairment` / `T1685` | First Azure Policy event; removes subscription/management-group `Deny`/`DeployIfNotExists` guardrails. |
| [Microsoft.Authorization/policyExemptions/write](src/content/events/azure-microsoft-authorization-policyexemptions-write.md) (`AzureActivity` / Policy) | `defense-impairment` / `T1685` | Stealthier scoped policy bypass carving out specific resource groups/subscriptions without deleting the parent assignment. |
| [Microsoft.SecurityInsights/alertRules/delete](src/content/events/azure-microsoft-securityinsights-alertrules-delete.md) (`AzureActivity` / Sentinel) | `defense-impairment` / `T1685` | First Microsoft Sentinel event; deletes scheduled/NRT/Fusion SIEM detection rules. |
| [Microsoft.SecurityInsights/dataConnectors/delete](src/content/events/azure-microsoft-securityinsights-dataconnectors-delete.md) (`AzureActivity` / Sentinel) | `defense-impairment` / `T1685.002` | Disconnects Sentinel telemetry connectors (Entra ID, Defender, Azure Activity), blinding SIEM ingestion. |
| [Microsoft.Web/sites/config/write](src/content/events/azure-microsoft-web-sites-config-write.md) (`AzureActivity` / Web) | `execution`, `persistence`, `credential-access` / `T1648`, `T1546`, `T1552` | App Service / Function App / Logic App Standard config writes (`WEBSITE_RUN_FROM_PACKAGE`, `appCommandLine`, `appsettings`); cross-references `config/list/action` and `publishxml/action`. |
| [Microsoft.Logic/workflows/write](src/content/events/azure-microsoft-logic-workflows-write.md) (`AzureActivity` / Logic Apps) | `execution`, `persistence`, `privilege-escalation` / `T1648`, `T1546`, `T1548` | First Logic Apps event; trojanizing Consumption workflows or Sentinel SOAR playbooks attached to privileged Managed Identities or OAuth API connections. |
| [Microsoft.ContainerInstance/containerGroups/write](src/content/events/azure-microsoft-containerinstance-containergroups-write.md) (`AzureActivity` / Container Instances) | `execution`, `defense-impairment`, `impact` / `T1610`, `T1578.002`, `T1496.001` | First ACI event; launching serverless containers for cryptojacking, EDR-evading compute, or VNet-internal pivoting with Managed Identities. |

### New Azure Batch C — ARM Deployments, AKS Audit, Storage Data Plane/SAS/Firewall, Key Vault List, Snapshots, SQL Firewall & Bastion (10 events)

| Event (`Log Source`) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [Microsoft.Resources/deployments/write](src/content/events/azure-microsoft-resources-deployments-write.md) (`AzureActivity` / ARM) | `execution` / `T1072`, `T1651` | First ARM Deployments event; covers ARM/Bicep template execution, `Microsoft.Resources/deploymentScripts` Managed Identity code execution, and `Complete` mode abuse. |
| [AKS Kubernetes Audit: pods/exec (create)](src/content/events/azure-aks-kube-audit-pods-exec.md) (`AKSAuditAdmin` / `kube-audit-admin`) | `execution` / `T1609` | First AKS Kubernetes API audit event; interactive `kubectl exec` (`ResponseStatus.code: 101`); highlights Diagnostic Settings opt-in and shell-output omission. |
| [AKS Kubernetes Audit: clusterrolebindings (create)](src/content/events/azure-aks-kube-audit-clusterrolebindings-create.md) (`AKSAuditAdmin` / `kube-audit-admin`) | `persistence`, `privilege-escalation` / `T1098.006` | Cluster-wide Kubernetes RBAC backdooring (`cluster-admin` bindings surviving ARM RBAC cleanup). |
| [GetBlob](src/content/events/azure-getblob.md) (`StorageBlobLogs` / `StorageRead`) | `collection` / `T1530` | Foundational Azure Blob Storage object download telemetry; illustrates `AccountKey` download with empty Entra requester columns and `ResponseBodySize` exfiltration sizing. |
| [Microsoft.Storage/storageAccounts/listAccountSas/action](src/content/events/azure-microsoft-storage-storageaccounts-listaccountsas-action.md) (`AzureActivity` / Storage) | `credential-access`, `collection` / `T1552`, `T1530` | Management-plane Account SAS minting bypassing `listKeys`-only alerts (notes `listServiceSas/action` and `GetUserDelegationKey`). |
| [Microsoft.Storage/storageAccounts/write](src/content/events/azure-microsoft-storage-storageaccounts-write.md) (`AzureActivity` / Storage) | `defense-impairment`, `exfiltration` / `T1686.001`, `T1537` | Weakening storage firewalls (`networkAcls.defaultAction: Allow`), `publicNetworkAccess`, `allowBlobPublicAccess`, or `allowSharedKeyAccess`; emphasizes Azure Resource Graph `ResourceChanges` diffing. |
| [Key Vault SecretList](src/content/events/azure-microsoft-keyvault-vaults-secrets-list.md) (`Key Vault AuditEvent`) | `discovery` / `T1526` | Data-plane secret metadata enumeration precursor to bulk `SecretGet` credential dumping (`KeyList` / `CertificateList` companions noted). |
| [Microsoft.Compute/snapshots/write](src/content/events/azure-microsoft-compute-snapshots-write.md) (`AzureActivity` / Compute) | `collection`, `defense-impairment` / `T1530`, `T1578.001` | Offline managed-disk snapshotting precursor to `snapshots/beginGetAccess/action` or cross-VM disk attachment without touching guest EDR. |
| [Microsoft.Sql/servers/firewallRules/write](src/content/events/azure-microsoft-sql-servers-firewallrules-write.md) (`AzureActivity` / Azure SQL) | `defense-impairment` / `T1686.001` | Opening public TCP 1433 rules (`0.0.0.0`–`255.255.255.255`, `AllowAllWindowsAzureIps`, or attacker IPs) on Azure SQL logical servers. |
| [Azure Bastion Session Connect (BastionAuditLogs)](src/content/events/azure-bastion-connect.md) (`MicrosoftAzureBastionAuditLogs`) | `lateral-movement` / `T1021.008` | First Azure Bastion event; browser/native SSH & RDP sessions into private-subnet VMs; highlights Diagnostic Settings opt-in and Entra sign-in IP attribution. |

### Companion Cross-Links Updated (11 existing Azure events)

- [Add Verified Domain](src/content/events/azure-add-verified-domain.md) → linked `[federation configuration changes](/events/azure-set-federation-settings-on-domain/)`.
- [Add Eligible Member To Role In PIM Completed](src/content/events/azure-add-eligible-member-to-role-in-pim-completed.md) → linked `[PIM activation events](/events/azure-pim-role-activation-completed/)` & `[PIM role-setting changes](/events/azure-update-role-setting-in-pim/)`.
- [Update Conditional Access Policy](src/content/events/azure-update-conditional-access-policy.md) → linked `[policy deletions](/events/azure-delete-conditional-access-policy/)` & `[interactive sign-in](/events/azure-entra-signinlogs-interactive/)`.
- [Microsoft.Directory/servicePrincipals/credentials/update](src/content/events/azure-microsoft-directory-serviceprincipals-credentials-update.md) → linked `[application registration credential updates](/events/azure-update-application-certificates-and-secrets/)` & `[service-principal sign-ins](/events/azure-entra-signinlogs-serviceprincipal/)`.
- [Microsoft.ManagedIdentity/userAssignedIdentities/assign/action](src/content/events/azure-microsoft-managedidentity-userassignedidentities-assign-action.md) → linked `[Entra Managed Identity sign-in logs](/events/azure-entra-signinlogs-managedidentity/)`.
- [CopyBlob](src/content/events/azure-copyblob.md) → linked `[storage account network/access writes](/events/azure-microsoft-storage-storageaccounts-write/)` & `[GetBlob](/events/azure-getblob/)`.
- [Microsoft.Storage/storageAccounts/listKeys/action](src/content/events/azure-microsoft-storage-storageaccounts-listkeys-action.md) → linked `[Account SAS generation](/events/azure-microsoft-storage-storageaccounts-listaccountsas-action/)` & `[GetBlob](/events/azure-getblob/)`.
- [Microsoft.KeyVault/vaults/secrets/read](src/content/events/azure-microsoft-keyvault-vaults-secrets-read.md) → linked `[secret listings](/events/azure-microsoft-keyvault-vaults-secrets-list/)`.
- [Microsoft.Compute/snapshots/beginGetAccess/action](src/content/events/azure-microsoft-compute-snapshots-begingetaccess-action.md) → linked `[snapshot creation](/events/azure-microsoft-compute-snapshots-write/)`.
- [Microsoft.ContainerService/managedClusters/runCommand/action](src/content/events/azure-microsoft-containerservice-managedclusters-runcommand-action.md) → linked `[AKS pods/exec](/events/azure-aks-kube-audit-pods-exec/)` & `[ClusterRoleBinding creation](/events/azure-aks-kube-audit-clusterrolebindings-create/)`.
- [Microsoft.SerialConsole/serialPorts/connect/action](src/content/events/azure-microsoft-serialconsole-serialports-connect-action.md) → linked `[Azure Bastion sessions](/events/azure-bastion-connect/)`.

### Additional Azure Lab-Capture Verification Items (from New Tier-1 Events)

- **HIGH:** `Microsoft.ResourceGraph/resources/action` (verify whether tenant/subscription `AzureActivity` emits read-only ARG POST queries and whether any query text appears), Entra Sign-In Logs Diagnostic Settings JSON exports (`SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` — confirm `properties` nesting, `authenticationProtocol: deviceCode`, `incomingTokenType`, and `servicePrincipalCredentialKeyId`), `MicrosoftGraphActivityLogs` (confirm exact Log Analytics export column names and `SignInActivityId` join behavior), `Set domain authentication` / `Set federation settings on domain` (`modifiedProperties` keys for `IssuerUri`/`SigningCertificate`), `Update partner-specific cross-tenant access setting` (exact `activityDisplayName` and `InboundTrust` JSON formatting).
- **MEDIUM:** `AKSAuditAdmin` (`kube-audit-admin` resource-specific JSON fields, `ResponseStarted` vs. `ResponseComplete` on `pods/exec`, and `RequestObject` inclusion on `clusterrolebindings` under default AKS audit policy), `MicrosoftAzureBastionAuditLogs` (`OperationName` and native-client `az network bastion tunnel` event shape), `Add member to role completed (PIM activation)` & `Update role setting in PIM` (`modifiedProperties` rule-key serialization), `Add device` (`Device Registration Service` vs. `Core Directory` `loggedByService`), `Microsoft.SecurityInsights/alertRules/delete` & `dataConnectors/delete` (nested workspace `resourceId` and `resourceType` casing).

### Validation & Updated Azure Coverage Snapshot

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **539 static pages built** (Pagefind indexed 536 pages / 13,007 words; `dist/layers/azure.json` exports **43** unique ATT&CK v19.1 techniques; `dist/layers/combined.json` exports **53**). Note: `npm run build` validates content collection schemas and static site generation, not a standalone TypeScript check.
- Ran `validate_azure_audit.mjs --html` across **all 109 Azure events** (79 Pass-2 audited + 30 new Tier-1 events) — **0 errors** (including Quick Hunt bars across all 4 newly supported diagnostic schemas and Pass-2 `reviewNote` rendering).
- Re-ran `validate_aws_audit.mjs --html` (**174 / 174 AWS events**, **0 errors**) and `validate_gcp_audit.mjs --html` (**69 / 69 GCP events**, **0 errors**). Confirmed **0 broken `/events/` hrefs** across all **352** built event HTML pages.
- Updated Azure coverage: **109 Azure events** (total catalog: **352 events** — 174 AWS, 109 Azure, 69 GCP) spanning **30 Azure services** (+7 new: Bastion, Container Instances, Logic Apps, Microsoft Sentinel, Policy, Resource Graph, Resource Manager) and **43 unique ATT&CK v19.1 techniques** (+11 new, from 32 → 43), with **all 12 tactics now covered** (Defense Impairment: 25 → 37; Persistence: 25 → 32; Privilege Escalation: 19 → 27; Credential Access: 12 → 16; Impact: 12 → 13; Execution: 5 → 10; Collection: 4 → 7; Discovery: 3 → 6; Lateral Movement: 1 → 4; Stealth: 0 → 4; Initial Access: 0 → 3; Exfiltration: 2 → 3).


---

## 2026-11-29 — AWS Tier-2 & Tier-3 Catalog Expansion (20 new events: Batches D, E)

- **Branch:** `content/full-event-audit`
- **Status:** Added all 20 remaining Tier-2 & Tier-3 AWS events (including EBS Direct APIs, Aurora cluster snapshots, EC2 Instance Connect Endpoint, GuardDuty/Security Hub/Access Analyzer/Macie defense impairment, EKS control-plane & Kubernetes API audit parity, S3 Object Lock WORM bypass, Route 53 DNS, VPC peering/routing, DynamoDB export/delete, and Amazon Bedrock GenAI security), extended `src/utils/logInspector.ts` with 5-tab Quick Hunt support for **EKS Kubernetes Audit Logs** (and **Azure DevOps Audit Logs** for the upcoming Azure T2/T3 pass), and added companion cross-links on 4 existing AWS pages.
- **Review level:** Authored directly to Pass-2 forensic standards against AWS API/CloudTrail docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 20 samples are synthetic documentation-reviewed records; no live AWS lab captures were run.

### New AWS Batch D — EBS Direct, Aurora Snapshots, EICE, GuardDuty, Security Hub, EKS Config, S3 Object Lock & Route 53 (10 events)

| Event (`eventSource`) | Tactics / MITRE v19.1 | Notes & Key CloudTrail Nuances |
| --- | --- | --- |
| [GetSnapshotBlock](src/content/events/aws-getsnapshotblock.md) (`ebs.amazonaws.com`) | `collection` / `T1530` | First EBS Direct APIs event; CloudTrail Data Event (disabled by default); serverless 512 KiB raw snapshot block extraction (`ListSnapshotBlocks` companion noted). |
| [CreateDBClusterSnapshot](src/content/events/aws-createdbclustersnapshot.md) (`rds.amazonaws.com`) | `collection`, `defense-impairment` / `T1530`, `T1578.001` | Aurora cluster manual snapshot parity with standalone `CreateDBSnapshot`. |
| [ModifyDBClusterSnapshotAttribute](src/content/events/aws-modifydbclustersnapshotattribute.md) (`rds.amazonaws.com`) | `exfiltration`, `collection` / `T1537`, `T1530` | Sharing Aurora cluster snapshots to external AWS accounts or `"all"`. |
| [OpenTunnel](src/content/events/aws-opentunnel.md) (`ec2-instance-connect.amazonaws.com`) | `lateral-movement` / `T1021.008` | EC2 Instance Connect Endpoint private TCP SSH/RDP tunneling (parity with Azure Bastion & GCP IAP). |
| [DisassociateFromAdministratorAccount](src/content/events/aws-disassociatefromadministratoraccount.md) (`guardduty.amazonaws.com`) | `defense-impairment` / `T1685` | Current non-deprecated replacement for `DisassociateFromMasterAccount`. |
| [BatchUpdateFindings](src/content/events/aws-batchupdatefindings.md) (`securityhub.amazonaws.com`) | `defense-impairment` / `T1685` | Bulk suppressing active GuardDuty/CSPM Security Hub findings (`workflow.status: SUPPRESSED`). |
| [UpdateClusterConfig](src/content/events/aws-updateclusterconfig.md) (`eks.amazonaws.com`) | `defense-impairment` / `T1685.002`, `T1686.001` | Exposing EKS Kubernetes API publicly (`0.0.0.0/0`) or disabling `audit`/`authenticator` logs. |
| [PutObjectLockRetention](src/content/events/aws-putobjectlockretention.md) (`s3.amazonaws.com`) | `impact`, `defense-impairment` / `T1490`, `T1685` | S3 Data Event for `PutObjectRetention` Governance-mode WORM override (`x-amz-bypass-governance-retention: true`); clarifies there is no standalone `DeleteObjectRetention` API. |
| [PutObjectLegalHold](src/content/events/aws-putobjectlegalhold.md) (`s3.amazonaws.com`) | `impact`, `defense-impairment` / `T1490`, `T1685` | S3 Data Event clearing Object Lock Legal Hold (`LegalHold.Status: OFF`) prior to ransomware wiping. |
| [ChangeResourceRecordSets](src/content/events/aws-changeresourcerecordsets.md) (`route53.amazonaws.com`) | `impact`, `credential-access`, `collection` / `T1565`, `T1557` | First Route 53 event (global service logged in `us-east-1`); DNS hijacking, AiTM repointing, and ACME DNS-01 abuse. |

### New AWS Batch E — VPC Peering/Routes, DynamoDB, Amazon Bedrock GenAI, Access Analyzer, Macie & EKS Kubernetes Audit (10 events)

| Event (`eventSource` / Stream) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [CreateVpcPeeringConnection](src/content/events/aws-createvpcpeeringconnection.md) (`ec2.amazonaws.com`) | `defense-impairment`, `exfiltration` / `T1599`, `T1537` | Cross-account VPC peering bridge bypassing perimeter egress controls. |
| [CreateRoute](src/content/events/aws-createroute.md) (`ec2.amazonaws.com`) | `defense-impairment` / `T1599`, `T1686.001` | Static VPC route-table hijacking to bypass Network Firewall / inspection appliances. |
| [ExportTableToPointInTime](src/content/events/aws-exporttabletopointintime.md) (`dynamodb.amazonaws.com`) | `collection`, `exfiltration` / `T1530`, `T1537` | First DynamoDB event; single-API bulk table export directly into internal or external (`s3BucketOwner`) S3 buckets. |
| [DeleteTable](src/content/events/aws-deletetable.md) (`dynamodb.amazonaws.com`) | `impact` / `T1485`, `T1490` | Destructive DynamoDB table and PITR deletion (`DeleteBackup` & `deletionProtectionEnabled` toggle noted). |
| [DeleteModelInvocationLoggingConfiguration](src/content/events/aws-deletemodelinvocationloggingconfiguration.md) (`bedrock.amazonaws.com`) | `defense-impairment` / `T1685.002` | First Amazon Bedrock event; blinds GenAI prompt/response invocation logs in S3/CloudWatch. |
| [InvokeModel](src/content/events/aws-invokemodel.md) (`bedrock.amazonaws.com`) | `impact`, `collection` / `T1496.004`, `T1530` | Management event by default (metadata only, no prompt text); detects LLMjacking (`T1496.004`) and private custom-model abuse. |
| [DeleteAnalyzer](src/content/events/aws-deleteanalyzer.md) (`access-analyzer.amazonaws.com`) | `defense-impairment` / `T1685` | First IAM Access Analyzer event; deletes external-access monitoring and wipes existing findings. |
| [DisableMacie](src/content/events/aws-disablemacie.md) (`macie2.amazonaws.com`) | `defense-impairment` / `T1685` | First Amazon Macie event; disables S3 sensitive-data DLP and posture alerts. |
| [EKS Kubernetes Audit: pods/exec (create)](src/content/events/aws-eks-kube-audit-pods-exec.md) (CloudWatch `/aws/eks/<cluster>/cluster`) | `execution` / `T1609` | First EKS Kubernetes API audit event (`audit.k8s.io/v1`); interactive `kubectl exec` with `user.extra.arn` IAM attribution; unlocks 5-tab EKS Quick Hunt. |
| [EKS Kubernetes Audit: clusterrolebindings (create)](src/content/events/aws-eks-kube-audit-clusterrolebindings-create.md) (CloudWatch `/aws/eks/<cluster>/cluster`) | `persistence`, `privilege-escalation` / `T1098.006` | In-cluster `cluster-admin` RBAC backdoor surviving AWS IAM/Access Entry cleanup; completes 3-cloud Kubernetes audit parity with GKE & AKS. |

### AWS T2/T3 Validation & Lab-Capture Priorities

- **Lab-capture priorities:** `PutObjectLockRetention` (confirm exact CloudTrail `eventName` and `x-amz-bypass-governance-retention` / `Retention` nesting), `GetSnapshotBlock` (EBS Data Event `blockToken` redaction), `InvokeModel` (`modelId` & `bedrock-runtime` host header), `OpenTunnel` (`remotePort` type), and EKS CloudWatch `audit.k8s.io/v1` (`user.extra` keys & `requestObject` depth under default EKS audit policy).
- **Validation:** `validate_aws_audit.mjs --html` across **all 194 AWS events** — **0 errors** (including 5-tab Quick Hunt bars on both new EKS Kubernetes Audit pages).


---

## 2026-11-29 — Azure Tier-2 & Tier-3 Catalog Expansion (20 new events: Batches D, E)

- **Branch:** `content/full-event-audit`
- **Status:** Added all 20 Tier-2 & Tier-3 Azure, Entra ID, Hybrid, AI/ML, and Azure DevOps events (saving Microsoft 365 Unified Audit Logs and GitHub as dedicated future provider/feature expansions per user guidance), wired up 4-tab Quick Hunt support for **Azure DevOps Audit Logs** (`AzureDevOpsAuditing`) in `src/utils/logInspector.ts`, and updated 3 existing Azure companion pages with reciprocal cross-links.
- **Review level:** Authored directly to Pass-2 forensic standards against Microsoft Learn docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 20 samples are synthetic documentation-reviewed records; no live Azure/Entra/DevOps lab captures were run.

### New Azure Batch D — Key Vault Crypto/RBAC/Purge, Management Groups, Sentinel SOAR, Diagnostics, ACR, SQL, Cosmos & Azure Arc (10 events)

| Event (`Log Source`) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [Key Vault KeyDecrypt](src/content/events/azure-microsoft-keyvault-vaults-keys-decrypt.md) (`Key Vault AuditEvent`) | `credential-access`, `collection` / `T1555.006`, `T1530` | Data-plane CMK decryption (`KeyUnwrapKey` companion noted); parity with AWS `kms:Decrypt`. |
| [Microsoft.KeyVault/vaults/write](src/content/events/azure-microsoft-keyvault-vaults-write.md) (`AzureActivity` / Key Vault) | `defense-impairment`, `persistence`, `privilege-escalation` / `T1098.003`, `T1685` | Switching `enableRbacAuthorization` between Access Policies and Azure RBAC or opening network access via full vault PUT. |
| [Key Vault SecretPurge](src/content/events/azure-microsoft-keyvault-vaults-secrets-purge.md) (`Key Vault AuditEvent`) | `impact` / `T1485`, `T1490` | Irreversible purge of soft-deleted secrets (`KeyPurge` companion noted; rejected when `enablePurgeProtection: true`). |
| [Microsoft.Management/managementGroups/subscriptions/write](src/content/events/azure-microsoft-authorization-managementgroups-write.md) (`AzureActivity` / Authorization) | `defense-impairment`, `privilege-escalation`, `persistence` / `T1685`, `T1098.003` | Reparenting a subscription out of a guarded Management Group to escape inherited Azure Policies or Defender governance. |
| [Microsoft.SecurityInsights/automationRules/delete](src/content/events/azure-microsoft-securityinsights-automationrules-delete.md) (`AzureActivity` / Sentinel) | `defense-impairment` / `T1685` | Disabling automated Sentinel SOAR containment/paging rules (`automationRules/write` auto-close & `watchlists/delete` noted). |
| [Microsoft.Insights/diagnosticSettings/write](src/content/events/azure-microsoft-insights-diagnosticsettings-write.md) (`AzureActivity` / Monitor) | `defense-impairment` / `T1685.002` | Stealthy in-place diagnostic setting overwrite removing categories or redirecting sinks without triggering `diagnosticSettings/delete`. |
| [Microsoft.ContainerRegistry/registries/importImage/action](src/content/events/azure-microsoft-containerregistry-registries-importimage-action.md) (`AzureActivity` / ACR) | `persistence` / `T1525` | Importing backdoored container images from external registries into ACR (`ContainerRegistryRepositoryEvents` `Push` noted). |
| [Microsoft.Sql/servers/administrators/write](src/content/events/azure-microsoft-sql-servers-administrators-write.md) (`AzureActivity` / Azure SQL) | `privilege-escalation`, `persistence` / `T1098.003` | Replacing the Azure SQL logical server's Microsoft Entra Administrator for full server-wide data-plane takeover. |
| [Microsoft.DocumentDB/databaseAccounts/listKeys/action](src/content/events/azure-microsoft-documentdb-databaseaccounts-listkeys-action.md) (`AzureActivity` / Cosmos DB) | `credential-access` / `T1552` | First Cosmos DB event; retrieving static read-write master keys (`listConnectionStrings/action` & `disableLocalAuth` noted). |
| [Microsoft.HybridCompute/machines/extensions/write](src/content/events/azure-microsoft-hybridcompute-machines-extensions-write.md) (`AzureActivity` / Azure Arc) | `execution`, `lateral-movement` / `T1651`, `T1072` | Deploying `CustomScriptExtension`/`RunCommand` from Azure onto on-premises or AWS/GCP Arc-enrolled servers as `SYSTEM`/`root`. |

### New Azure Batch E — Entra Policies, App Service Extensions, Backup Soft-Delete, AI Foundry/OpenAI, Azure ML, Data Factory SHIR, DevOps, UDR/Firewall & Entra Connect (10 events)

| Event (`Log Source`) | Tactics / MITRE v19.1 | Notes & Key Forensic Nuances |
| --- | --- | --- |
| [Update Authorization Policy](src/content/events/azure-update-authorization-policy.md) (`Entra AuditLogs`) | `defense-impairment`, `persistence` / `T1556`, `T1098` | Relaxing tenant-wide `AllowInvitesFrom`, `AllowedToCreateApps`, or user OAuth consent restrictions (`Update consent policy` noted). |
| [Microsoft.Web/sites/extensions/write](src/content/events/azure-microsoft-web-sites-extensions-write.md) (`AzureActivity` / Web) | `execution`, `persistence` / `T1648`, `T1505.003` | Installing malicious site extensions or triggering `MSDeploy`/Kudu package pushes into App Services & Function Apps. |
| [Microsoft.RecoveryServices/vaults/backupconfig/write](src/content/events/azure-microsoft-recoveryservices-vaults-backupconfig-write.md) (`AzureActivity` / Backup) | `impact`, `defense-impairment` / `T1490`, `T1685` | Disabling soft-delete or security PIN protections on a Recovery Services vault prior to ransomware backup wiping. |
| [Microsoft.CognitiveServices/accounts/listKeys/action](src/content/events/azure-microsoft-cognitiveservices-accounts-listkeys-action.md) (`AzureActivity` / AI Services) | `credential-access`, `impact` / `T1552`, `T1496.004` | First AI Services event; Azure OpenAI / AI Foundry API key harvesting and LLMjacking (`disableLocalAuth` noted). |
| [Microsoft.MachineLearningServices/workspaces/computes/write](src/content/events/azure-microsoft-machinelearningservices-workspaces-computes-write.md) (`AzureActivity` / Machine Learning) | `impact`, `privilege-escalation`, `execution` / `T1496.001`, `T1548`, `T1651` | First Azure ML event; provisioning GPU compute clusters for cryptojacking or notebooks attached to privileged Managed Identities. |
| [Microsoft.DataFactory/factories/pipelines/createRun/action](src/content/events/azure-microsoft-datafactory-factories-pipelines-createrun-action.md) (`AzureActivity` / Data Factory) | `execution`, `lateral-movement`, `credential-access` / `T1072`, `T1552` | First Data Factory event; abusing Self-Hosted Integration Runtimes (SHIR) to pivot on-prem and extract linked-service credentials. |
| [Azure DevOps Audit: ServiceConnection / Library Modified](src/content/events/azure-devops-serviceconnection-modified.md) (`AzureDevOpsAuditing`) | `persistence`, `privilege-escalation`, `credential-access` / `T1098.001`, `T1552` | First Azure DevOps event; modifying ARM Service Connections (`AllPipelinesAuthorized: true`) or secret Variable Groups; unlocks 4-tab DevOps Quick Hunt. |
| [Microsoft.Network/routeTables/routes/write](src/content/events/azure-microsoft-network-routetables-routes-write.md) (`AzureActivity` / Network) | `defense-impairment` / `T1599`, `T1686.001` | Inserting UDR `nextHopType: Internet` overrides to bypass hub Azure Firewall inspection. |
| [Microsoft.Network/azureFirewalls/write](src/content/events/azure-microsoft-network-azurefirewalls-write.md) (`AzureActivity` / Network) | `defense-impairment` / `T1686.001` | Weakening hub Azure Firewall rules, `threatIntelMode`, or IDPS (`firewallPolicies/ruleCollectionGroups/write` noted). |
| [Add Agent / Update Synchronization (Entra Connect Hybrid Sync)](src/content/events/azure-entra-hybrid-sync-agent-change.md) (`Entra AuditLogs`) | `defense-impairment`, `persistence`, `credential-access` / `T1556`, `T1098.001` | Rogue Pass-Through Authentication (`Add agent`) enrollment, Seamless SSO `AZUREADSSOACC` tampering, and hybrid sync abuse. |

### Azure T2/T3 Validation & Lab-Capture Priorities

- **Lab-capture priorities:** `AzureDevOpsAuditing` (`Library.ServiceEndpoint.Modified` / `Library.VariableGroup.Modified` `data` schema), `Add agent` (PTA/Provisioning agent `loggedByService` & `modifiedProperties` keys), `Update authorization policy` (`modifiedProperties` keys), `KeyDecrypt` & `SecretPurge` (`AuditEvent` `httpStatusCode: 204` / `properties.id`), and `Microsoft.Management/managementGroups/subscriptions/write` (tenant vs. subscription Activity Log routing).
- **Validation:** `validate_azure_audit.mjs` across **all 129 Azure events** — **0 errors** (including `ADO_AUDIT` Quick Hunt verification on build).


---

## 2026-11-29 — GCP Tier-2 & Tier-3 Catalog Expansion (20 new events: Batches D, E) & Final 412-Event Verification

- **Branch:** `content/full-event-audit`
- **Status:** Added all 20 Tier-2 & Tier-3 GCP & Google Workspace / Cloud Identity events (closing the human-identity Initial Access front door, Cloud Scheduler, Artifact Registry supply chain, Cloud KMS IAM, Cloud SQL exposure/backup wipes, BigQuery table sharing, `SignBlob` signed-URL forging, Service Usage API tampering, Vertex AI Notebooks & Custom Jobs, Pub/Sub push teeing, Eventarc persistence, Cloud DNS, VPC routes/peering, GCS soft-delete weakening, and Backup and DR destruction), updated 4 existing GCP companion pages with reciprocal cross-links, and fixed slash-in-tag URL routing (`CI/CD` → `CI-CD` on `azure-devops-serviceconnection-modified.md`; `PubSub` on `gcp-pubsub-createsubscription.md`) caught by the full static build.
- **Review level:** Authored directly to Pass-2 forensic standards against Google Cloud & Google Workspace primary docs and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`). All 20 samples are synthetic documentation-reviewed records; no live GCP/Workspace lab captures were run.

### New GCP Batch D — Cloud Identity / Google Workspace, Cloud Scheduler, Artifact Registry, Cloud KMS, Cloud SQL, BigQuery & IAM SignBlob (10 events)

| Event (`serviceName`) | Tactics / MITRE v19.1 | Notes & Key Cloud Audit Nuances |
| --- | --- | --- |
| [Google Workspace / Cloud Identity: login_success](src/content/events/gcp-workspace-login-success.md) (`login.googleapis.com`) | `initial-access`, `stealth` / `T1078.004` | First Cloud Identity human sign-in event (org-level `data_access` via Workspace Audit Log Sharing); flags `is_suspicious` & `is_second_factor: false`. |
| [Google Workspace / Cloud Identity: GRANT_ADMIN_PRIVILEGE](src/content/events/gcp-workspace-admin-grant-privilege.md) (`admin.googleapis.com`) | `privilege-escalation`, `persistence` / `T1098.003` | Org-level Admin Activity; Super Admin (`_SEED_ADMIN_ROLE`) grant conveying implicit root authority over the entire GCP Organization. |
| [Google Workspace / Cloud Identity: 2SV Disablement & Domain-Wide Delegation](src/content/events/gcp-workspace-admin-2sv-and-dwd.md) (`admin.googleapis.com`) | `defense-impairment`, `persistence`, `credential-access` / `T1556.006`, `T1528` | Authorizing Domain-Wide Delegation (`AUTHORIZE_API_CLIENT_ACCESS` mapping `CLIENT_ID` to GCP SA `uniqueId`) or weakening 2SV enforcement. |
| [CloudScheduler.CreateJob](src/content/events/gcp-cloudscheduler-createjob.md) (`cloudscheduler.googleapis.com`) | `persistence`, `execution`, `privilege-escalation` / `T1053`, `T1548` | First Cloud Scheduler event; cron persistence and `httpTarget.oauthToken` bearer-token beaconing to external URLs. |
| [ArtifactRegistry: Docker-PutManifest / UploadArtifact](src/content/events/gcp-artifactregistry-uploadartifact.md) (`artifactregistry.googleapis.com`) | `persistence` / `T1525` | First Artifact Registry event; `DATA_WRITE` (disabled by default); container image supply-chain implantation (3-cloud parity with ECR & ACR). |
| [KeyManagementService.SetIamPolicy](src/content/events/gcp-cloudkms-setiampolicy.md) (`cloudkms.googleapis.com`) | `persistence`, `privilege-escalation` / `T1098.003` | Granting `roles/cloudkms.cryptoKeyDecrypter` or `cloudkms.admin` to external identities on CMEK keys. |
| [cloudsql.instances.update](src/content/events/gcp-cloudsql-instances-update.md) (`cloudsql.googleapis.com`) | `defense-impairment` / `T1686.001` | Adding `0.0.0.0/0` to `authorizedNetworks`, enabling public IP, or setting `requireSsl: false` (3-cloud parity with RDS & Azure SQL). |
| [cloudsql.backupRuns.delete](src/content/events/gcp-cloudsql-backupruns-delete.md) (`cloudsql.googleapis.com`) | `impact` / `T1490`, `T1485` | Manual Cloud SQL backup destruction (`cloudsql.instances.delete` & `deletionProtectionEnabled` noted). |
| [bigquery.tables.setIamPolicy](src/content/events/gcp-bigquery-tables-setiampolicy.md) (`bigquery.googleapis.com`) | `persistence`, `privilege-escalation`, `exfiltration` / `T1098.003`, `T1537` | Sharing BigQuery tables directly with external Google accounts or `allUsers` (`DatasetService.PatchDataset` ACL companion noted). |
| [iamcredentials.SignBlob](src/content/events/gcp-iamcredentials-signblob.md) (`iamcredentials.googleapis.com`) | `credential-access`, `privilege-escalation`, `exfiltration` / `T1528`, `T1548.005`, `T1537` | `DATA_READ` (disabled by default); signing arbitrary bytes / forging unauthenticated 7-day GCS V4 Signed URLs without creating SA keys. |

### New GCP Batch E — Service Usage, Vertex AI, Pub/Sub Push, Eventarc, Cloud DNS, VPC Routes/Peering, GCS Soft-Delete & Backup and DR (10 events)

| Event (`serviceName`) | Tactics / MITRE v19.1 | Notes & Key Cloud Audit Nuances |
| --- | --- | --- |
| [ServiceUsage.DisableService](src/content/events/gcp-serviceusage-disableservice.md) (`serviceusage.googleapis.com`) | `defense-impairment` / `T1685` | First Service Usage event; disabling `binaryauthorization`/`securitycenter`/`accesscontextmanager` (`EnableService` staging noted). |
| [Vertex AI: NotebookService.CreateInstance](src/content/events/gcp-aiplatform-createinstance.md) (`notebooks.googleapis.com`) | `impact`, `privilege-escalation`, `execution` / `T1496.001`, `T1548`, `T1651` | First Vertex AI event; Workbench GPU cryptojacking, custom `post-startup-script`, and `actAs` service-account escalation. |
| [Vertex AI: JobService.CreateCustomJob](src/content/events/gcp-aiplatform-createcustomjob.md) (`aiplatform.googleapis.com`) | `execution`, `privilege-escalation`, `collection` / `T1610`, `T1548`, `T1530` | Serverless custom training container execution under privileged SA (`EndpointService.DeployModel` companion noted). |
| [Pub/Sub: Subscriber.CreateSubscription](src/content/events/gcp-pubsub-createsubscription.md) (`pubsub.googleapis.com`) | `collection`, `exfiltration` / `T1119`, `T1567` | First Pub/Sub event; attaching shadow `pushEndpoint` subscriptions to silently tee sensitive topics/log sinks to external HTTPS webhooks. |
| [Eventarc.CreateTrigger](src/content/events/gcp-eventarc-createtrigger.md) (`eventarc.googleapis.com`) | `persistence`, `privilege-escalation`, `execution` / `T1546`, `T1648` | First Eventarc event; event-driven Cloud Run/Functions persistence firing automatically on Cloud Audit Log events (`ModifyPushConfig` / self-healing IAM). |
| [dns.changes.create](src/content/events/gcp-dns-changes-create.md) (`dns.googleapis.com`) | `impact`, `credential-access`, `collection` / `T1565`, `T1557` | First Cloud DNS event; DNS hijacking, AiTM repointing, and ACME DNS-01 abuse (parity with AWS Route 53). |
| [compute.routes.insert](src/content/events/gcp-compute-routes-insert.md) (`compute.googleapis.com`) | `defense-impairment` / `T1599`, `T1686.001` | High-priority static VPC route bypassing NVA egress inspection (3-cloud parity with AWS `CreateRoute` & Azure UDR). |
| [compute.networks.addPeering](src/content/events/gcp-compute-networks-addpeering.md) (`compute.googleapis.com`) | `defense-impairment`, `exfiltration` / `T1599`, `T1537` | Cross-project/cross-org VPC network peering bridge (3-cloud parity with AWS VPC Peering & Azure VNet Peering). |
| [storage.buckets.update](src/content/events/gcp-storage-buckets-update.md) (`storage.googleapis.com`) | `impact`, `defense-impairment` / `T1490`, `T1685` | Disabling `softDeletePolicy` (`retentionDurationSeconds: 0`), `versioning`, or unlocked retention prior to ransomware wipes. |
| [BackupDR.DeleteBackup](src/content/events/gcp-backupdr-deletebackup.md) (`backupdr.googleapis.com`) | `impact` / `T1490`, `T1485` | First Backup and DR event; destroying backups/vaults (`DeleteBackupVault` noted — 3-cloud backup ransomware parity). |

### Final 412-Event Cross-Cloud Build & Validation Summary

- Ran `ASTRO_TELEMETRY_DISABLED=1 XDG_CONFIG_HOME=/tmp npm run build` — **663 static pages built** in 14.17s (Pagefind indexed **660 pages / 15,564 words**). Note: `npm run build` validates content schemas and static site generation, not a standalone TypeScript check.
- Validated **all 412 catalog events** with `--html` checks and **0 errors**:
  - **AWS:** `validate_aws_audit.mjs --html` — **194 / 194 events**, **36 services**, **50** ATT&CK v19.1 techniques (`dist/layers/aws.json`), **12 / 12 tactics**, **0 errors**.
  - **Azure:** `validate_azure_audit.mjs --html` — **129 / 129 events**, **35 services**, **46** ATT&CK v19.1 techniques (`dist/layers/azure.json`), **12 / 12 tactics**, **0 errors**.
  - **GCP:** `validate_gcp_audit.mjs --html` — **89 / 89 events**, **29 services**, **48** ATT&CK v19.1 techniques (`dist/layers/gcp.json`), **12 / 12 tactics**, **0 errors**.
- Combined ATT&CK Navigator layer (`dist/layers/combined.json`): **59 unique ATT&CK v19.1 techniques** across **100 cloud services** and **412 events**, with **0 broken `/events/` hrefs** across all 412 built HTML pages and **0 whitespace/EOF issues** (`git diff --check`).


---

## 2026-11-30 — Cross-Cloud ATT&CK v19.1 Parity & Forensic Remediation Pass (Branch: `content/mitre-cross-cloud-audit`)

- **Branch:** `content/mitre-cross-cloud-audit` (branched off `main` at `2b81319`)
- **Scope:** Applying all approved findings from the 10-slice sequential cross-cloud review of all 412 events (`216 clean`, `196 with findings` + 6 cross-slice parity harmonizations), in batches of 10 events per `AGENTS.md`.
- **Approved Cross-Cloud Policy Decisions:**
  1. Consolidate duplicate AWS S3 lifecycle pages into `aws-putbucketlifecycle.md` (`[T1485.001, T1490, T1685.002]`) + redirect `/events/aws-putbucketlifecycleconfiguration` in `astro.config.mjs`.
  2. Keep generic storage/Event Hub deletions strictly on `[T1485]` (`impact`), reserving `T1685.002` for dedicated cloud logging APIs.
  3. Align all 4 compute identity attachment events (`AssociateIamInstanceProfile`, `ReplaceIamInstanceProfileAssociation`, `userAssignedIdentities/assign/action`, `compute.instances.setServiceAccount`) strictly to `T1548.005` (`privilege-escalation`).
  4. Align all 3 VPC peering events strictly to `T1599` (`defense-impairment`), matching VPC routing peers.
  5. Align both S3 Block Public Access events (`PutAccountPublicAccessBlock`, `PutBucketPublicAccessBlock`) to `[T1530, T1686.001]` (matching Azure Storage firewall), move `AddPermission20150331v2` to `T1098.003`, and align the 3 GCP Cloud Logging display `title` fields to `google.logging.v2.ConfigServiceV2.*` (keeping filenames/URLs intact).
- **Review level:** Documentation and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`) verification; samples remain synthetic (no live lab captures).

### Cross-Cloud Remediation Batch 1 — Slice 1 Identity, MFA & Auth Controls (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-deactivatemfadevice.md](src/content/events/aws-deactivatemfadevice.md) | Added `persistence` tactic under `T1556.006` for parity with MFA-disablement peers; updated `Security Context`. |
| [aws-deletevirtualmfadevice.md](src/content/events/aws-deletevirtualmfadevice.md) | Removed `persistence` (applies only to already-unassigned devices -> `defense-impairment` only); linked `[EnableMFADevice](/events/aws-enablemfadevice/)`. |
| [aws-getauthorizationtoken.md](src/content/events/aws-getauthorizationtoken.md) | Narrowed `T1078.004` tactics to `[initial-access, stealth]` (dropped `persistence`, `privilege-escalation`). |
| [aws-getsignintoken.md](src/content/events/aws-getsignintoken.md) | Narrowed `T1078.004` tactics to `[initial-access, stealth]` (dropped `persistence`, `privilege-escalation`). |
| [aws-importkeypair.md](src/content/events/aws-importkeypair.md) | Corrected `Log Source` to reflect populated `responseElements` (`keyPairId`, `keyFingerprint`) on success vs. `null` + `errorCode`/`DryRunOperation` on failure. |
| [aws-updateaccesskey.md](src/content/events/aws-updateaccesskey.md) | Added `privilege-escalation` under `T1098` (reactivating keys for higher-privileged `userName`) and clarified `Security Context`. |
| [aws-updatedevendpoint.md](src/content/events/aws-updatedevendpoint.md) | Added AWS Glue Dev Endpoint deprecation/EOL note (console removed Mar 2023, Glue 0.9/1.0 EOL Apr 1, 2026) in `Event`. |
| [aws-updateloginprofile.md](src/content/events/aws-updateloginprofile.md) | Added `privilege-escalation` under `T1098` (administrative password reset of another IAM user) and updated `Security Context`. |
| [azure-admin-registered-security-info.md](src/content/events/azure-admin-registered-security-info.md) | Removed `T1556.006` + `defense-impairment` -> `[T1098.005]` (`[persistence, privilege-escalation]`) for parity with AWS `EnableMFADevice`; standardized `User-Agent` key in `Key Fields` & sample. |
| [azure-delete-conditional-access-policy.md](src/content/events/azure-delete-conditional-access-policy.md) | Fixed "permanently deletes" contradiction in `description`, `Event`, and `Key Fields` to accurately reflect Entra's 30-day Conditional Access soft-delete recycle bin. |

### Cross-Cloud Remediation Batch 2 — Slice 1 Completion & Slice 2 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [azure-entra-hybrid-sync-agent-change.md](src/content/events/azure-entra-hybrid-sync-agent-change.md) | Upgraded `[T1556, T1098.001]` -> `[T1556.007]` (*Hybrid Identity*); updated `Event`, `Log Source`, and sample to documented `Register connector` (`ResourceManagement`) + `Enable passthrough authentication` with realistic Windows PowerShell client string. |
| [azure-invite-external-user.md](src/content/events/azure-invite-external-user.md) | Aligned `targetResources[0].displayName` (`"outside.draco"`) with `modifiedProperties.DisplayName`. |
| [azure-register-device.md](src/content/events/azure-register-device.md) | Replaced Linux Azure CLI User-Agent with Windows `Dsreg/10.0` client string on Windows Entra Join sample. |
| [azure-reset-user-password.md](src/content/events/azure-reset-user-password.md) | Added `privilege-escalation` + `impact` / `T1531` -> `[T1098, T1531]` matching AWS password-reset peers. |
| [azure-update-authorization-policy.md](src/content/events/azure-update-authorization-policy.md) | Replaced `[T1556, T1098]` with `T1484` (*Domain or Tenant Policy Modification*, `[defense-impairment, privilege-escalation]`); replaced retired `BlockMsolPowerShell` reference. |
| [azure-update-user-authentication-methods.md](src/content/events/azure-update-user-authentication-methods.md) | Differentiated from `Admin Registered Security Info` by illustrating `Admin deleted security info` (FIDO2 downgrade -> `T1556.006` + `T1098.005`). |
| [gcp-iam-createserviceaccount.md](src/content/events/gcp-iam-createserviceaccount.md) | Fixed parity parenthetical to cite true `T1136.003` peers (`iam:CreateUser`, Azure `Add Service Principal` / `Add Application`). |
| [gcp-workspace-admin-2sv-and-dwd.md](src/content/events/gcp-workspace-admin-2sv-and-dwd.md) | Replaced `T1528` (`credential-access`) with `T1098.003` (`privilege-escalation`); separated `admin.googleapis.com` (`%2Factivity`) vs. `login.googleapis.com` `2svDisable` (`%2Fdata_access`) and documented opt-in Workspace Audit Log Sharing path. |
| [gcp-compute-projects-setcommoninstancemetadata.md](src/content/events/gcp-compute-projects-setcommoninstancemetadata.md) | Cross-slice parity with `compute.instances.setMetadata`: added `T1059` (`execution`, startup scripts) and `T1578` (`defense-impairment`, OS Login/serial metadata flags). |
| [aws-addpermission20150331v2.md](src/content/events/aws-addpermission20150331v2.md) | Upgraded generic `T1098` -> `T1098.003` per approved resource-policy parity decision. |

### Cross-Cloud Remediation Batch 3 — Slice 2 AWS IAM, KMS, EKS & Glue (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-associateiaminstanceprofile.md](src/content/events/aws-associateiaminstanceprofile.md) | Aligned to `T1548.005` (`[privilege-escalation]`) per approved compute-identity-attachment Policy #3. |
| [aws-createaccessentry.md](src/content/events/aws-createaccessentry.md) | Corrected `What to Investigate` #3 (`system:`-prefixed groups rejected by EKS on `STANDARD` access entries) and added opt-in EKS `audit` logging caveat. |
| [aws-createdevendpoint.md](src/content/events/aws-createdevendpoint.md) | Upgraded `T1098` -> `[T1548.005, T1098.004]` (`[privilege-escalation, persistence]`); documented Glue 0.9/1.0 EOL (Apr 1, 2026) and `glue:CreateSession` replacement. |
| [aws-createfunctionurlconfig.md](src/content/events/aws-createfunctionurlconfig.md) | Updated Function URL auth model to require both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` for public `authType: NONE` invocation. |
| [aws-creategrant.md](src/content/events/aws-creategrant.md) | Upgraded `T1098` -> `T1098.003` (3-cloud KMS/Vault parity); fixed condition-key typo `aws:GrantIsForAWSResource` -> `kms:GrantIsForAWSResource`. |
| [aws-deleterolepolicy.md](src/content/events/aws-deleterolepolicy.md) | Replaced `T1098.003` with `[T1098, T1531]` (`[privilege-escalation, persistence, impact]`). |
| [aws-deleteuserpolicy.md](src/content/events/aws-deleteuserpolicy.md) | Replaced `T1098.003` with `[T1098, T1531]` (`[privilege-escalation, persistence, impact]`). |
| [aws-detachrolepolicy.md](src/content/events/aws-detachrolepolicy.md) | Replaced `T1098.003` with `[T1098, T1531]` (`[privilege-escalation, persistence, impact]`, aligning with IR policy-detachment sample). |
| [aws-detachuserpolicy.md](src/content/events/aws-detachuserpolicy.md) | Replaced `T1098.003` with `[T1098, T1531]` (`[privilege-escalation, persistence, impact]`); renamed sample policy `DenyDangerousActionsBoundary` -> `DenyDangerousActionsPolicy`. |
| [aws-putkeypolicy.md](src/content/events/aws-putkeypolicy.md) | Upgraded `T1098` -> `T1098.003` (3-cloud KMS/Vault parity); added `kms.amazonaws.com` `excludeManagementEventSources` check in `Log Source`. |

### Cross-Cloud Remediation Batch 4 — Slice 2 Serverless, EventBridge, Entra Owners, ACR & Artifact Registry (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-putrule.md](src/content/events/aws-putrule.md) | Added `T1053` (*Scheduled Task/Job*) + `privilege-escalation`, `execution` for `scheduleExpression` parity with GCP Cloud Scheduler. |
| [aws-puttargets.md](src/content/events/aws-puttargets.md) | Added `privilege-escalation` under `T1546` for `roleArn` / `iam:PassRole` parity with GCP Eventarc. |
| [aws-replaceiaminstanceprofileassociation.md](src/content/events/aws-replaceiaminstanceprofileassociation.md) | Aligned to `T1548.005` (`[privilege-escalation]`, Policy #3) and replaced XML PascalCase wrappers with unwrapped camelCase EC2 CloudTrail JSON. |
| [aws-updatefunctioncode20150331v2.md](src/content/events/aws-updatefunctioncode20150331v2.md) | Added `T1648` + `execution`, `privilege-escalation` (`[T1648, T1546]`) for 3-cloud serverless parity. |
| [aws-updatefunctionconfiguration20150331v2.md](src/content/events/aws-updatefunctionconfiguration20150331v2.md) | Added `T1546` for external Lambda Layer/runtime backdooring (`[T1098.003, T1546]`); assigned distinct UUID to `revisionId`. |
| [azure-add-owner-to-application.md](src/content/events/azure-add-owner-to-application.md) | Upgraded generic `T1098` -> `T1098.003`. |
| [azure-add-owner-to-group.md](src/content/events/azure-add-owner-to-group.md) | Upgraded generic `T1098` -> `T1098.003`. |
| [azure-microsoft-containerregistry-registries-importimage-action.md](src/content/events/azure-microsoft-containerregistry-registries-importimage-action.md) | Aligned async HTTP 202 `status.value: "Accepted"` and documented `AzureActivity` `requestbody` omission + opt-in `ContainerRegistryRepositoryEvents`. |
| [azure-microsoft-keyvault-vaults-accesspolicies-write.md](src/content/events/azure-microsoft-keyvault-vaults-accesspolicies-write.md) | Aligned `resourceType` (`Microsoft.KeyVault/vaults`) with `resourceId` and added illustrative `httpRequest.uri` showing `accessPolicies/add`. |
| [gcp-artifactregistry-uploadartifact.md](src/content/events/gcp-artifactregistry-uploadartifact.md) | Clarified format-specific `methodName` values vs. `authorizationInfo[].permission == "artifactregistry.repositories.uploadArtifacts"` and updated `resource.type` to `artifact_registry_repository`. |

### Cross-Cloud Remediation Batch 5 — Slice 2 Completion & Slice 3 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [gcp-cloudfunctions-updatefunction.md](src/content/events/gcp-cloudfunctions-updatefunction.md) | Added `privilege-escalation` under `T1546` for runtime SA `actAs` parity with AWS `UpdateFunctionCode20150331v2`. |
| [gcp-eventarc-createtrigger.md](src/content/events/gcp-eventarc-createtrigger.md) | Dropped single-cloud `T1648`/`execution` -> `[T1546]` (`[persistence, privilege-escalation]`), dropped tactic tag `"Persistence"`, added `iam.serviceAccounts.actAs` in sample `authorizationInfo`, and noted Data Access audit log prerequisite. |
| [gcp-gke-clusterrolebindings-create.md](src/content/events/gcp-gke-clusterrolebindings-create.md) | Fixed missing `rbac.` prefix (`authorization.k8s.io/...` -> `rbac.authorization.k8s.io/v1/clusterrolebindings/...`) and cross-linked EKS/AKS K8s RBAC peers. |
| [gcp-workspace-admin-grant-privilege.md](src/content/events/gcp-workspace-admin-grant-privilege.md) | Documented both `google.admin.AdminService.assignRole` and `grantAdminPrivilege` in `Log Source`/`Key Fields`; dropped tactic tag `"Privilege Escalation"`. |
| [aws-assumerole.md](src/content/events/aws-assumerole.md) | Added `T1548.005` (*Temporary Elevated Cloud Access*) -> `[T1548.005, T1078.004, T1550.001]` for 3-cloud JIT role assumption parity. |
| [aws-assumeroot.md](src/content/events/aws-assumeroot.md) | Replaced `[T1078.004]` + 4 over-broad tactics with `T1548.005` (`[privilege-escalation]` only). |
| [aws-createfunction20150331.md](src/content/events/aws-createfunction20150331.md) | Upgraded generic `T1548` -> `T1548.005` (`[T1648, T1548.005, T1546]`). |
| [aws-getfederationtoken.md](src/content/events/aws-getfederationtoken.md) | Narrowed `T1078.004` tactics to `[stealth]` (dropped inapplicable `initial-access`, `persistence`, `privilege-escalation`). |
| [aws-getsessiontoken.md](src/content/events/aws-getsessiontoken.md) | Narrowed `T1078.004` tactics to `[stealth]`. |
| [aws-passrole.md](src/content/events/aws-passrole.md) | Upgraded generic `T1548` -> `T1548.005` (exact parity with GCP `actAs` and Azure `userAssignedIdentities/assign`). |


### Cross-Cloud Remediation Batch 6 — Slice 3 PrivEsc & JIT Elevation Parity (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-putrolepermissionsboundary.md](src/content/events/aws-putrolepermissionsboundary.md) | Added `impact` + `T1531` (`[T1548, T1531]`) for restrictive/deny-all boundary lockout of admin/IR roles. |
| [aws-putuserpermissionsboundary.md](src/content/events/aws-putuserpermissionsboundary.md) | Added `impact` + `T1531` (`[T1548, T1531]`) for restrictive/deny-all boundary lockout of admin/IR users. |
| [aws-registertaskdefinition.md](src/content/events/aws-registertaskdefinition.md) | Upgraded generic `T1548` -> `T1548.005` (`[T1610, T1548.005]`). |
| [aws-updateassumerolepolicy.md](src/content/events/aws-updateassumerolepolicy.md) | Updated `requestParameters.policyDocument` sample & `Key Fields` from URL-encoded string to CloudTrail JSON-escaped string format. |
| [azure-microsoft-authorization-elevateaccess-action.md](src/content/events/azure-microsoft-authorization-elevateaccess-action.md) | Added `persistence` + `T1548.005` (`[T1548.005, T1098.003]`, AWS `AssumeRoot` parity); fixed `[PIM activation]` link target to `/events/azure-pim-role-activation-completed/`. |
| [azure-microsoft-logic-workflows-write.md](src/content/events/azure-microsoft-logic-workflows-write.md) | Upgraded generic `T1548` -> `T1548.005` (`[T1648, T1546, T1548.005]`). |
| [azure-microsoft-managedidentity-userassignedidentities-assign-action.md](src/content/events/azure-microsoft-managedidentity-userassignedidentities-assign-action.md) | Aligned strictly to `T1548.005` (`[privilege-escalation]`, Policy #3); preserved verified Astro slug `/events/azure-microsoft-compute-virtualmachines-write-customscript/`. |
| [azure-pim-role-activation-completed.md](src/content/events/azure-pim-role-activation-completed.md) | Replaced `[T1098.003, T1548]` with `T1548.005` (`[privilege-escalation]` only — time-bound JIT activation). |
| [gcp-cloudbuild-createbuild.md](src/content/events/gcp-cloudbuild-createbuild.md) | Upgraded `[T1648, T1548]` -> `[T1677, T1648, T1548.005]` (adding *Poisoned Pipeline Execution* for CI/CD parity with AWS `StartBuild`). |
| [gcp-cloudfunctions-createfunction.md](src/content/events/gcp-cloudfunctions-createfunction.md) | Upgraded generic `T1548` -> `T1548.005` (`[T1648, T1548.005, T1546]`). |


### Cross-Cloud Remediation Batch 7 — Slice 3 Completion & Slice 4 Cloud Logging Accuracy (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [gcp-cloudscheduler-createjob.md](src/content/events/gcp-cloudscheduler-createjob.md) | Upgraded `T1548` -> `T1548.005`; dropped tactic tag `"Persistence"`; fixed invalid external-URI `oauthToken` (`*.googleapis.com` only) vs. `oidcToken` (with `audience`) across prose & sample; added `iam.serviceAccounts.actAs` to `authorizationInfo`. |
| [gcp-compute-instances-setmetadata.md](src/content/events/gcp-compute-instances-setmetadata.md) | Added `execution`, `defense-impairment`, `T1059` (`startup-script`), and `T1578` (`enable-oslogin`/`serial-port-enable`) -> `[T1098.004, T1059, T1578]`. |
| [gcp-compute-instances-setserviceaccount.md](src/content/events/gcp-compute-instances-setserviceaccount.md) | Aligned strictly to `T1548.005` (`[privilege-escalation]`, Policy #3) across AWS/Azure/GCP compute-identity-attachment peers. |
| [gcp-run-services-create.md](src/content/events/gcp-run-services-create.md) | Upgraded `T1548` -> `T1548.005`; clarified direct Docker Hub (`docker.io`) vs. Artifact Registry remote-repository proxy for `ghcr.io`. |
| [aws-updateclusterconfig.md](src/content/events/aws-updateclusterconfig.md) | Documented EKS single-update-category-per-call constraint (`ClientException`) and updated sample to a valid single `LoggingUpdate` disabling `audit`/`authenticator`. |
| [azure-microsoft-insights-diagnosticsettings-write.md](src/content/events/azure-microsoft-insights-diagnosticsettings-write.md) | Removed Entra tenant misattribution (documented `microsoft.aadiam/diagnosticSettings/write` in tenant Directory Activity Logs); removed invalid `OK` vs. `Created` distinction; dropped `"Defense Impairment"` tag. |
| [gcp-container-updatecluster.md](src/content/events/gcp-container-updatecluster.md) | Clarified `desiredLoggingConfig` (`APISERVER`, `SYSTEM_COMPONENTS`, `WORKLOADS`) controls operational logs, not always-on `_Required` K8s Admin Activity audit logs. |
| [aws-deleteeventdatastore.md](src/content/events/aws-deleteeventdatastore.md) | Fixed error code `TerminationProtectedException` -> `EventDataStoreTerminationProtectedException` (plus federation/import exceptions). |
| [aws-deletemodelinvocationloggingconfiguration.md](src/content/events/aws-deletemodelinvocationloggingconfiguration.md) | Replaced retired `PutFoundationModelEntitlement` with active Bedrock pivots; dropped `"Defense Impairment"` tag. |
| [azure-microsoft-storage-storageaccounts-stoplogging-action.md](src/content/events/azure-microsoft-storage-storageaccounts-stoplogging-action.md) | Fixed sample `Uri` (removed `&api-version=`), `OperationCount: 0`, and `_ResourceId` (`/blobServices/default`); added Queue/Table/File ops, `StorageWrite` opt-in, and `AccountKey`/`SAS` identity caveats. |


### Cross-Cloud Remediation Batch 8 — Slice 4 GCP Logging & Slice 5 AWS Tools/Config/Orgs (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [gcp-resourcemanager-setiampolicy-auditconfigs.md](src/content/events/gcp-resourcemanager-setiampolicy-auditconfigs.md) | Clarified additive union of `exemptedMembers` down Organization → Folder → Project and cited `constraints/iam.disableAuditLoggingExemption`. |
| [gcp-logging-sinks-delete.md](src/content/events/gcp-logging-sinks-delete.md) | Aligned display `title` to `google.logging.v2.ConfigServiceV2.DeleteSink` (slug preserved); added built-in `_Required`/`_Default` non-deletable caveat. |
| [gcp-logging-sinks-update.md](src/content/events/gcp-logging-sinks-update.md) | Aligned display `title` to `google.logging.v2.ConfigServiceV2.UpdateSink` (slug preserved); noted `_Default` disablement via `UpdateSink`; removed output-only `writerIdentity` from `request.sink` and used realistic `service-555123456789@gcp-sa-logging.iam.gserviceaccount.com` in `response`. |
| [gcp-logging-projects-exclusions-create.md](src/content/events/gcp-logging-projects-exclusions-create.md) | Aligned display `title` to `google.logging.v2.ConfigServiceV2.CreateExclusion` (slug preserved). |
| [aws-batchupdatefindings.md](src/content/events/aws-batchupdatefindings.md) | Dropped tactic tag `"Defense Impairment"` and standardized `"SecurityHub"` tag for sibling parity. |
| [aws-deleteanalyzer.md](src/content/events/aws-deleteanalyzer.md) | Dropped tactic tag `"Defense Impairment"`. |
| [aws-deleteconfigurationrecorder.md](src/content/events/aws-deleteconfigurationrecorder.md) | Upgraded `T1685` -> `T1685.002` (*Disable or Modify Cloud Log*). |
| [aws-deletedeliverychannel.md](src/content/events/aws-deletedeliverychannel.md) | Upgraded `T1685` -> `T1685.002` (*Disable or Modify Cloud Log*). |
| [aws-detachpolicy.md](src/content/events/aws-detachpolicy.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*) for 3-cloud org-policy parity. |
| [aws-disablemacie.md](src/content/events/aws-disablemacie.md) | Dropped tactic tag `"Defense Impairment"`; fixed Macie v2 `DisableMacie` API reference anchor; distinguished `macie2:DisassociateFromAdministratorAccount` vs. GuardDuty. |


### Cross-Cloud Remediation Batch 9 — Slice 5 AWS/Azure Hierarchy, Guardrails & IMDS (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-disassociatefromadministratoraccount.md](src/content/events/aws-disassociatefromadministratoraccount.md) | Dropped tactic tag `"Defense Impairment"`; clarified invitation-only scope for member-initiated GuardDuty disassociation. |
| [aws-enableregion.md](src/content/events/aws-enableregion.md) | Added `defense-impairment` + `T1578.005` (*Modify Cloud Compute Configurations*) alongside `T1535`. |
| [aws-leaveorganization.md](src/content/events/aws-leaveorganization.md) | Upgraded `T1685` -> `T1666` (*Modify Cloud Resource Hierarchy*). |
| [aws-modifyinstancemetadataoptions.md](src/content/events/aws-modifyinstancemetadataoptions.md) | Upgraded `T1685` -> `T1689` (*Downgrade Attack*, `[T1689, T1552.005]`). |
| [aws-removeaccountfromorganization.md](src/content/events/aws-removeaccountfromorganization.md) | Upgraded `T1685` -> `T1666` (*Modify Cloud Resource Hierarchy*). |
| [aws-stopconfigurationrecorder.md](src/content/events/aws-stopconfigurationrecorder.md) | Upgraded `T1685` -> `T1685.002` (*Disable or Modify Cloud Log*). |
| [aws-updatepolicy.md](src/content/events/aws-updatepolicy.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*). |
| [azure-microsoft-authorization-managementgroups-write.md](src/content/events/azure-microsoft-authorization-managementgroups-write.md) | Upgraded `T1685` -> `T1666` (`[T1666, T1098.003]`), fixed `service: Azure - Management Groups`, reconciled tenant-scoped sample `subscriptionId: ""`. |
| [azure-microsoft-authorization-policyassignments-delete.md](src/content/events/azure-microsoft-authorization-policyassignments-delete.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*). |
| [azure-microsoft-authorization-policyexemptions-write.md](src/content/events/azure-microsoft-authorization-policyexemptions-write.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*). |


### Cross-Cloud Remediation Batch 10 — Slice 5 Completion & Slice 6 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [azure-microsoft-compute-virtualmachines-write-(customscript).md](src/content/events/azure-microsoft-compute-virtualmachines-write-(customscript).md) | Added `impact` + `T1496.001` (*Compute Hijacking*) for 3-cloud VM creation parity; cleaned leaked review prose from sample caption. |
| [azure-microsoft-keyvault-vaults-write.md](src/content/events/azure-microsoft-keyvault-vaults-write.md) | Replaced `T1685` with `T1686.001` (*Cloud Firewall*, `[T1098.003, T1686.001]`) for parity with `VaultPatch` and Storage firewall events. |
| [azure-microsoft-security-alertssuppressionrules-write.md](src/content/events/azure-microsoft-security-alertssuppressionrules-write.md) | Cleaned leaked edit-history prose from sample caption. |
| [azure-update-role-setting-in-pim.md](src/content/events/azure-update-role-setting-in-pim.md) | Replaced `T1685` with `T1484` + `privilege-escalation` (`[T1484, T1556.006]`); updated sample caption to reflect `MfaRule` disablement. |
| [gcp-accesscontextmanager-updateserviceperimeter.md](src/content/events/gcp-accesscontextmanager-updateserviceperimeter.md) | Dropped redundant `T1685` -> `[T1686.001]` for cloud-firewall parity. |
| [gcp-compute-instances-addaccessconfig.md](src/content/events/gcp-compute-instances-addaccessconfig.md) | Realigned `T1578.005` -> parent `T1578` (*Modify Cloud Compute Infrastructure*) for single-VM NIC changes. |
| [gcp-orgpolicy-deletepolicy.md](src/content/events/gcp-orgpolicy-deletepolicy.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*) for 3-cloud org-policy parity. |
| [gcp-orgpolicy-updatepolicy.md](src/content/events/gcp-orgpolicy-updatepolicy.md) | Upgraded `T1685` -> `T1484` (*Domain or Tenant Policy Modification*). |
| [gcp-serviceusage-disableservice.md](src/content/events/gcp-serviceusage-disableservice.md) | Dropped tactic tag `"Defense Impairment"`; replaced deprecated `constraints/serviceuser.services` with `constraints/gcp.restrictServiceUsage`; added LRO `operation` block & completion guidance. |
| [azure-consent-to-application.md](src/content/events/azure-consent-to-application.md) | Upgraded `T1098` -> `[T1528, T1671, T1098.003]` (*Cloud Application Integration* + *Additional Cloud Roles*). |


### Cross-Cloud Remediation Batch 11 — Slice 6 Azure DevOps, Entra Sign-In Logs & Key Listing (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [azure-devops-serviceconnection-modified.md](src/content/events/azure-devops-serviceconnection-modified.md) | Fixed Azure DevOps Auditing `actionId` strings (`Library.ServiceConnectionModified`, `Library.VariableGroupModified`) + Log Analytics `OperationName` mapping; updated MITRE from `[T1098.001, T1552]` -> `[T1098.003, T1677]` (`[persistence, privilege-escalation, execution]`). |
| [azure-entra-signinlogs-interactive.md](src/content/events/azure-entra-signinlogs-interactive.md) | Added `T1110` (*Brute Force*) for password-spray/credential-stuffing failures; documented Entra Free vs. P1 vs. P2 retention, Diagnostic Settings export, and risk-field licensing tiers. |
| [azure-entra-signinlogs-managedidentity.md](src/content/events/azure-entra-signinlogs-managedidentity.md) | Added `T1552.005` (*Cloud Instance Metadata API*); documented P1/P2 Diagnostic Settings requirement and `properties.resourceId` -> `ResourceIdentity` Log Analytics column mapping. |
| [azure-entra-signinlogs-noninteractive.md](src/content/events/azure-entra-signinlogs-noninteractive.md) | Added `T1550.004` (*Web Session Cookie*); reconciled sample (`refreshToken` + unmanaged Linux/Python `deviceDetail` matching `deviceCode` `sessionId`); added P1/P2 & high-volume ingestion caveats. |
| [azure-entra-signinlogs-serviceprincipal.md](src/content/events/azure-entra-signinlogs-serviceprincipal.md) | Added P1/P2 Diagnostic Settings & `ResourceIdentity` column caveats; clarified `T1078.004` (static secret/cert) vs. `T1550.001` (federated OIDC/assertion abuse). |
| [azure-microsoft-appconfiguration-configurationstores-listkeys-action.md](src/content/events/azure-microsoft-appconfiguration-configurationstores-listkeys-action.md) | Recommended case-insensitive KQL matching (`=~`) and replaced async-LRO boilerplate with synchronous `POST /listKeys` status check. |
| [azure-microsoft-automation-automationaccounts-credentials-read.md](src/content/events/azure-microsoft-automation-automationaccounts-credentials-read.md) | Clarified Automation `AuditEvent` logs mutations (not ARM `GET` reads) and marked `properties.userName` as REST-response-only metadata. |
| [azure-microsoft-batch-batchaccounts-listkeys-action.md](src/content/events/azure-microsoft-batch-batchaccounts-listkeys-action.md) | Replaced async-LRO boilerplate with synchronous `POST /listKeys` (`Succeeded`/`OK`) guidance. |
| [azure-microsoft-containerregistry-registries-listcredentials-action.md](src/content/events/azure-microsoft-containerregistry-registries-listcredentials-action.md) | Replaced async-LRO boilerplate with synchronous `POST /listCredentials` (`Succeeded`/`OK`) guidance. |
| [azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action.md](src/content/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action.md) | Replaced async-LRO boilerplate with synchronous `POST /listClusterAdminCredential` (`Succeeded`/`OK`) guidance. |


### Cross-Cloud Remediation Batch 12 — Slice 6 Completion & Slice 7 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [azure-microsoft-containerservice-managedclusters-listclusterusercredential-action.md](src/content/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action.md) | Replaced async-LRO boilerplate with synchronous `POST /listClusterUserCredential` (`Succeeded`/`OK`) guidance. |
| [azure-microsoft-datafactory-factories-pipelines-createrun-action.md](src/content/events/azure-microsoft-datafactory-factories-pipelines-createrun-action.md) | Replaced speculative `T1552`/`credential-access` with `T1648` (`[T1072, T1648]`, `[execution, lateral-movement]`); dropped tactic tag `"Lateral Movement"`; separated Synapse data-plane telemetry from ADF ARM Activity Logs. |
| [azure-microsoft-documentdb-databaseaccounts-listkeys-action.md](src/content/events/azure-microsoft-documentdb-databaseaccounts-listkeys-action.md) | Dropped tactic tag `"Credential Access"`. |
| [azure-microsoft-keyvault-vaults-keys-decrypt.md](src/content/events/azure-microsoft-keyvault-vaults-keys-decrypt.md) | Dropped `T1555.006`/`credential-access` -> `[T1530]` (`[collection]`, CMK data decryption; reading secrets uses `SecretGet`, not `KeyDecrypt`). |
| [azure-microsoft-operationalinsights-workspaces-sharedkeys-action.md](src/content/events/azure-microsoft-operationalinsights-workspaces-sharedkeys-action.md) | Replaced async-LRO boilerplate with synchronous `POST /sharedKeys` (`Succeeded`/`OK`) guidance. |
| [azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action.md](src/content/events/azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action.md) | Replaced async-LRO boilerplate with synchronous `POST /listKeys` (`Succeeded`/`OK`) guidance. |
| [azure-microsoft-storage-storageaccounts-listaccountsas-action.md](src/content/events/azure-microsoft-storage-storageaccounts-listaccountsas-action.md) | Dropped outlier `T1530`/`collection` -> `[T1552]` (`[credential-access]`, matching `listKeys/action`). |
| [azure-microsoft-web-sites-config-write.md](src/content/events/azure-microsoft-web-sites-config-write.md) | Dropped speculative `T1552`/`credential-access` and aligned to `[T1648, T1546]` (`[execution, persistence, privilege-escalation]`) for 3-cloud serverless parity. |
| [gcp-sts-exchangetoken.md](src/content/events/gcp-sts-exchangetoken.md) | Fixed sample `principalSubject` (external IdP subject) & `resourceName` (stripped `//iam.googleapis.com/`); specified `ADMIN_READ` Data Access logging explicitly. |
| [aws-createdbclustersnapshot.md](src/content/events/aws-createdbclustersnapshot.md) | Replaced `T1530` with `T1213.006` (*Databases*, `[T1213.006, T1578.001]`); linked `[StartExportTask](/events/aws-startexporttask/)`. |


### Cross-Cloud Remediation Batch 13 — Slice 7 AWS Databases, S3 Guardrails, VPC Peering & Azure Storage (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-createdbsnapshot.md](src/content/events/aws-createdbsnapshot.md) | Replaced `T1530` with `T1213.006` (*Databases*, `[T1213.006, T1578.001]`); linked `CreateDBClusterSnapshot` and `PutKeyPolicy`. |
| [aws-createvpcpeeringconnection.md](src/content/events/aws-createvpcpeeringconnection.md) | Aligned to `T1599` (`[defense-impairment]`, Policy #4) for 3-cloud VPC peering parity. |
| [aws-exporttabletopointintime.md](src/content/events/aws-exporttabletopointintime.md) | Replaced `T1530` with `T1213.006` (`[T1213.006, T1537]`); dropped tactic tag `"Exfiltration"`; added PITR & cross-account `s3BucketOwner`/bucket-policy notes. |
| [aws-modifydbclustersnapshotattribute.md](src/content/events/aws-modifydbclustersnapshotattribute.md) | Dropped extra `T1530`/`collection` -> `[T1537]` (`[exfiltration]`) for snapshot-sharing parity; dropped tactic tag `"Exfiltration"`. |
| [aws-putaccountpublicaccessblock.md](src/content/events/aws-putaccountpublicaccessblock.md) | Aligned `T1685` -> `T1686.001` (`[T1530, T1686.001]`, Policy #5) for parity with `PutBucketPublicAccessBlock` and Azure `storageAccounts/write`. |
| [aws-putbucketpolicy.md](src/content/events/aws-putbucketpolicy.md) | Added `collection` + `T1530` (`[T1530, T1537]`) for anonymous public bucket exposure (`"Principal": "*"`). |
| [aws-putbucketpublicaccessblock.md](src/content/events/aws-putbucketpublicaccessblock.md) | Added `defense-impairment` + `T1686.001` (`[T1530, T1686.001]`, Policy #5); fixed `Log Source` so account-level `PutAccountPublicAccessBlock` accurately cites `eventSource: s3.amazonaws.com`. |
| [aws-restoredbinstancefromdbsnapshot.md](src/content/events/aws-restoredbinstancefromdbsnapshot.md) | Replaced `T1530` with `T1213.006` (*Databases*). |
| [aws-startexporttask.md](src/content/events/aws-startexporttask.md) | Replaced `T1530` with `T1213.006` (`[T1213.006, T1537]`). |
| [azure-microsoft-storage-storageaccounts-write.md](src/content/events/azure-microsoft-storage-storageaccounts-write.md) | Replaced `exfiltration`/`T1537` with `collection`/`T1530` (`[T1686.001, T1530]`) for storage firewall/public-access parity. |


### Cross-Cloud Remediation Batch 14 — Slice 7 GCP Data-Sharing Parity & Slice 8 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [gcp-aiplatform-createcustomjob.md](src/content/events/gcp-aiplatform-createcustomjob.md) | Upgraded `[T1610, T1548, T1530]` -> `[T1610, T1548.005, T1496.001]` (`[execution, privilege-escalation, impact]`); fixed sample `wget` `Metadata-Flavor: Google` header, numeric job ID `resourceName`, and added `iam.serviceAccounts.actAs` in `authorizationInfo`. |
| [gcp-bigquery-tables-setiampolicy.md](src/content/events/gcp-bigquery-tables-setiampolicy.md) | Dropped `T1098.003`/`persistence`/`privilege-escalation` -> `[T1537]` (`[exfiltration]`); fixed `methodName` to `google.iam.v1.IAMPolicy.SetIamPolicy`, dropped tactic tag `"Exfiltration"`, and fixed `bq` CLI user-agent. |
| [gcp-compute-disks-setiampolicy.md](src/content/events/gcp-compute-disks-setiampolicy.md) | Replaced `T1098.003` (`[persistence, privilege-escalation]`) with `T1537` (`[exfiltration]`) for cross-project disk sharing parity. |
| [gcp-compute-networks-addpeering.md](src/content/events/gcp-compute-networks-addpeering.md) | Aligned to `T1599` (`[defense-impairment]`, Policy #4) for 3-cloud VPC peering parity. |
| [gcp-compute-snapshots-setiampolicy.md](src/content/events/gcp-compute-snapshots-setiampolicy.md) | Dropped `T1098.003`/`persistence`/`privilege-escalation` -> `[T1537]` (`[exfiltration]`) for exact parity with AWS `ModifySnapshotAttribute`. |
| [gcp-iamcredentials-signblob.md](src/content/events/gcp-iamcredentials-signblob.md) | Realigned `[T1528, T1548.005, T1537]` -> `[T1548.005, T1530]` (`[privilege-escalation, collection]`); fixed `Log Source` enablement guidance (`iam.googleapis.com` or `allServices` + `roles/logging.privateLogViewer`). |
| [gcp-pubsub-createsubscription.md](src/content/events/gcp-pubsub-createsubscription.md) | Upgraded `T1567` -> `T1567.004` (*Exfiltration Over Webhook*); dropped tactic tag `"Exfiltration"`; added `pubsub.subscriptions.create` to sample `authorizationInfo` and noted GCS/BigQuery export subscriptions. |
| [gcp-storage-setiampermissions.md](src/content/events/gcp-storage-setiampermissions.md) | Replaced `T1098.003` (`[persistence, privilege-escalation]`) with `[T1530, T1537]` (`[collection, exfiltration]`) for exact parity with AWS `PutBucketPolicy`. |
| [aws-deletebucket.md](src/content/events/aws-deletebucket.md) | Stripped `T1685.002`/`defense-impairment` -> `[T1485]` (`[impact]`, Policy #2 Option B); updated link to `/events/aws-putbucketlifecycle/`. |
| [aws-deletedbcluster.md](src/content/events/aws-deletedbcluster.md) | Added `T1490` (*Inhibit System Recovery*, `[T1485, T1490]`) for in-band `skipFinalSnapshot: true` + `deleteAutomatedBackups: true`. |


### Cross-Cloud Remediation Batch 15 — Slice 8 AWS Impact, Lifecycle Consolidation & Compute Parity (10 events + 1 consolidated redirect)

| Event | Key Changes Applied |
| --- | --- |
| [aws-deletedbinstance.md](src/content/events/aws-deletedbinstance.md) | Added `T1490` (*Inhibit System Recovery*, `[T1485, T1490]`) for in-band `skipFinalSnapshot: true` + `deleteAutomatedBackups: true`. |
| [aws-deletefilesystem.md](src/content/events/aws-deletefilesystem.md) | Normalized `service: AWS - EFS` and `tags: ["AWS", "EFS"]` (replacing raw CloudTrail subdomain `elasticfilesystem`). |
| [aws-deleteobjects.md](src/content/events/aws-deleteobjects.md) | Stripped `T1685.002`/`defense-impairment` -> `[T1485]` (`[impact]`, Policy #2 Option B). |
| [aws-deletetable.md](src/content/events/aws-deletetable.md) | Dropped `T1490` -> `[T1485]` (`DeleteTable` does not delete backups and creates a 35-day `$DeletedTableBackup` when PITR is enabled); dropped tactic tag `"Impact"`. |
| [aws-disablekey.md](src/content/events/aws-disablekey.md) | Replaced singleton `T1489` (*Service Stop*) with `[T1486, T1490]` (*Data Encrypted for Impact* + *Inhibit System Recovery*). |
| [aws-invokemodel.md](src/content/events/aws-invokemodel.md) | Dropped `T1530`/`collection` -> `[T1496.004]` (`[impact]`); replaced retired `PutFoundationModelEntitlement` with `PutUseCaseForModelAccess` / `aws-marketplace:Subscribe`. |
| [aws-putbucketlifecycle.md](src/content/events/aws-putbucketlifecycle.md) | Consolidated duplicate `aws-putbucketlifecycleconfiguration.md` (deleted, redirected in `astro.config.mjs`, Policy #1); mapped `[T1485.001, T1490, T1685.002]` (`[impact, defense-impairment]`); fixed sample `Filter.Prefix`. |
| [aws-putobjectlegalhold.md](src/content/events/aws-putobjectlegalhold.md) | Dropped `T1685`/`defense-impairment` -> `[T1490]` (`[impact]` only). |
| [aws-putobjectlockretention.md](src/content/events/aws-putobjectlockretention.md) | Dropped `T1685`/`defense-impairment` -> `[T1490]` (`[impact]` only); added `additionalEventData.objectRetentionInfo` to `Key Fields` & sample; updated link to `/events/aws-putbucketlifecycle/`. |
| [aws-runinstances.md](src/content/events/aws-runinstances.md) | Added `privilege-escalation` + `T1548.005` (`[T1578.002, T1496.001, T1548.005]`); noted sample `instancesSet.items` truncation (`minCount: 4`). |


### Cross-Cloud Remediation Batch 16 — Slice 8 AWS/Azure Impact & ML Compute Parity (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-schedulekeydeletion.md](src/content/events/aws-schedulekeydeletion.md) | Added `T1490` (*Inhibit System Recovery*, `[T1485, T1490]`) for CMEK-backed backup/snapshot destruction parity. |
| [azure-microsoft-authorization-locks-delete.md](src/content/events/azure-microsoft-authorization-locks-delete.md) | Added `T1490` (`[T1485, T1490]`) and Recovery Services vault backup-protection note/link. |
| [azure-microsoft-cognitiveservices-accounts-listkeys-action.md](src/content/events/azure-microsoft-cognitiveservices-accounts-listkeys-action.md) | Dropped `T1496.004`/`impact` -> `[T1552]` (`[credential-access]`) for key-listing parity; corrected `"deploy or invoke"` -> `"invoke"`. |
| [azure-microsoft-containerinstance-containergroups-write.md](src/content/events/azure-microsoft-containerinstance-containergroups-write.md) | Added `privilege-escalation` + `T1548.005` (`[T1610, T1578.002, T1496.001, T1548.005]`); documented modern Diagnostic Settings tables alongside legacy `_CL` tables. |
| [azure-microsoft-eventhub-namespaces-eventhubs-delete.md](src/content/events/azure-microsoft-eventhub-namespaces-eventhubs-delete.md) | Stripped `T1685.002`/`defense-impairment` -> `[T1485]` (`[impact]`, Policy #2 Option B). |
| [azure-microsoft-keyvault-vaults-delete.md](src/content/events/azure-microsoft-keyvault-vaults-delete.md) | Added `T1490` (`[T1485, T1490]`) for CMEK destruction parity. |
| [azure-microsoft-keyvault-vaults-secrets-purge.md](src/content/events/azure-microsoft-keyvault-vaults-secrets-purge.md) | Dropped `T1490` -> `[T1485]`, dropped tactic tag `"Impact"`, aligned `title: Microsoft.KeyVault/vaults/secrets/purge`. |
| [azure-microsoft-machinelearningservices-workspaces-computes-write.md](src/content/events/azure-microsoft-machinelearningservices-workspaces-computes-write.md) | Replaced `T1548` & `T1651` with `[T1578.002, T1496.001, T1548.005]` (`[defense-impairment, impact, privilege-escalation]`). |
| [azure-microsoft-recoveryservices-vaults-backupconfig-write.md](src/content/events/azure-microsoft-recoveryservices-vaults-backupconfig-write.md) | Dropped `T1685`/`defense-impairment` -> `[T1490]` (`[impact]`); distinguished `enhancedSecurityState` hybrid Security PIN vs. MUA Resource Guard and REST `AlwaysON` vs. CLI `AlwaysOn`. |
| [azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete.md](src/content/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete.md) | Removed leaked draft/changelog prose from sample caption. |


### Cross-Cloud Remediation Batch 17 — Slice 8 Completion & Slice 9 AWS Execution Parity (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [gcp-aiplatform-createinstance.md](src/content/events/gcp-aiplatform-createinstance.md) | Replaced `T1548` & `T1651` with `[T1578.002, T1496.001, T1548.005]` (`[defense-impairment, impact, privilege-escalation]`); replaced invalid `a2-highgpu-1g` + `acceleratorConfigs` pairing with `n1-standard-8` + `NVIDIA_TESLA_V100` and added `iam.serviceAccounts.actAs` to `authorizationInfo`. |
| [gcp-backupdr-deletebackup.md](src/content/events/gcp-backupdr-deletebackup.md) | Corrected GCP IAM permission from `backupdr.backups.delete` to `backupdr.bvbackups.delete` in Sample Event, `Event`, and `Key Fields`. |
| [gcp-compute-instances-insert.md](src/content/events/gcp-compute-instances-insert.md) | Upgraded `T1548` -> `T1548.005` (`[T1578.002, T1496.001, T1548.005]`). |
| [gcp-google-iam-admin-v1-deleteserviceaccountkey.md](src/content/events/gcp-google-iam-admin-v1-deleteserviceaccountkey.md) | Dropped `stealth` & `T1070` -> `[T1531]` (`[impact]`) for 3-cloud key-revocation parity (retained short-lived key cleanup IR check in `What to Investigate`). |
| [gcp-storage-buckets-update.md](src/content/events/gcp-storage-buckets-update.md) | Added `T1485.001` (*Lifecycle-Triggered Deletion*) and upgraded `T1685` -> `T1685.002` (`[T1490, T1485.001, T1685.002]`); removed non-existent `google.storage.v1.UpdateBucketRequest` `@type` from JSON API v1 sample. |
| [aws-createstack.md](src/content/events/aws-createstack.md) | Added `privilege-escalation` + `T1548.005` (`[T1072, T1548.005]`) for `requestParameters.roleARN` / `iam:PassRole`. |
| [aws-executecommand.md](src/content/events/aws-executecommand.md) | Dropped `lateral-movement` & `T1021.008` -> `[T1609]` (`[execution]`) for container-exec parity with AKS/GKE `pods/exec`. |
| [aws-opentunnel.md](src/content/events/aws-opentunnel.md) | Dropped tactic tag `"Lateral Movement"` and standardized `"EC2InstanceConnect"` (`tags: ["AWS", "EC2InstanceConnect"]`). |
| [aws-sendcommand.md](src/content/events/aws-sendcommand.md) | Dropped redundant parent `T1059` -> `[T1651]` (`[execution]`). |
| [aws-startbuild.md](src/content/events/aws-startbuild.md) | Upgraded bare `T1059` -> `[T1677, T1648, T1548.005]` (`[execution, privilege-escalation]`) for full CI/CD parity with `gcp-cloudbuild-createbuild.md`. |


### Cross-Cloud Remediation Batch 18 — Slice 9 Azure Execution & Slice 10 Start (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [azure-bastion-connect.md](src/content/events/azure-bastion-connect.md) | Added native `UserEmail` and `TunnelId` fields to `Key Fields`, `Sample Event`, and `What to Investigate`; dropped tactic tag `"Lateral Movement"`. |
| [azure-microsoft-automation-automationaccounts-jobs-write.md](src/content/events/azure-microsoft-automation-automationaccounts-jobs-write.md) | Added `lateral-movement` (`[execution, lateral-movement]`, `[T1651, T1072]`); added disabled-by-default Automation Diagnostic Settings and webhook/schedule ARM Activity Log blind-spot caveats. |
| [azure-microsoft-automation-automationaccounts-runbooks-write.md](src/content/events/azure-microsoft-automation-automationaccounts-runbooks-write.md) | Added `T1651` (`[T1651, T1072]`); documented companion `runbooks/draft/content/write` and `runbooks/publish/action` operations plus opt-in Automation Diagnostic Settings. |
| [azure-microsoft-compute-virtualmachines-runcommand-action.md](src/content/events/azure-microsoft-compute-virtualmachines-runcommand-action.md) | Dropped redundant `T1059` -> `[T1651]`; removed fabricated `properties.requestbody` shell script from `Sample Event`/`Key Fields`, warned that ARM omits `POST runCommand/action` request bodies, and added guest VM agent log recovery paths plus Managed Run Command (`runCommands/write`). |
| [azure-microsoft-containerservice-managedclusters-runcommand-action.md](src/content/events/azure-microsoft-containerservice-managedclusters-runcommand-action.md) | Upgraded `T1059` -> `T1059.013` (*Container CLI/API*, `[T1609, T1059.013]`); removed fabricated `properties.requestbody` `kubectl` command from `Sample Event`/`Key Fields` and added disabled-by-default AKS `kube-audit` Diagnostic Settings caveat. |
| [azure-microsoft-hybridcompute-machines-extensions-write.md](src/content/events/azure-microsoft-hybridcompute-machines-extensions-write.md) | Dropped tactic tag `"Execution"`; separated `runCommands/write` from machine extensions and corrected daemon attribution to `azcmagent` / `ExtensionService` (`gc_extension_service`). |
| [azure-microsoft-resources-deployments-write.md](src/content/events/azure-microsoft-resources-deployments-write.md) | Dropped single-cloud `T1651` -> `[T1072]` for IaC parity with `aws-createstack.md`; noted Tenant/Directory Activity Log routing for management-group and tenant-scoped deployments. |
| [azure-microsoft-web-sites-extensions-write.md](src/content/events/azure-microsoft-web-sites-extensions-write.md) | Distinguished ARM `sites/extensions/write` (`MSDeploy`/`onedeploy`/`zipdeploy`), Windows NuGet `sites/siteextensions/write`, and Kudu SCM data-plane pushes; separated Windows (`D:\home\...`) vs. Linux (`/home/...`) paths and flagged disabled-by-default App Service diagnostic logs plus the Kudu ARM blind spot. |
| [aws-changeresourcerecordsets.md](src/content/events/aws-changeresourcerecordsets.md) | Corrected sample Route 53 field casing from `"tTL"` to `"TTL"`. |
| [aws-createroute.md](src/content/events/aws-createroute.md) | Dropped over-mapped `T1686.001` -> `[T1599]` (*Network Boundary Bridging*) for 3-cloud routing parity. |


### Cross-Cloud Remediation Batch 19 — Slice 10 Kubernetes Audit, Routing, Peering & Resource Graph Telemetry (10 events)

| Event | Key Changes Applied |
| --- | --- |
| [aws-eks-kube-audit-pods-exec.md](src/content/events/aws-eks-kube-audit-pods-exec.md) | Documented Kubernetes 1.30/1.31+ WebSocket `kubectl exec` (`verb: "get"` vs. SPDY `verb: "create"`), aligned sample `kubectl/v1.31.2` to `verb: "get"`, and clarified GuardDuty direct EKS control-plane audit ingestion. |
| [aws-modifydbinstance.md](src/content/events/aws-modifydbinstance.md) | Added concise investigation notes for `masterUserPassword` reset redaction in CloudTrail alongside `backupRetentionPeriod: 0`, `deletionProtection: false`, and `cloudwatchLogsExportConfiguration.disableLogTypes`. |
| [aws-runtask.md](src/content/events/aws-runtask.md) | Added `privilege-escalation` + `T1548.005` and `impact` + `T1496.001` (`[T1610, T1548.005, T1496.001]`). |
| [azure-add-verified-domain.md](src/content/events/azure-add-verified-domain.md) | Added `"type": "Domain"` to `targetResources[0]` for sibling parity. |
| [azure-aks-kube-audit-pods-exec.md](src/content/events/azure-aks-kube-audit-pods-exec.md) | Warned that `kube-audit-admin` (`AKSAuditAdmin`) drops `get`/`list` verbs and misses K8s 1.30+ WebSocket `kubectl exec` (`Verb: "get"`); recommended full `kube-audit` (`AKSAudit`), matched `Verb: "get"` to `kubectl/v1.31.2`, and removed legacy `Category` column from resource-specific `AKSAudit` sample. |
| [azure-microsoft-keyvault-vaults-secrets-list.md](src/content/events/azure-microsoft-keyvault-vaults-secrets-list.md) | Dropped tactic tag `"Discovery"` (`tags: ["Azure", "Key Vault"]`). |
| [azure-microsoft-network-azurefirewalls-write.md](src/content/events/azure-microsoft-network-azurefirewalls-write.md) | Clarified `azureFirewalls/write` covers the firewall wrapper, linked `firewallPolicy` reference, and classic Standard rules, while Premium IDPS and Firewall Policy rules log under `firewallPolicies/write` and `ruleCollectionGroups/write`. |
| [azure-microsoft-network-routetables-routes-write.md](src/content/events/azure-microsoft-network-routetables-routes-write.md) | Dropped over-mapped `T1686.001` -> `[T1599]` (*Network Boundary Bridging*) for 3-cloud routing parity. |
| [azure-microsoft-network-virtualnetworkpeerings-write.md](src/content/events/azure-microsoft-network-virtualnetworkpeerings-write.md) | Retained `[T1599]` (Policy #4) and added cross-tenant / external-subscription peering risk context and investigation check. |
| [azure-microsoft-resourcegraph-resources-action.md](src/content/events/azure-microsoft-resourcegraph-resources-action.md) | Stated unambiguously that ARM does not emit `AzureActivity` records for read-only Resource Graph queries, replaced fabricated `AzureActivity` sample with compensating Entra ARM sign-in telemetry (`797f4846-ba00-4fd7-ba43-dac1f8f63013`), and dropped tactic tag `"Discovery"`. |


### Cross-Cloud Remediation Batch 20 — Slice 10 Completion & App Telemetry Parity (6 events + `logInspector.ts`)

| Event / File | Key Changes Applied |
| --- | --- |
| [azure-microsoftgraphactivitylogs-directory-recon.md](src/content/events/azure-microsoftgraphactivitylogs-directory-recon.md) | Clarified `SignInActivityId` joins strictly on `UniqueTokenIdentifier` (`uti` string, not `SigninLogs.Id`) and updated sample to a synthetic `uti` string. |
| [azure-vaultpatch.md](src/content/events/azure-vaultpatch.md) | Rewrote `Event`, `Log Source`, `Key Fields`, `What to Investigate`, and `Sample Event` to the authentic opt-in Key Vault resource-log `AuditEvent` `VaultPatch` schema (removing fabricated `AzureActivity` wrapper and draft-changelog prose), cross-linked `azure-microsoft-keyvault-vaults-write`, and aligned techniques to `[T1098.003, T1686.001]`. |
| [gcp-cloudsql-instances-update.md](src/content/events/gcp-cloudsql-instances-update.md) | Aligned sample `methodName: "cloudsql.instances.update"` with REST/Python client user-agent and `google.cloud.sql.v1.SqlInstancesUpdateRequest` `@type` (noting `gcloud sql instances patch` logs `cloudsql.instances.patch`). |
| [gcp-compute-routes-insert.md](src/content/events/gcp-compute-routes-insert.md) | Dropped over-mapped `T1686.001` -> `[T1599]` for 3-cloud routing parity; added top-level Compute Engine LRO `operation` (`first: true`) block and `operation.last: true` completion correlation guidance. |
| [gcp-dns-changes-create.md](src/content/events/gcp-dns-changes-create.md) | Fixed required `.change.` nesting (`protoPayload.request.change.additions`/`deletions`) and `@type` (`cloud.dns.api.ChangesCreateRequest`), noted singular `rrdata` in Audit Logs vs. plural `rrdatas` in REST, and added prior record in `deletions[]` for valid atomic repointing. |
| [gcp-gke-pods-exec-create.md](src/content/events/gcp-gke-pods-exec-create.md) | Separated always-on Admin Activity SPDY `io.k8s.core.v1.pods.exec.create` (`%2Factivity`, `NOTICE`) from opt-in Data Access K8s 1.30+ WebSocket `io.k8s.core.v1.pods.exec.get` (`%2Fdata_access`, `INFO`), aligned sample consistently, recommended regex `io.k8s.core.v1.pods.exec.(create\|get)`, and noted Metadata-level omission of `container`/`command` query parameters. |
| [src/utils/logInspector.ts](src/utils/logInspector.ts) | Updated AKS Kubernetes Audit detector and Quick Hunt generator to recognize resource-specific `AKSAudit` JSON records without a legacy `Category` column (omitting `Category` from Splunk queries when absent). |


### Catalog-Wide Hygiene Sweep & Attack Paths Sync

| File | Key Changes Applied |
| --- | --- |
| [azure-microsoft-sql-servers-administrators-write.md](src/content/events/azure-microsoft-sql-servers-administrators-write.md) | Dropped the final remaining tactic-name tag (`"Privilege Escalation"`) found by the 411-file catalog hygiene sweep. |
| [azure-entra-signinlogs-serviceprincipal.md](src/content/events/azure-entra-signinlogs-serviceprincipal.md) | Fixed broken dotted MITRE ATT&CK sub-technique URL (`T1550.001/` -> `T1550/001/`). |
| [src/data/attackPaths.ts](src/data/attackPaths.ts) | Synced step technique arrays to ATT&CK v19.1 remediation (`aws-assumerole`: added `T1548.005`; `gcp-iam-serviceaccounts-actas`: updated `T1078.004` -> `T1548.005`). |


### Final Build & Cross-Cloud Validation Summary (November 30, 2026)

- **Scope & Change Count:** Completed all 20 cross-cloud remediation batches plus catalog-wide hygiene sweep on branch `content/mitre-cross-cloud-audit` (**197** event files modified, **1** duplicate deleted and redirected — `aws-putbucketlifecycleconfiguration.md` -> `aws-putbucketlifecycle.md` — plus updates to `astro.config.mjs`, `src/utils/logInspector.ts`, `src/data/attackPaths.ts`, and `CONTENT_REVIEW_LOG.md`). Final catalog size: **411 events** (**193 AWS**, **129 Azure**, **89 GCP**).
- **Static Site Build (`npm run build`):** Passed cleanly (**659 pages** built in 18.03s; Pagefind indexed 656 pages; sitemap created). *Note: per repository guidance, `npm run build` validates static site generation and Astro content schemas, not a full standalone TypeScript check.*
- **Forensic & Rendered-HTML Validators (`--html`):**
  - AWS: **193 / 193 events — 0 errors** (`validate_aws_audit.mjs --html`).
  - Azure: **129 / 129 events — 0 errors** (`validate_azure_audit.mjs --html`).
  - GCP: **89 / 89 events — 0 errors** (`validate_gcp_audit.mjs --html`).
- **Route, Hygiene & ATT&CK Layer Checks:**
  - `dist/events/aws-putbucketlifecycleconfiguration/index.html` generated and redirects cleanly to `/events/aws-putbucketlifecycle/`.
  - `dist/tags/t1070/` and `dist/tags/t1489/` no longer exist (**0** mapped events each).
  - Catalog hygiene sweep: **0** tactic-name tags, **0** `/` or `,` characters in `tags`, **0** broken dotted ATT&CK sub-technique URLs, **0** broken `/events/` internal links, **0** `git diff --check` whitespace errors.
  - ATT&CK Navigator layers (`dist/layers/*.json`): **68** unique techniques in `combined.json` (**58** AWS, **53** Azure, **48** GCP).
- **Validation Limits:** All remediation work reflects documentation review and synthetic sample validation against AWS, Microsoft Learn, Google Cloud documentation, and MITRE ATT&CK Enterprise v19.1 (`src/data/mitre.ts`); captured-log lab validation against live cloud tenants remains separate. No commits, pushes, merges, or deployments were executed.


---

## 2026-12-31 — Round-2 Deep Accuracy Audit: Batch 1 (10 Live-Traffic Events)

**Branch:** `fix/audit-batch-1-live-traffic`
**Status:** Verified against live official AWS, Microsoft Learn, and Google Cloud documentation; synthetic samples refined (no live lab capture yet).
**Review level:** Documentation & log-schema precision audit prioritizing the 10 catalog events receiving active organic search/AI referrals (Google, Google Gemini, DuckDuckGo, OpenAI, WeChat).

### Scope and substantive changes

| Event | Severity | Key Changes Applied |
| --- | --- | --- |
| [aws-deleteaccesskey.md](src/content/events/aws-deleteaccesskey.md) | Moderate | Replaced impossible post-deletion `GetAccessKeyLastUsed` step (returns HTTP 404 `NoSuchEntity`) with historical CloudTrail (`userIdentity.accessKeyId`) and pre-deletion IAM Credential Report lookups; explicitly documented that deleting an `AKIA*` key does not invalidate active `ASIA*` STS sessions (`aws:TokenIssueTime` explicit deny required); added sample success omission note. |
| [aws-enableregion.md](src/content/events/aws-enableregion.md) | Moderate | Replaced `aws:RequestedRegion` with `account:TargetRegion` for policies/SCPs restricting `EnableRegion` itself (`EnableRegion` runs in `us-east-1`); documented that Organizations cross-account `EnableRegion` logs in the calling management/delegated-admin account's `us-east-1` trail; clarified `us-east-1` trail collection and sample preamble omissions. |
| [aws-updatedetector.md](src/content/events/aws-updatedetector.md) | Pass (Minor enrichment) | Added nested `features[].additionalConfiguration` runtime sub-features and Organizations delegated-admin `UpdateMemberDetectors` / `UpdateOrganizationConfiguration` pivots. |
| [aws-getparameter.md](src/content/events/aws-getparameter.md) | Moderate | Corrected KMS permission scope (`kms:Decrypt` required in caller IAM policy for both `alias/aws/ssm` and CMKs, plus key policy for CMKs); added companion `kms.amazonaws.com` `Decrypt` + `requestParameters.encryptionContext.PARAMETER_ARN` DFIR pivot; updated legacy SSM CloudTrail doc URL (`monitoring-cloudtrail-logs.html` -> `logging-using-cloudtrail.html`). |
| [aws-getcalleridentity.md](src/content/events/aws-getcalleridentity.md) | Moderate | Corrected `errorCode`/`errorMessage` guidance to state CloudTrail does not log pre-authentication failures (`InvalidClientTokenId`, `ExpiredToken`, `SignatureDoesNotMatch`); noted single-Region trail gap for global `sts.amazonaws.com` calls and sample preamble omission of EC2-only `sessionContext.ec2RoleDelivery`. |
| [aws-stoplogging.md](src/content/events/aws-stoplogging.md) | Pass (Minor enrichment) | Added Organizations trail authority (`NotOrganizationMasterAccountException`), CloudTrail Lake independence (`StopEventDataStoreIngestion`), and Event History console default `Read only = false` filter note. |
| [azure-add-app-role-assignment-to-service-principal.md](src/content/events/azure-add-app-role-assignment-to-service-principal.md) | Moderate | Fixed `AppRole.DisplayName` (`"Read and write all directory RBAC settings"`), fixed `modifiedProperties` serialization from JSON arrays (`"[\"...\"]"`) to Entra's JSON-quoted scalar strings (`"\"...\""` with `oldValue: null`), clarified resource vs. client SP entries in `targetResources` + `ServicePrincipal.ObjectID`/`DisplayName`, and listed Log Analytics `AuditLogs` PascalCase column names. |
| [azure-getblob.md](src/content/events/azure-getblob.md) | Moderate | Fixed 0-indexed `StorageBlobLogs.OperationCount` (`1` -> `0` in sample; updated Step 1 from summing `OperationCount` to `count()` + distinct `ObjectKey`/`Uri`), added `ObjectKey` and `AuthenticationHash` to `Key Fields` (resolving dangling preamble reference), and added `GetUserDelegationKey` (User Delegation SAS) pivot. |
| [azure-entra-hybrid-sync-agent-change.md](src/content/events/azure-entra-hybrid-sync-agent-change.md) | Critical | Fixed `loggedByService` for `Register connector` from `"Core Directory"` to `"Application Proxy"` (preventing silent SIEM misses); replaced `"type": "Other"` with `"type": "Connector"`; removed undocumented/fabricated `modifiedProperties` keys (`MachineName`, `ExternalIp`, `Feature`, `Status`) and updated Step 1 to verify live connector hosts in Entra admin center / Graph `onPremisesPublishingProfiles`; fixed broken Security deep dive link (`tshoot-*` -> `how-to-connect-pta-security-deep-dive`); added `AuditLogs` column mapping note. |
| [gcp-iap-authorizeuser.md](src/content/events/gcp-iap-authorizeuser.md) | Moderate | Updated outdated IAP audit doc URL (`audit-log-howto` -> `audit-logging`); expanded Data Access guidance to `DATA_READ` and `DATA_WRITE`; clarified `gce_instance`-specific `resource.labels`; aligned sample preamble VM name (`demiguise-infer-001`) with numeric `instance_id` `6100000000000000011`; fixed `protoPayload.status.code` to specify integer codes (`7` = `PERMISSION_DENIED`, `16` = `UNAUTHENTICATED`). |

### Validation performed

- Validated JSON syntax on all 10 modified sample payloads, verified MITRE ATT&CK v19.1 mappings against `src/data/mitre.ts`, and confirmed clean static build (`ASTRO_TELEMETRY_DISABLED=1 npm run build`).
- Documentation verification only; captured-log lab validation remains separate.

---

## 2026-12-31 — Round-2 Deep Accuracy Audit: Azure Catalog (72 Azure Event Pages + `logInspector.ts`)

**Branch:** `fix/audit-azure-catalog`
**Status:** Verified against live official Microsoft Learn REST API, Entra ID Audit Activities, Azure Monitor Log Analytics table schemas, and Microsoft Sentinel analytic rule references; synthetic samples refined (no live lab capture yet).
**Review level:** Documentation & log-schema precision audit across all 126 remaining Azure events (6 parallel research slices + manual review and systemic catalog sweep; 3 Azure events previously audited in Batch 1).

### Scope and substantive changes

- **55 Azure event pages** updated with verified doc/schema fixes across Entra ID, Azure Activity Log, AKS, Azure Bastion, Azure DevOps, Key Vault, Cosmos DB, Azure SQL, Azure Storage, Azure Arc, App Service/Functions, Microsoft Sentinel, and Azure Monitor.
- **17 additional Azure event pages** updated via systemic schema sweeps: renamed nonexistent `httpRequest.url` to official `HttpRequestInfo` property `httpRequest.uri` across all **26** affected Azure Activity Log samples (plus prose/Key Fields references), and corrected async HTTP `202 Accepted` records from `status.value: "Succeeded"` to `"Accepted"` across all **5** affected samples (`disks/beginGetAccess`, `snapshots/beginGetAccess`, `virtualMachines/delete`, `managedClusters/runCommand`, and `HybridCompute/machines/extensions/delete`).
- **Key critical & moderate corrections applied:**
  - **Entra ID `AuditLogs` precision:** Fixed `activityDisplayName` (`Update application` for Federated Identity Credentials; Unicode `U+2013` en-dash `"Update application – Certificates and secrets management"` with character-safe KQL warning; exact `CrossTenantAccessSettings` operation names; added `Verify domain` / `Add unverified domain` and `Reset password (by admin)` coverage), fixed `category` (`AuthorizationPolicy`, `CrossTenantAccessSettings` instead of `Policy`), fixed `loggedByService` (`Invited Users` for `Invite external user`; `Core Directory` vs. `Device Registration Service` for `Add device` vs. `Register device`), removed fabricated `modifiedProperties` / `additionalDetails` hunting keys (`Assignment.*`, `Owner`, `AuthenticationMethod`), fixed `Group.ObjectID` casing and Entra JSON-quoted scalar string + bracketed `KeyDescription` tuple serialization, and removed `Security Administrator` from `authorizationPolicy` write roles (`Privileged Role Administrator` / `Global Administrator`).
  - **Log Analytics resource-specific tables & Sign-In Logs:** Removed nonexistent `Category` / `OperationName` columns from resource-specific `AKSAuditAdmin`, `MicrosoftAzureBastionAuditLogs`, and `MicrosoftGraphActivityLogs` JSON samples (replacing with `Type` + `AadTenantId`/`OperationId` where applicable, and updated [src/utils/logInspector.ts](src/utils/logInspector.ts) to match `Type` cleanly); fixed `SigninLogs` table casing and `ResourceIdentity` (replacing `ResourceId`) on `Microsoft.ResourceGraph/resources/action`; removed nonexistent `uniqueTokenIdentifier` correlation claims for `StorageBlobLogs` and `AuditLogs`; replaced invalid `remoteNGC` and `tokenIssuerType == "ADFS"` (`ADFederationServices`); synced `MicrosoftGraphActivityLogs` `SignInActivityId` to `siInt001ExampleUtiToken01`.
  - **Azure platform & service schemas:** Replaced nonexistent `KeyUnwrapKey` (`KeyUnwrap`), `VaultPatchAccessPolicy` (`VaultPatch`/`VaultPut`/`VaultAccessPolicyChangedEventGridNotification`), `CDBDataPlaneRequests.AuthType` (`KeyType`/`AuthTokenType`/`AadPrincipalId`), `Pipelines.PipelineAuthorized` (`Pipelines.ResourceAuthorizedForPipeline`/`ForProject` and `ConnectionName`/`ConnectionType` keys), `scmBasicAuthEnabled` (`basicPublishingCredentialsPolicies/scm` & `/ftp` `properties.allow`), and `az deployment group export-template` (`show` + `export`); fixed `roleType` -> `type` in `add-role-definition`, `CopyBlob` 0-indexed `OperationCount: 0` + URI + `_ResourceId`, `listkeys` lowercase casing on Function host keys, deprecated `Microsoft.Security/securitySolutions/delete` -> `locations/securitySolutions/delete`, `StartRequest` vs. `EndRequest` `requestbody` behavior (`accessPolicies/write`, `virtualMachines/extensions/write`), tenant Directory Activity non-exportability via Diagnostic Settings (`elevateAccess`, `deployments/write`), Resource Graph `ResourceChanges` non-indexing of `diagnosticSettings`, `SentinelAudit` analytics-only scope (`SentinelHealth` for automation rules), Azure Policy-backed Sentinel Azure Activity connector, Azure SQL `SQL Security Manager` read-only admin scope / `AzureDiagnostics` `SQLSecurityAuditEvents` / no T-SQL `BACKUP`, Azure Files non-support of classic Storage Analytics, Azure Arc Linux `extd`/`gc_linux_service` vs. Windows `gc_extension_service.exe`, unattached/deallocated VM prerequisite for `disks/beginGetAccess`, `allowSharedKeyAccess: false` data-plane-only enforcement on `listAccountSas/action`, and `commandResults/read` ARM `GET` omission from `AzureActivity`.
  - **Stale / mismatched doc URLs fixed:** `azure-bastion-connect.md`, `azure-entra-signinlogs-serviceprincipal.md`, and `azure-update-user-authentication-methods.md`.

### Validation performed

- Parsed and validated every JSON sample across all 129 Azure event files (`0` JSON errors, `0` remaining `httpRequest.url`, `0` remaining HTTP `202` `Succeeded+Accepted` mismatches, `0` `OperationCount: 1`).
- Verified `git diff --check` (`0` whitespace errors), Quick Hunt compatibility in `src/utils/logInspector.ts`, and full static site build (`ASTRO_TELEMETRY_DISABLED=1 npm run build`).
- Documentation verification only; captured-log lab validation remains separate.

---

## 2026-12-31 — Round-2 Deep Accuracy Audit: GCP Catalog (42 GCP Event Pages)

**Branch:** `fix/audit-gcp-catalog`
**Status:** Verified against live official Google Cloud Audit Logging, Monitored Resource List, IAM/Org Policy/KMS/Storage/GKE/Eventarc/Cloud Run/Secret Manager REST references, and Google Workspace Admin SDK documentation; synthetic samples refined (no live lab capture yet).
**Review level:** Documentation & log-schema precision audit across all 88 remaining GCP events (4 parallel research slices + manual live-doc verification + systemic sibling check; 1 GCP event previously audited in Batch 1).

### Scope and substantive changes

- **42 GCP event pages** updated (all 41 auditor-flagged files + sibling `gcp-compute-disks-setiampolicy.md` caught by systemic check):
  - **IAM, Service Account Credentials & Workload Identity Federation:** Fixed critical Data Access enablement instructions across `GenerateAccessToken`, `implicitDelegation`, `SignJwt`, and `GenerateIdToken` (cannot enable Data Access independently on `iamcredentials.googleapis.com`; must enable on `iam.googleapis.com` or `allServices`, with `SignJwt`/`GenerateIdToken`/`SignBlob` classified under `ADMIN_READ`); corrected `CreateWorkloadIdentityPoolProvider` nonexistent `google.iam.admin.v1.WorkloadIdentityPoolProviders.*` -> `google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider` + LRO + doc link; fixed `CreateRole` and `UpdateRole` `resource.type: "iam_role"` and added `UpdateRole` `protoPayload.serviceData.permissionDelta`; converted `CreateServiceAccount`, `CreateServiceAccountKey`, and `UploadServiceAccountKey` Struct fields to documented `snake_case` and noted the `//iam.googleapis.com/` prefix on `authenticationInfo.serviceAccountKeyName`; aligned `SignBlob` `protoPayload.resourceName` to numeric `unique_id`.
  - **Cloud KMS, Secret Manager & Cloud Storage:** Fixed critical Cloud KMS unqualified short `protoPayload.methodName` (`DestroyCryptoKeyVersion`, `SetIamPolicy`), dedicated `resource.type` (`cloudkms_cryptokeyversion`, `cloudkms_cryptokey`), and `RestoreCryptoKeyVersion` -> `DISABLED` re-enable step; removed nonexistent Secret Manager `state: "DESTROY_SCHEDULED"` (delayed destruction emits `state: "DISABLED"` + `scheduledDestroyTime`); corrected critical false `storage.hmacKeys.create` claim (`constraints/iam.disableServiceAccountKeyCreation` / `iam.managed.disableServiceAccountKeyCreation` *does* block new service-account HMAC keys), documented mandatory `constraints/gcp.detailedAuditLoggingMode` for `protoPayload.request`/`response` on `storage.hmacKeys.create` and `storage.buckets.update`, and fixed invalid `gcloud storage buckets list --soft-deleted` -> `gcloud storage ls --buckets --soft-deleted --full`.
  - **Eventarc, Cloud Run, Cloud Functions, GKE & Compute Engine:** Fixed critical `Eventarc.CreateTrigger` classification (`DATA_WRITE` opt-in Data Access `%2Fdata_access` + `severity: INFO` + LRO, not default-on Admin Activity); fixed `compute.projects.setCommonInstanceMetadata` fabricated `commonInstanceMetadataDelta` -> real `projectMetadataDelta`; removed nonexistent `serviceData.policyDelta` from Compute Engine resource-level `snapshots.setIamPolicy` and `disks.setIamPolicy`; updated `Cloud Functions` (`cloud_function`) and `Cloud Run` (`cloud_run_revision`, non-split LRO audit log behavior); added `labels."command.gke.io/command"` and `container.googleapis.com` Data Access enablement (not `k8s.io`) on GKE `pods.exec`; added `desiredControlPlaneEndpointsConfig` on GKE `UpdateCluster`; added `compute.networks.updatePolicy` on `compute.routes.insert`; added LRO `operation` handling to `BackupDR.DeleteBackup` (plus integer `status.code == 9`), `cloudsql.backupRuns.delete` (plus `retainedBackups` vs. `finalBackupConfig`), `cloudsql.instances.update`, `compute.networks.addPeering`, and `Vertex AI NotebookService.CreateInstance` (plus fixed nonexistent `disablePublicIp` Org Policy).
  - **VPC-SC, Org Policy, BigQuery, Pub/Sub, Artifact Registry, OS Login & Google Workspace:** Fixed VPC-SC `cloudaudit.googleapis.com%2Fpolicy` (not `%2Fpolicy_denied`) and added required `methodSelectors` to `egressTo.operations`; removed invalid `inheritFromParent` on boolean Org Policy constraint `iam.disableServiceAccountKeyCreation`; fixed BigQuery always-on Data Access + `BigQueryRead.CreateReadSession` / `BigQueryAuditMetadata` + stale doc URL; fixed `pubsub_subscription` short `subscription_id` label; fixed nonexistent `artifact_registry_repository` resource type -> `audited_resource`; aligned `users.importSshPublicKey` (`DATA_WRITE` opt-in under `oslogin.googleapis.com` with synthetic JSON sample) and `users.sshPublicKeys.patch` (unlogged) with live `compute/docs/oslogin/view-audit-logs`; fixed critical Google Workspace 2SV event names (`ALLOW_STRONG_AUTHENTICATION`, `ENFORCE_STRONG_AUTHENTICATION`, `UNENROLL_USER_FROM_STRONG_AUTH`) and DWD parameter name (`API_CLIENT_NAME`, not `CLIENT_ID`), `GRANT_ADMIN_PRIVILEGE` vs. `ASSIGN_ROLE` parameters, `roles/logging.privateLogViewer` org-level Data Access notes, and stale `configure-data-access#workspace-audit-logs` URLs -> `gsuite-audit`.

### Validation performed

- Parsed and validated every JSON sample across all 89 GCP event files (`88` JSON blocks parsed, `0` errors; `0` remaining broken patterns).
- Verified `git diff --check` (`0` whitespace errors) and full static site build (`ASTRO_TELEMETRY_DISABLED=1 npm run build`).
- Documentation verification only; captured-log lab validation remains separate.

---

## 2026-12-31 — Round-2 Deep Accuracy Audit: AWS Catalog (83 AWS Event Pages)

**Branch:** `fix/audit-aws-catalog`
**Status:** Verified against live official AWS API References, AWS CloudTrail Event Reference & Service CloudTrail Integration guides, AWS Config Supported Resource Types, and AWS IAM Service Authorization Reference; synthetic samples refined (no live lab capture yet).
**Review level:** Documentation & log-schema precision audit across all 187 remaining AWS events (9 parallel research slices + manual live-doc verification + systemic sibling check; 6 AWS events previously audited in Batch 1).

### Scope and substantive changes

- **83 AWS event pages** updated (all 82 auditor-flagged files + sibling `aws-replaceiaminstanceprofileassociation.md` caught by systemic EC2 Query XML wrapper check):
  - **Critical CloudTrail schema & data-event fixes:**
    - **S3 `DeleteObjects` & `PutObjectLegalHold`:** Replaced fabricated `requestParameters.delete.objects` / per-object `resources[]` in `aws-deleteobjects.md` with real CloudTrail `"delete": ""` and bucket-wide `ARNPrefix` plus the June 2025 granular per-object `DeleteObject` companion event pivot; updated `aws-putobjectlegalhold.md` to document primary CloudTrail `eventName: PutObjectLockLegalHold` (matching `PutObjectLockRetention`) and `"legal-hold": ""` / `additionalEventData` caveats; fixed `PutObjectLockRetention` API impossibility (cannot set past `RetainUntilDate`; clear Governance mode with empty `Retention: {}` + bypass header or near-future date).
    - **EBS Direct APIs (`GetSnapshotBlock`):** Replaced nonexistent `AWS::EBS::Snapshot` CloudTrail data-event resource type with `AWS::EC2::Snapshot`, fixed EC2 snapshot ARN format (`arn:aws:ec2:<region>::snapshot/<id>`), documented outbound shared-snapshot blind spot (reads log only in caller's account), fixed invalid doc URL (`ebs-api-rec-cloudtrail.html`), and added matching EBS Direct API data-event caveats to `aws-createsnapshot.md`.
    - **EKS Access Entries & Audit Logs:** Fixed URI path parameter serialization on `CreateAccessEntry` (`requestParameters.name`) and `AssociateAccessPolicy` (`requestParameters.name` + URL-encoded `requestParameters.principalArn`, plus opt-in EKS audit-log note); fixed `aws-eks-kube-audit-pods-exec.md` `UpdateClusterConfig` `logging.clusterLogging` array schema and updated title (`pods/exec (get / create)`) to match Kubernetes 1.30+ WebSocket `verb: "get"`.
    - **EC2 Query XML wrappers & alternate parameter shapes:** Added real EC2 Query XML wrappers to `AssociateIamInstanceProfile` (`AssociateIamInstanceProfileRequest`/`Response`), sibling `ReplaceIamInstanceProfileAssociation` (`ReplaceIamInstanceProfileAssociationRequest`/`Response`), and `EnableSerialConsoleAccess` (`EnableSerialConsoleAccessRequest: ""` + `xmlns`); documented flat top-level parameter form on `AuthorizeSecurityGroupIngress` (`cidrIp`, `ipProtocol`, `fromPort`, `toPort`, `groupName`), shorthand parameters + `attributeType: "launchPermission"` on `ModifyImageAttribute`, `--attribute userData` scalar/attribute shape on `ModifyInstanceAttribute`, mutually exclusive `arn`/`name` on `RunInstances` in `aws-passrole.md`, and nested `instancesSet.items[].keyName` on `RunInstances`.
    - **Security Hub, Organizations & Route 53:** Updated `BatchUpdateFindings` to Security Hub's real PascalCase CloudTrail keys (`FindingIdentifiers`, `Workflow.Status`, `Note.Text`, `ProcessedFindings`) plus `BatchUpdateFindingsV2` and `securityhub:ASFFSyntaxPath/Workflow.Status`; redacted Organizations `CreateAccount` PII fields (`email`, `accountName`) to `"****"` and fixed broken doc link (`orgs_cloudtrail-integration.html`); fixed Route 53 `ChangeResourceRecordSets` camelCase `tTL` and removed nonexistent `ALIAS` record type in favor of `aliasTarget`.
  - **IAM, STS, SignIn & Identity Center precision:**
    - Fixed `PutRolePolicy` and `PutUserPolicy` `requestParameters.policyDocument` from RFC 3986 percent-encoding to CloudTrail's real JSON-escaped plain JSON string; replaced misapplied `HIDDEN_DUE_TO_SECURITY_REASONS` on `CreateSAMLProvider` with escaped SAML 2.0 XML (`100 KB` limit note); updated `AssumeRoleWithWebIdentity` `principalId` with full OIDC provider ARN prefix; added `userIdentity.sessionContext.assumedRoot: "true"` and denied-request logging scope to `AssumeRoot`; documented optional `UserName` + `AssumeRoot` root-credential handling on `CreateLoginProfile`, `DeactivateMFADevice`, and `DeleteLoginProfile`; updated `CreateOpenIDConnectProvider` unconditional optional `ThumbprintList`, `GetFederationToken` allowed STS APIs (`GetScopedCredentials`, `GetDelegatedAccessToken`), and pre-authentication SigV4 non-logging caveats on `GetSessionToken` and `UpdateAccessKey`.
    - Removed non-API `requestID` and `errorCode` from `AwsConsoleSignIn` events (`GetSigninToken`, `PasswordRecoveryCompleted`, `PasswordRecoveryRequested`) and added multi-Region (`us-east-1`, `us-east-2`, `us-west-2`) root `ConsoleLogin` hunt scope on `PasswordRecoveryRequested`.
    - Fixed `CreateAccountAssignment` `DescribePermissionSet` policy-enumeration APIs (`ListManagedPoliciesInPermissionSet` / `GetInlinePolicyForPermissionSet`) and removed nonexistent Identity Store `AddUserToGroup` (`CreateGroupMembership`); clarified inline `iam:PassRole` evaluation on `CreateFunction20150331` and `UpdateFunctionConfiguration20150331v2`.
  - **SSM, ECS, Lambda, RDS, DynamoDB, S3, KMS, Bedrock, GuardDuty, Macie, CloudWatch & Config:**
    - Fixed `StartSession`, `ResumeSession`, and `ExecuteCommand` redaction (`streamUrl` plaintext `wss://ssmmessages...` + `tokenValue: "Value hidden due to security reasons."`); fixed `SendCommand` unredacted `Parameters` recovery via `ssm:ListCommands` (not `ListCommandInvocations`/`GetCommandInvocation`); fixed `CreateAssociation` target-resolution (`DescribeAssociationExecutionTargets`) and `DeleteAssociation` cleanup fallback; fixed `ExecuteCommand` `DescribeTasks` (`taskDefinitionArn` + `overrides.taskRoleArn`, ~1-hour stopped-task window); fixed `GetParameters`/`GetParametersByPath`/`GetSecretValue`/`GetObject` KMS `Decrypt` `encryptionContext` pivots (`PARAMETER_ARN`, `SecretARN`, `aws:s3:arn`) and `BatchGetSecretValue` fan-out.
    - Fixed `CreateFunctionUrlConfig` `InvokeFunctionUrl` data event & CloudWatch metrics; added `additionalEventData.functionVersion` on `Invoke`; added `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` to `PutRule`; fixed `CreateDBClusterSnapshot` (`RestoreDBClusterFromSnapshot` inherits master password -> follow-on `ModifyDBCluster`, plus flat-vs-nested RDS variance) and `RestoreDBInstanceFromDBSnapshot` (`dBInstanceArn`); fixed `DeleteTable` immutable 35-day `SYSTEM` backup (`UpdateContinuousBackups` prerequisite, cannot delete via `DeleteBackup`) and `ExportTableToPointInTime` S3 write-permission restriction model; fixed `ListBuckets` kebab-case `bucket-region`, `PutAccountPublicAccessBlock` (`recipientAccountId`/`Host`, no `requestParameters.accountId`), and `PutBucketAcl` (no Object Ownership in `resources`).
    - Fixed `CreateKeyPair` (`"keyMaterial": "<sensitiveDataRemoved>"`), `CreateImage` (backend snapshots, no user `CreateSnapshot` event), `CreateInstanceExportTask` (imported-only eligibility, 1 TiB/single-NIC/no SSE-KMS, S3 Data Event warning), `ModifySnapshotAttribute` (only `createVolumePermission`/`productCodes`, not description), `CreateDevEndpoint` (`publicKeys` array + Glue CloudTrail link), `CreateGrant`/`DisableKey`/`PutKeyPolicy` (`responseElements.keyId`, `excludeManagementEventSources`, and `WriteOnly` trail caveats), `DeleteModelInvocationLoggingConfiguration`/`InvokeModel` (`agreement-marketplace.amazonaws.com` `CreateAgreementRequest`/`AcceptAgreementRequest` vs. IAM permission `aws-marketplace:Subscribe`), `DisableMacie` (irreversible findings/config wipe + multi-account prerequisite errors), `CreateIPSet`/`UpdateIPSet`/`DeleteMembers` (GuardDuty Trusted Entity Lists + `DisassociateFromAdministratorAccount` + S3 `PutObject` Data Event note), and CloudWatch/Config accuracy (`DeleteLogStream` native retention does not call `DeleteLogStream`; AWS Config does not track `AWS::Logs::LogGroup`/`MetricFilter`/`SubscriptionFilter` or `AWS::Config::ConfigRule` in `DeleteAlarms`, `DeleteConfigRule`, and `DeleteLogGroup`).
    - Fixed all stale/broken AWS doc URLs across 10 files (5 SSM `monitoring-cloudtrail-logs.html` -> `logging-using-cloudtrail.html`, 2 RDS missing `/latest/`, EICE `ec2-instance-connect-cloudtrail.html`, GuardDuty `logging-using-cloudtrail.html`, Glue `monitor-cloudtrail.html`), plus sample-preamble alignment on `CreatePolicy`, `CreateRole`, `CreateUser`, `CreateVirtualMFADevice`, and `RunTask`.

### Validation performed

- Parsed and validated every JSON sample across all 193 AWS event files (`193` JSON blocks parsed, `0` errors; `0` broken `/events/` internal links; `0` remaining broken URLs or misapplied schemas).
- Verified `git diff --check` (`0` whitespace errors) and full static site build (`ASTRO_TELEMETRY_DISABLED=1 npm run build`).
- Documentation verification only; captured-log lab validation remains separate.
