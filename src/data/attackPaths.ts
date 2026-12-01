export interface PathStep {
  eventSlug: string;
  eventTitle: string;
  tactic: string;
  techniques: string[];
  logStream: string;
  whatHappens: string;
  logArtifact: string;
  pivotToNext?: string;
  blindSpot?: string;
}

export interface AttackPath {
  slug: string;
  csp: 'AWS' | 'Azure' | 'GCP';
  title: string;
  subtitle: string;
  summary: string;
  tactics: string[];
  steps: PathStep[];
}

export const ATTACK_PATHS: AttackPath[] = [
  {
    slug: 'aws-key-to-exfil',
    csp: 'AWS',
    title: 'Compromised IAM User → Role Escalation → Blind Trail → S3 Copy',
    subtitle: 'Chaining CloudTrail management, STS read, and S3 data events across an AWS intrusion',
    summary:
      'Follow how a single compromised IAM identity establishes long-lived API persistence, pivots into a privileged role via STS, halts a CloudTrail trail, and copies sensitive bucket objects — and which correlation fields stitch each log together.',
    tactics: ['initial-access', 'persistence', 'privilege-escalation', 'defense-impairment', 'exfiltration'],
    steps: [
      {
        eventSlug: 'aws-consolelogin',
        eventTitle: 'ConsoleLogin',
        tactic: 'initial-access',
        techniques: ['T1078.004'],
        logStream: 'CloudTrail · Management (us-east-1)',
        whatHappens:
          'The adversary signs into the AWS Management Console with stolen IAM user credentials from an unfamiliar IP address, with MFA absent.',
        logArtifact:
          'Check responseElements.ConsoleLogin = Success, additionalEventData.MFAUsed = No, userIdentity.arn, and sourceIPAddress.',
        pivotToNext:
          'Carry userIdentity.arn, sourceIPAddress, and eventTime forward to find credential creation from the same console session.',
      },
      {
        eventSlug: 'aws-createaccesskey',
        eventTitle: 'CreateAccessKey',
        tactic: 'persistence',
        techniques: ['T1098.001'],
        logStream: 'CloudTrail · Management Write',
        whatHappens:
          'To survive password resets and script follow-on actions via aws-cli, the actor mints a new static IAM access key.',
        logArtifact:
          'Compare userIdentity.arn (creator) against requestParameters.userName (target) and capture responseElements.accessKey.accessKeyId.',
        pivotToNext:
          'Pivot on responseElements.accessKey.accessKeyId → search later CloudTrail events where userIdentity.accessKeyId matches this newly minted AKIA key.',
      },
      {
        eventSlug: 'aws-assumerole',
        eventTitle: 'AssumeRole',
        tactic: 'privilege-escalation',
        techniques: ['T1548.005', 'T1078.004', 'T1550.001'],
        logStream: 'CloudTrail · Management Read (STS)',
        whatHappens:
          'Using the new CLI key, the actor requests temporary credentials for a higher-privileged administrative IAM role.',
        logArtifact:
          'Inspect requestParameters.roleArn, responseElements.assumedRoleUser.arn, and the issued temporary key in responseElements.credentials.accessKeyId.',
        pivotToNext:
          'Pivot on the returned ASIA temporary key (responseElements.credentials.accessKeyId) → match userIdentity.accessKeyId on privileged actions.',
        blindSpot:
          'AssumeRole is recorded as a CloudTrail read management event — write-only trails miss this credential pivot.',
      },
      {
        eventSlug: 'aws-stoplogging',
        eventTitle: 'StopLogging',
        tactic: 'defense-impairment',
        techniques: ['T1685.002'],
        logStream: 'CloudTrail · Management Write',
        whatHappens:
          'Before touching production storage, the assumed role stops a regional CloudTrail trail in an attempt to blind downstream alerts.',
        logArtifact:
          'Verify requestParameters.name (trail ARN), errorCode absence, and confirm trail status via GetTrailStatus (IsLogging).',
        pivotToNext:
          'Switch from the stopped trail sink to independent 90-day CloudTrail Event history or secondary organization trails using the same ASIA accessKeyId.',
        blindSpot:
          'Stopping a trail does not halt CloudTrail Event history for management events, but it does stop S3/Lambda data events delivered only through that trail.',
      },
      {
        eventSlug: 'aws-copyobject',
        eventTitle: 'CopyObject',
        tactic: 'exfiltration',
        techniques: ['T1537'],
        logStream: 'CloudTrail · S3 Data Events',
        whatHappens:
          'The actor copies sensitive objects from a production bucket into an attacker-controlled staging bucket.',
        logArtifact:
          'Inspect requestParameters.bucketName (destination), requestParameters.x-amz-copy-source (origin), and resources[].accountId.',
        blindSpot:
          'S3 object operations require explicit CloudTrail Data Events (or S3 Server Access Logs) — without them, this final stage leaves no CloudTrail record.',
      },
    ],
  },
  {
    slug: 'azure-entra-to-secrets',
    csp: 'Azure',
    title: 'Conditional Access Weakening → Subscription RBAC Grant → Key Vault Read → Diagnostic Delete',
    subtitle: 'Tracing an intrusion across Microsoft Entra ID Audit, Azure Activity, and Key Vault resource logs',
    summary:
      'See how an adversary crosses the boundary from Microsoft Entra ID identity administration into Azure Resource Manager subscriptions, harvests Key Vault secrets via a newly privileged service principal, and tears down diagnostic log forwarding.',
    tactics: ['defense-impairment', 'privilege-escalation', 'credential-access'],
    steps: [
      {
        eventSlug: 'azure-update-conditional-access-policy',
        eventTitle: 'Update conditional access policy',
        tactic: 'defense-impairment',
        techniques: ['T1556.009'],
        logStream: 'Microsoft Entra ID · AuditLogs',
        whatHappens:
          'A compromised privileged Entra identity modifies an existing Conditional Access policy to exclude an account, IP range, or disable enforcement.',
        logArtifact:
          'Inspect initiatedBy.user.userPrincipalName, initiatedBy.user.ipAddress, and targetResources[].modifiedProperties oldValue vs. newValue.',
        pivotToNext:
          'Carry initiatedBy.user.userPrincipalName and ipAddress into AzureActivity to track Azure Resource Manager changes made by the same actor.',
      },
      {
        eventSlug: 'azure-microsoft-authorization-roleassignments-write',
        eventTitle: 'Microsoft.Authorization/roleAssignments/write',
        tactic: 'privilege-escalation',
        techniques: ['T1098.003'],
        logStream: 'Azure Activity Log · Administrative',
        whatHappens:
          'The actor grants Owner or privileged RBAC access at subscription scope to an attacker-controlled service principal.',
        logArtifact:
          'Check status.value = Succeeded, caller, and parse properties.responseBody for principalId (recipient), roleDefinitionId, and scope.',
        pivotToNext:
          'Pivot on the receiving principalId (NOT the caller!) → hunt Key Vault and resource logs where identity.claim.oid matches that service principal.',
        blindSpot:
          'Activity Log records contain multiple lifecycle phases (Started/Succeeded) and optional request/response bodies may be omitted depending on export pipeline.',
      },
      {
        eventSlug: 'azure-microsoft-keyvault-vaults-secrets-read',
        eventTitle: 'Microsoft.KeyVault/vaults/secrets/read',
        tactic: 'credential-access',
        techniques: ['T1555.006'],
        logStream: 'Azure Resource Diagnostics · Key Vault AuditEvent',
        whatHappens:
          'The newly privileged service principal authenticates and retrieves application secrets and connection strings from production Key Vaults.',
        logArtifact:
          'Correlate identity.claim.oid / appid, callerIpAddress, ResultType, and properties.id (specific secret URI accessed).',
        pivotToNext:
          'Search AzureActivity around the same timestamp and callerIpAddress for defense-impairment actions covering the actor’s tracks.',
        blindSpot:
          'Key Vault data-plane secret reads are NOT in the default Azure Activity Log — each vault needs Diagnostic Settings configured to capture AuditEvent.',
      },
      {
        eventSlug: 'azure-microsoft-insights-diagnosticsettings-delete',
        eventTitle: 'Microsoft.Insights/diagnosticSettings/delete',
        tactic: 'defense-impairment',
        techniques: ['T1685.002'],
        logStream: 'Azure Activity Log · Administrative',
        whatHappens:
          'The actor deletes diagnostic settings on the vault or subscription to sever log delivery to Log Analytics / Sentinel.',
        logArtifact:
          'Inspect resourceId (which resource lost export), caller, status.value, and correlationId.',
        blindSpot:
          'Subscription Activity Logs still retain 90 days natively in Azure even after a diagnostic setting is removed, but resource-level data-plane telemetry stops forwarding.',
      },
    ],
  },
  {
    slug: 'gcp-sa-key-to-log-wipe',
    csp: 'GCP',
    title: 'Service Account Key → Impersonation → IAM Policy Binding → Secret Read → Log Delete',
    subtitle: 'Connecting GCP Admin Activity and Data Access audit logs across an IAM abuse chain',
    summary:
      'Trace a classic GCP privilege escalation path: creating a persistent service account key, impersonating a high-privilege identity, adding a project-level role binding, reading Secret Manager values, and attempting to clear _Default logs.',
    tactics: ['persistence', 'privilege-escalation', 'credential-access', 'defense-impairment'],
    steps: [
      {
        eventSlug: 'gcp-google-iam-admin-v1-createserviceaccountkey',
        eventTitle: 'google.iam.admin.v1.CreateServiceAccountKey',
        tactic: 'persistence',
        techniques: ['T1098.001'],
        logStream: 'GCP Cloud Audit · Admin Activity',
        whatHappens:
          'An attacker with IAM key-creation privileges generates a downloadable private key for an existing project service account.',
        logArtifact:
          'Inspect protoPayload.authenticationInfo.principalEmail (creator), protoPayload.resourceName (target SA), and protoPayload.response.name (new key ID).',
        pivotToNext:
          'Pivot on the target service account email → search subsequent Cloud Audit logs where authenticationInfo.principalEmail matches the SA.',
      },
      {
        eventSlug: 'gcp-iam-serviceaccounts-actas',
        eventTitle: 'iam.serviceAccounts.actAs',
        tactic: 'privilege-escalation',
        techniques: ['T1548.005'],
        logStream: 'GCP Cloud Audit · Admin / Data Access',
        whatHappens:
          'The actor abuses actAs authority to attach or act through a more privileged service account in compute or workload contexts.',
        logArtifact:
          'Review protoPayload.authorizationInfo[].permission for iam.serviceAccounts.actAs alongside serviceAccountDelegationInfo.',
        pivotToNext:
          'Follow the delegated/target service account principal across Resource Manager policy updates in the same project.',
      },
      {
        eventSlug: 'gcp-add-iam-policy-binding',
        eventTitle: 'add-iam-policy-binding',
        tactic: 'privilege-escalation',
        techniques: ['T1098.003'],
        logStream: 'GCP Cloud Audit · Admin Activity (SetIamPolicy)',
        whatHappens:
          'Using gcloud or the Resource Manager API, the actor invokes SetIamPolicy to bind an additional role such as roles/editor to a controlled identity.',
        logArtifact:
          'Inspect protoPayload.serviceData.policyDelta.bindingDeltas (action: ADD, role, member) and compare full before/after bindings.',
        pivotToNext:
          'Pivot on the newly added member email from bindingDeltas → hunt Data Access logs for sensitive reads performed by that principal.',
      },
      {
        eventSlug: 'gcp-secretmanagerservice-accesssecretversion',
        eventTitle: 'SecretManagerService.AccessSecretVersion',
        tactic: 'credential-access',
        techniques: ['T1555.006'],
        logStream: 'GCP Cloud Audit · Data Access (DATA_READ)',
        whatHappens:
          'The newly elevated identity reads secret versions stored in Google Cloud Secret Manager.',
        logArtifact:
          'Inspect protoPayload.resourceName (secret & version), authenticationInfo.principalEmail, and requestMetadata.callerIp.',
        pivotToNext:
          'Correlate callerIp and principalEmail for follow-on attempts to erase Cloud Logging streams.',
        blindSpot:
          'Secret Manager reads require explicit Data Access (DATA_READ) audit logging enabled on secretmanager.googleapis.com.',
      },
      {
        eventSlug: 'gcp-google-logging-v2-loggingservicev2-deletelog',
        eventTitle: 'google.logging.v2.LoggingServiceV2.DeleteLog',
        tactic: 'defense-impairment',
        techniques: ['T1685.002'],
        logStream: 'GCP Cloud Audit · Admin Activity',
        whatHappens:
          'The actor invokes DeleteLog against a project log stream such as data_access in the _Default bucket to erase evidence of the secret read.',
        logArtifact:
          'Inspect protoPayload.request.logName (URL-encoded target log), authenticationInfo.principalEmail, and status.',
        blindSpot:
          'DeleteLog only removes entries from the global _Default bucket — protected _Required Admin Activity logs and externally routed log sinks remain intact.',
      },
    ],
  },
];
