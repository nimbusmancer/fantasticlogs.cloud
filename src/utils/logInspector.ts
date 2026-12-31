/**
 * Build-time extractor, path-annotated JSON renderer, and multi-SIEM
 * Quick Hunt starter query generator for Cloud Audit Log events.
 */

export interface HuntQuery {
  id: string;
  label: string;
  query: string;
}

export interface ExtractedSample {
  scenarioText: string;
  rawJson: string | null;
  logLabel: string;
  lines: { num: number; path: string; key: string; html: string }[];
  huntQueries: HuntQuery[];
}

const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function formatPrim(v: unknown): string {
  if (typeof v === 'string') return `<span class="js">"${esc(v)}"</span>`;
  if (typeof v === 'number') return `<span class="jn">${String(v)}</span>`;
  if (typeof v === 'boolean' || v === null) return `<span class="jb">${String(v)}</span>`;
  return esc(String(v));
}

function renderAnnotatedLines(value: unknown): { num: number; path: string; key: string; html: string }[] {
  const out: { path: string; key: string; html: string }[] = [];

  function walk(val: unknown, indent: number, path: string, keyPrefix: string, keyName: string, comma: string) {
    const pad = '  '.repeat(indent);
    if (val === null || typeof val !== 'object') {
      out.push({ path, key: keyName, html: `${pad}${keyPrefix}${formatPrim(val)}${comma}` });
      return;
    }

    if (Array.isArray(val)) {
      if (val.length === 0) {
        out.push({ path, key: keyName, html: `${pad}${keyPrefix}<span class="jp">[]</span>${comma}` });
        return;
      }
      out.push({ path, key: keyName, html: `${pad}${keyPrefix}<span class="jp">[</span>` });
      val.forEach((item, i) => {
        const c = i < val.length - 1 ? '<span class="jp">,</span>' : '';
        walk(item, indent + 1, path, '', keyName, c);
      });
      out.push({ path, key: keyName, html: `${pad}<span class="jp">]</span>${comma}` });
      return;
    }

    const entries = Object.entries(val as Record<string, unknown>);
    if (entries.length === 0) {
      out.push({ path, key: keyName, html: `${pad}${keyPrefix}<span class="jp">{}</span>${comma}` });
      return;
    }
    out.push({ path, key: keyName, html: `${pad}${keyPrefix}<span class="jp">{</span>` });
    entries.forEach(([k, v], i) => {
      const nextPath = path ? `${path}.${k}` : k;
      const c = i < entries.length - 1 ? '<span class="jp">,</span>' : '';
      const prefix = `<span class="jk">"${esc(k)}"</span><span class="jp">: </span>`;
      walk(v, indent + 1, nextPath, prefix, k, c);
    });
    out.push({ path, key: keyName, html: `${pad}<span class="jp">}</span>${comma}` });
  }

  walk(value, 0, '', '', '', '');
  return out.map((l, idx) => ({ num: idx + 1, ...l }));
}

const ENTRA_SIGNIN_TABLES: Record<string, string> = {
  SignInLogs: 'SigninLogs',
  NonInteractiveUserSignInLogs: 'AADNonInteractiveUserSignInLogs',
  ServicePrincipalSignInLogs: 'AADServicePrincipalSignInLogs',
  ManagedIdentitySignInLogs: 'AADManagedIdentitySignInLogs',
};

function detectLogLabel(parsed: any, csp?: string): string {
  if (parsed?.eventSource && parsed?.eventName) return 'AWS CloudTrail';
  if (parsed?.kind === 'Event' && typeof parsed?.apiVersion === 'string' && parsed.apiVersion.startsWith('audit.k8s.io/') && parsed?.verb) {
    return 'EKS Kubernetes Audit';
  }
  if (parsed?.protoPayload?.methodName) return 'GCP Cloud Audit';
  if (parsed?.activityDisplayName) return 'Entra ID Audit';
  if (typeof parsed?.category === 'string' && parsed.category in ENTRA_SIGNIN_TABLES) return 'Entra ID Sign-In';
  if (parsed?.Type === 'MicrosoftGraphActivityLogs' || parsed?.Category === 'MicrosoftGraphActivityLogs') return 'Microsoft Graph Log';
  if (
    parsed?.Type === 'AKSAuditAdmin' ||
    parsed?.Type === 'AKSAudit' ||
    (((parsed?.Category === 'kube-audit-admin' || parsed?.Category === 'kube-audit') || (typeof parsed?.AuditId === 'string' && parsed?.ObjectRef?.resource)) && parsed?.Verb)
  ) return 'AKS Kubernetes Audit';
  if ((parsed?.Type === 'MicrosoftAzureBastionAuditLogs' || parsed?.Category === 'BastionAuditLogs') && parsed?.OperationName) return 'Azure Bastion Log';
  if (typeof parsed?.actionId === 'string' && typeof parsed?.area === 'string' && typeof parsed?.actorUPN === 'string') {
    return 'Azure DevOps Audit';
  }
  if (parsed?.authorization?.action || parsed?.operationName?.value) return 'Azure Activity Log';
  if (parsed?.OperationName && parsed?.AccountName) return 'Azure Storage Log';
  if (parsed?.operationName) return 'Azure Resource Log';
  return csp ? `${csp} Sample Log` : 'Cloud Sample Log';
}

function buildHuntQueries(parsed: any): HuntQuery[] {
  // 1. AWS CloudTrail
  if (typeof parsed?.eventSource === 'string' && typeof parsed?.eventName === 'string') {
    const src = parsed.eventSource;
    const name = parsed.eventName;
    return [
      { id: 'fields', label: 'Fields', query: `eventSource: ${src}  AND  eventName: ${name}` },
      { id: 'native', label: 'CloudTrail Lake', query: `SELECT eventTime, userIdentity.arn, sourceIPAddress, errorCode\nFROM $EDS_ID\nWHERE eventSource = '${src}' AND eventName = '${name}'` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=aws:cloudtrail eventSource="${src}" eventName="${name}"` },
      { id: 'kql', label: 'Sentinel KQL', query: `AWSCloudTrail\n| where EventSource == "${src}" and EventName == "${name}"` },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: aws\n  service: cloudtrail\ndetection:\n  selection:\n    eventSource: '${src}'\n    eventName: '${name}'\n  condition: selection` },
    ];
  }

  // 1b. AWS EKS Kubernetes Audit Logs (CloudWatch /aws/eks/<cluster>/cluster)
  if (
    parsed?.kind === 'Event' &&
    typeof parsed?.apiVersion === 'string' &&
    parsed.apiVersion.startsWith('audit.k8s.io/') &&
    typeof parsed?.verb === 'string' &&
    parsed?.objectRef?.resource
  ) {
    const verb = parsed.verb;
    const res = parsed.objectRef.resource;
    const sub = parsed.objectRef.subresource ? String(parsed.objectRef.subresource) : '';
    const fieldsQ = sub
      ? `verb: ${verb}  AND  objectRef.resource: ${res}  AND  objectRef.subresource: ${sub}`
      : `verb: ${verb}  AND  objectRef.resource: ${res}`;
    const cwQ = sub
      ? `fields @timestamp, user.username, sourceIPs.0, verb, objectRef.namespace, objectRef.name\n| filter verb = "${verb}" and objectRef.resource = "${res}" and objectRef.subresource = "${sub}"`
      : `fields @timestamp, user.username, sourceIPs.0, verb, objectRef.namespace, objectRef.name\n| filter verb = "${verb}" and objectRef.resource = "${res}"`;
    const splQ = sub
      ? `sourcetype=aws:eks:audit verb="${verb}" objectRef.resource="${res}" objectRef.subresource="${sub}"`
      : `sourcetype=aws:eks:audit verb="${verb}" objectRef.resource="${res}"`;
    const kqlQ = sub
      ? `AWSCloudWatch\n| where Message has '"verb":"${verb}"' and Message has '"resource":"${res}"' and Message has '"subresource":"${sub}"'`
      : `AWSCloudWatch\n| where Message has '"verb":"${verb}"' and Message has '"resource":"${res}"'`;
    const sigmaSel = sub
      ? `    verb: '${verb}'\n    objectRef.resource: '${res}'\n    objectRef.subresource: '${sub}'`
      : `    verb: '${verb}'\n    objectRef.resource: '${res}'`;
    return [
      { id: 'fields', label: 'Fields', query: fieldsQ },
      { id: 'native', label: 'CloudWatch Insights', query: cwQ },
      { id: 'spl', label: 'Splunk', query: splQ },
      { id: 'kql', label: 'Sentinel KQL', query: kqlQ },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: kubernetes\n  service: audit\ndetection:\n  selection:\n${sigmaSel}\n  condition: selection` },
    ];
  }

  // 2. GCP Cloud Audit Logs
  if (typeof parsed?.protoPayload?.methodName === 'string') {
    const svc = typeof parsed.protoPayload.serviceName === 'string' ? parsed.protoPayload.serviceName : '';
    const method = parsed.protoPayload.methodName;
    const gcpFilter = svc
      ? `protoPayload.serviceName="${svc}"\nAND protoPayload.methodName="${method}"`
      : `protoPayload.methodName="${method}"`;
    const splFilter = svc
      ? `sourcetype=google:gcp:pubsub:message protoPayload.serviceName="${svc}" protoPayload.methodName="${method}"`
      : `sourcetype=google:gcp:pubsub:message protoPayload.methodName="${method}"`;
    const kqlFilter = svc
      ? `GCPAuditLogs\n| where ServiceName == "${svc}" and MethodName == "${method}"`
      : `GCPAuditLogs\n| where MethodName == "${method}"`;
    const sigmaSel = svc
      ? `    gcp.audit.service_name: '${svc}'\n    gcp.audit.method_name: '${method}'`
      : `    gcp.audit.method_name: '${method}'`;
    return [
      { id: 'fields', label: 'Fields', query: svc ? `protoPayload.serviceName: ${svc}  AND  protoPayload.methodName: ${method}` : `protoPayload.methodName: ${method}` },
      { id: 'native', label: 'Logs Explorer', query: gcpFilter },
      { id: 'spl', label: 'Splunk', query: splFilter },
      { id: 'kql', label: 'Sentinel KQL', query: kqlFilter },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: gcp\n  service: gcp.audit\ndetection:\n  selection:\n${sigmaSel}\n  condition: selection` },
    ];
  }

  // 3. Microsoft Entra ID Audit Logs
  if (typeof parsed?.activityDisplayName === 'string') {
    const act = parsed.activityDisplayName;
    return [
      { id: 'fields', label: 'Fields', query: `activityDisplayName: "${act}"` },
      { id: 'kql', label: 'Sentinel KQL', query: `AuditLogs\n| where OperationName == "${act}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:aad:audit activityDisplayName="${act}"` },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: azure\n  service: auditlogs\ndetection:\n  selection:\n    properties.message: '${act}'\n  condition: selection` },
    ];
  }

  // 3b. Microsoft Entra ID Sign-In Logs
  if (typeof parsed?.category === 'string' && parsed.category in ENTRA_SIGNIN_TABLES) {
    const cat = parsed.category;
    const table = ENTRA_SIGNIN_TABLES[cat];
    const proto = typeof parsed?.properties?.authenticationProtocol === 'string' ? parsed.properties.authenticationProtocol : '';
    const op = typeof parsed?.operationName === 'string' ? parsed.operationName : 'Sign-in activity';
    const fieldsQ = proto
      ? `category: "${cat}"  AND  properties.authenticationProtocol: "${proto}"`
      : `category: "${cat}"  AND  operationName: "${op}"`;
    const kqlQ = proto
      ? `${table}\n| where AuthenticationProtocol == "${proto}" and ResultType == "0"`
      : `${table}\n| where ResultType == "0"`;
    const splQ = proto
      ? `sourcetype=azure:aad:signin category="${cat}" properties.authenticationProtocol="${proto}"`
      : `sourcetype=azure:aad:signin category="${cat}" resultType="0"`;
    const sigmaSel = proto
      ? `    category: '${cat}'\n    properties.authenticationProtocol: '${proto}'`
      : `    category: '${cat}'\n    resultType: '0'`;
    return [
      { id: 'fields', label: 'Fields', query: fieldsQ },
      { id: 'kql', label: 'Sentinel KQL', query: kqlQ },
      { id: 'spl', label: 'Splunk', query: splQ },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: azure\n  service: signinlogs\ndetection:\n  selection:\n${sigmaSel}\n  condition: selection` },
    ];
  }

  // 3c. Microsoft Graph Activity Logs
  if ((parsed?.Type === 'MicrosoftGraphActivityLogs' || parsed?.Category === 'MicrosoftGraphActivityLogs') && typeof parsed?.RequestMethod === 'string' && typeof parsed?.RequestUri === 'string') {
    const method = parsed.RequestMethod;
    const uriPath = parsed.RequestUri.replace(/^https:\/\/graph\.microsoft\.com/i, '').split('?')[0];
    return [
      { id: 'fields', label: 'Fields', query: `RequestMethod: ${method}  AND  RequestUri: ${uriPath}` },
      { id: 'kql', label: 'Sentinel KQL', query: `MicrosoftGraphActivityLogs\n| where RequestMethod == "${method}" and RequestUri has "${uriPath}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:monitor:aad RequestMethod="${method}" RequestUri="*${uriPath}*"` },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: azure\n  service: graphactivitylogs\ndetection:\n  selection:\n    RequestMethod: '${method}'\n    RequestUri|contains: '${uriPath}'\n  condition: selection` },
    ];
  }

  // 3d. AKS Kubernetes Audit Logs (AKSAudit / AKSAuditAdmin / legacy kube-audit)
  if (
    (parsed?.Type === 'AKSAuditAdmin' || parsed?.Type === 'AKSAudit' || (parsed?.Category === 'kube-audit-admin' || parsed?.Category === 'kube-audit') || typeof parsed?.AuditId === 'string') &&
    typeof parsed?.Verb === 'string' &&
    parsed?.ObjectRef?.resource
  ) {
    const verb = parsed.Verb;
    const res = parsed.ObjectRef.resource;
    const sub = parsed.ObjectRef.subresource ? String(parsed.ObjectRef.subresource) : '';
    const table = (parsed.Type === 'AKSAuditAdmin' || parsed.Category === 'kube-audit-admin') ? 'AKSAuditAdmin' : 'AKSAudit';
    const catFilter = parsed.Category ? ` Category="${parsed.Category}"` : '';
    const fieldsQ = sub
      ? `Verb: ${verb}  AND  ObjectRef.resource: ${res}  AND  ObjectRef.subresource: ${sub}`
      : `Verb: ${verb}  AND  ObjectRef.resource: ${res}`;
    const kqlQ = sub
      ? `${table}\n| where Verb == "${verb}" and ObjectRef.resource == "${res}" and ObjectRef.subresource == "${sub}"`
      : `${table}\n| where Verb == "${verb}" and ObjectRef.resource == "${res}"`;
    const splQ = sub
      ? `sourcetype=azure:monitor:aks${catFilter} Verb="${verb}" ObjectRef.resource="${res}" ObjectRef.subresource="${sub}"`
      : `sourcetype=azure:monitor:aks${catFilter} Verb="${verb}" ObjectRef.resource="${res}"`;
    const sigmaSel = sub
      ? `    verb: '${verb}'\n    objectRef.resource: '${res}'\n    objectRef.subresource: '${sub}'`
      : `    verb: '${verb}'\n    objectRef.resource: '${res}'`;
    return [
      { id: 'fields', label: 'Fields', query: fieldsQ },
      { id: 'kql', label: 'Sentinel KQL', query: kqlQ },
      { id: 'spl', label: 'Splunk', query: splQ },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: kubernetes\n  service: audit\ndetection:\n  selection:\n${sigmaSel}\n  condition: selection` },
    ];
  }

  // 3e. Azure Bastion Audit Logs
  if ((parsed?.Type === 'MicrosoftAzureBastionAuditLogs' || parsed?.Category === 'BastionAuditLogs') && typeof parsed?.OperationName === 'string') {
    const op = parsed.OperationName;
    return [
      { id: 'fields', label: 'Fields', query: `Type: MicrosoftAzureBastionAuditLogs  AND  OperationName: ${op}` },
      { id: 'kql', label: 'Sentinel KQL', query: `MicrosoftAzureBastionAuditLogs\n| where OperationName =~ "${op}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:monitor:bastion OperationName="${op}"` },
    ];
  }

  // 3f. Azure DevOps Audit Logs
  if (typeof parsed?.actionId === 'string' && typeof parsed?.area === 'string' && typeof parsed?.actorUPN === 'string') {
    const area = parsed.area;
    const actionId = parsed.actionId;
    return [
      { id: 'fields', label: 'Fields', query: `area: ${area}  AND  actionId: ${actionId}` },
      { id: 'kql', label: 'Sentinel KQL', query: `AzureDevOpsAuditing\n| where Area == "${area}" and OperationName == "${actionId}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:devops:audit area="${area}" actionId="${actionId}"` },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: azure\n  service: devops\ndetection:\n  selection:\n    area: '${area}'\n    actionId: '${actionId}'\n  condition: selection` },
    ];
  }

  // 4. Azure Activity Log
  const azAction =
    typeof parsed?.authorization?.action === 'string'
      ? parsed.authorization.action
      : typeof parsed?.operationName?.value === 'string'
        ? parsed.operationName.value
        : '';
  if (azAction) {
    return [
      { id: 'fields', label: 'Fields', query: `operationName.value: ${azAction}` },
      { id: 'kql', label: 'Sentinel KQL', query: `AzureActivity\n| where OperationNameValue =~ "${azAction}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:monitor:activity operationName.value="${azAction}"` },
      { id: 'sigma', label: 'Sigma', query: `logsource:\n  product: azure\n  service: activitylogs\ndetection:\n  selection:\n    operationName: '${azAction}'\n  condition: selection` },
    ];
  }

  // 5. Azure Storage Log
  if (typeof parsed?.OperationName === 'string' && typeof parsed?.AccountName === 'string') {
    const op = parsed.OperationName;
    return [
      { id: 'fields', label: 'Fields', query: `OperationName: ${op}` },
      { id: 'kql', label: 'Sentinel KQL', query: `StorageBlobLogs\n| where OperationName == "${op}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:storage:blob OperationName="${op}"` },
    ];
  }

  // 6. Azure Resource Diagnostic Log
  if (typeof parsed?.operationName === 'string') {
    const op = parsed.operationName;
    return [
      { id: 'fields', label: 'Fields', query: `operationName: ${op}` },
      { id: 'kql', label: 'Sentinel KQL', query: `AzureDiagnostics\n| where OperationName =~ "${op}"` },
      { id: 'spl', label: 'Splunk', query: `sourcetype=azure:diagnostics operationName="${op}"` },
    ];
  }

  return [];
}

export function extractSampleLog(body: string | undefined, csp?: string): ExtractedSample {
  if (!body) return { scenarioText: '', rawJson: null, logLabel: 'Sample Log', lines: [], huntQueries: [] };

  const sampleSection = body.match(/###\s+Sample Event\s*\n([\s\S]*?)(?=\n###\s+|$)/);
  if (!sampleSection) return { scenarioText: '', rawJson: null, logLabel: 'Sample Log', lines: [], huntQueries: [] };

  const sectionBody = sampleSection[1];
  const codeMatch = sectionBody.match(/```(?:json)?\s*\n([\s\S]*?)```/);
  const prosePart = (codeMatch ? sectionBody.slice(0, codeMatch.index) : sectionBody).trim();
  const scenarioText = prosePart
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();

  if (!codeMatch) {
    return {
      scenarioText,
      rawJson: null,
      logLabel: csp ? `${csp} Audit Log` : 'Audit Log',
      lines: [],
      huntQueries: [],
    };
  }

  const rawText = codeMatch[1].trim();
  try {
    const parsed = JSON.parse(rawText);
    const pretty = JSON.stringify(parsed, null, 2);
    return {
      scenarioText,
      rawJson: pretty,
      logLabel: detectLogLabel(parsed, csp),
      lines: renderAnnotatedLines(parsed),
      huntQueries: buildHuntQueries(parsed),
    };
  } catch {
    return {
      scenarioText,
      rawJson: rawText,
      logLabel: csp ? `${csp} Sample Log` : 'Sample Log',
      lines: rawText.split('\n').map((line, i) => ({
        num: i + 1,
        path: '',
        key: '',
        html: esc(line),
      })),
      huntQueries: [],
    };
  }
}
