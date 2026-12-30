export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/** Thrown when a sensitive action was held for four-eyes approval (HTTP 202). The page shows the message; the requester runs it from Approvals once approved. */
export class ApprovalRequiredError extends ApiError {
  readonly approvalId: string
  constructor(approvalId: string) {
    super(202, 'APPROVAL_REQUIRED')
    this.approvalId = approvalId
  }
}

async function request<T>(method: string, url: string, body?: unknown, approvalId?: string): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (approvalId) headers['X-Approval-Id'] = approvalId
  const res = await fetch(url, {
    method,
    credentials: 'include', // Windows auth (Kerberos/NTLM) + MFA session cookie
    headers,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  })
  if (res.status === 202) {
    const d = await res.clone().json().catch(() => null) as { approvalRequired?: boolean; approvalId?: string } | null
    if (d?.approvalRequired && d.approvalId) {
      window.dispatchEvent(new CustomEvent('sg-approval', { detail: d.approvalId }))
      throw new ApprovalRequiredError(d.approvalId)
    }
  }
  if (!res.ok) {
    let msg = res.statusText
    try { msg = (await res.json()).error ?? msg } catch { /* not json */ }
    throw new ApiError(res.status, msg)
  }
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

export const api = {
  get: <T,>(url: string) => request<T>('GET', url),
  post: <T,>(url: string, body?: unknown) => request<T>('POST', url, body ?? {}),
  put: <T,>(url: string, body: unknown) => request<T>('PUT', url, body),
  del: <T,>(url: string) => request<T>('DELETE', url),
  /** Runs an approved four-eyes request exactly as it was held (same method, path, query and body). */
  replay: <T,>(a: { id: string; method: string; path: string; query?: string; body?: string }) =>
    request<T>(a.method, a.path + (a.query ?? ''), a.method === 'GET' || a.method === 'DELETE' && !a.body ? undefined : (a.body ?? '{}'), a.id),
}

/** Builds `/api/...?id=<encoded>` for directory objects addressed by sAMAccountName or DN. */
export const withId = (url: string, id: string) => `${url}?id=${encodeURIComponent(id)}`

/** A technician install code for one device (15 minutes; the agent's "Install with ServerGuard" window takes it). */
export interface InstallCodeIssued { machine: string; code: string; expiresUtc: string }

export interface Me {
  user: string
  roles: string[]
  mfaRequired: boolean
  mfaEnrolled: boolean
  mfaVerified: boolean
  /** Set by the client: the user manages one or more branches (Platform module). */
  branchAdmin?: boolean
}

export interface SystemInfo {
  machine: string
  domain: string
  os: string
  processors: number
  uptimeSeconds: number
  totalMemoryBytes: number
  drives: { name: string; label: string; totalBytes: number; freeBytes: number }[]
  version: string
}

export interface AuditEntry {
  sequence: number
  timestampUtc: string
  actor: string
  action: string
  target?: string
  details?: string
  success: boolean
  sourceIp?: string
}

export interface ChainVerification { isValid: boolean; brokenAtSequence?: number; reason?: string }

export const formatBytes = (n: number) => {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`
}

// ---------------- Domain ----------------

export type CheckState = 'ok' | 'warning' | 'failed'

export interface DomainStatus {
  computerName: string
  operatingSystem?: string
  isServer: boolean
  partOfDomain: boolean
  joinedDomain?: string
  isDomainController: boolean
  adRoleInstalled: boolean | null
  adModuleAvailable: boolean
  rebootPending: boolean
  network: { alias: string; dhcp: boolean; addresses: string[]; dnsServers: string[] }[]
  checks: { key: string; state: CheckState; detail?: string }[]
  domain?: DomainInfo
  domainError?: string
}

export interface DomainInfo {
  dnsRoot: string
  netBiosName: string
  distinguishedName: string
  domainMode?: string
  forestMode?: string
  pdcEmulator?: string
  ridMaster?: string
  infrastructureMaster?: string
  schemaMaster?: string
  domainNamingMaster?: string
  usersContainer?: string
  computersContainer?: string
  domainControllers: { hostName: string; iPv4Address?: string; site?: string; isGlobalCatalog: boolean; isReadOnly: boolean; operatingSystem?: string }[]
}

export interface Operation {
  id: string
  kind: string
  actor: string
  target?: string
  startedUtc: string
  finishedUtc?: string
  status: 'running' | 'succeeded' | 'failed'
  rebootRequired: boolean
  log: string[]
}

// ---------------- Directory ----------------

export interface OrganizationalUnit { name: string; distinguishedName: string; description?: string; protected: boolean }

export interface AdUser {
  samAccountName: string
  name: string
  displayName?: string
  givenName?: string
  surname?: string
  userPrincipalName?: string
  email?: string
  department?: string
  title?: string
  description?: string
  phone?: string
  enabled: boolean
  lockedOut: boolean
  passwordExpired: boolean
  passwordNeverExpires: boolean
  lastLogon?: string
  passwordLastSet?: string
  created?: string
  distinguishedName: string
  memberOf: string[]
}

export interface NewUser {
  givenName: string
  surname?: string
  samAccountName: string
  password?: string
  ouDn?: string
  displayName?: string
  email?: string
  department?: string
  title?: string
  phone?: string
  description?: string
  changePasswordAtLogon?: boolean
  enabled?: boolean
  groups?: string[]
}

export interface AdGroup {
  name: string
  samAccountName: string
  description?: string
  scope?: string
  category?: string
  memberCount: number
  isCritical: boolean
  distinguishedName: string
}

export interface AdGroupMember { name: string; samAccountName?: string; objectClass: string; distinguishedName: string }

export interface AdComputer {
  name: string
  dnsHostName?: string
  operatingSystem?: string
  operatingSystemVersion?: string
  iPv4Address?: string
  description?: string
  enabled: boolean
  lastLogon?: string
  created?: string
  distinguishedName: string
}

export interface ImportRowResult { row: number; samAccountName: string; success: boolean; error?: string; generatedPassword?: string }

/** Parent container of a DN: "CN=x,OU=IT,DC=a,DC=b" -> "OU=IT,DC=a,DC=b". Handles escaped commas. */
export const parentDn = (dn: string) => {
  for (let i = 0; i < dn.length; i++) {
    if (dn[i] === '\\') { i++; continue }
    if (dn[i] === ',') return dn.slice(i + 1)
  }
  return ''
}

/** Friendly path of a container DN: "OU=Sales,OU=HQ,DC=corp,DC=com" -> "HQ / Sales". */
export const ouPath = (dn: string) =>
  dn.split(/,(?=(?:OU|CN|DC)=)/i).filter(p => /^(OU|CN)=/i.test(p)).map(p => p.slice(3).replace(/\\(.)/g, '$1')).reverse().join(' / ')

// ---------------- Backup ----------------

export type ScheduleKind = 'manual' | 'daily' | 'hourly'
export type RunStatus = 'running' | 'succeeded' | 'warning' | 'failed'

export interface VaultStatus { initialized: boolean; vaultId?: string; createdUtc?: string; fingerprint?: string }

export interface BackupJob {
  id?: string
  name: string
  enabled: boolean
  includeConfig: boolean
  includeAdExport: boolean
  includeGpo: boolean
  includeSystemState: boolean
  systemStateVolume?: string | null
  folders: string[]
  useVss: boolean
  destinations: string[]
  cloudTargets?: string[]
  schedule: { kind: ScheduleKind; time: string; days: number[]; intervalHours: number }
  retention: { keepLast: number; keepWeekly: number; keepMonthly: number }
  verifyAfterBackup: boolean
}

export interface BackupRun {
  id: string
  jobId: string
  jobName: string
  trigger: string
  actor?: string
  startedUtc: string
  finishedUtc?: string
  status: RunStatus
  archiveName?: string
  archiveBytes: number
  sourceBytes: number
  fileCount: number
  verified: boolean
  copiedTo: string[]
  error?: string
  log: string[]
}

export interface JobView { job: BackupJob; nextRun?: string; lastRun?: BackupRun }

export interface BackupCapabilities {
  windowsServerBackup: boolean | null
  groupPolicyModule: boolean
  activeDirectoryModule: boolean
  systemDrive: string
  volumes: { name: string; label: string; freeBytes: number; totalBytes: number }[]
}

export interface ArchiveInfo {
  path: string
  fileName: string
  location: string
  sizeBytes: number
  backupId: string
  vaultId: string
  jobId: string
  jobName: string
  host: string
  createdUtc: string
  currentVault: boolean
  error?: string
}

export interface ArchiveManifest {
  backupId: string
  chunkCount: number
  compressedBytes: number
  totalBytes: number
  entries: { path: string; size: number; sha256: string; modified: string }[]
  warnings: string[]
  completedUtc: string
}

// ---------------- Group Policy ----------------

export interface GpoLink { targetDn: string; enabled: boolean; enforced: boolean; order: number }
export interface GpoInfo {
  id: string; name: string; status?: string; description?: string; created?: string; modified?: string; isDefault: boolean; links: GpoLink[]
}
export interface GpoTemplate {
  id: string; category: string; scope: 'user' | 'computer'
  parameters: { key: string; kind: 'int' | 'text' | 'path'; default: string | number }[]
  settings: { key: string; valueName: string; type: string; value: string | number }[]
}
export interface TimeSyncSettings { ntpServers: string; timeZoneId?: string | null; maxOffsetSeconds: number }
export interface TimeZoneOption { id: string; name: string }
export interface TimeDeviceRow { id: string; machineName: string; online: boolean; offsetSeconds?: number | null; timeZoneId?: string; timeSource?: string; drift: boolean; wrongZone: boolean }
export interface TimeSyncOverview {
  settings: TimeSyncSettings; pdcEmulator?: string; thisServerIsPdc: boolean; pdcSource?: string; pdcAppliedUtc?: string
  devices: TimeDeviceRow[]; zones: TimeZoneOption[]
}
export interface RemoteSupportOverview {
  deployed: boolean; groupDn?: string; groupName?: string; allowRdp: boolean; allowAssistance: boolean; gpoId?: string; deployedUtc?: string
}
export interface PortalShortcutOverview {
  deployed: boolean; name?: string; serverUrl?: string; portalUrl: string; target: 'everyone' | 'group' | 'ou'; targetDn?: string; targetName?: string
  gpoId?: string; deployedUtc?: string; suggestedUrl: string; certificateSelfSigned: boolean
}
export interface TemplateWarning { code: string; count: number }
export interface PasswordPolicy {
  minPasswordLength: number; complexityEnabled: boolean; passwordHistoryCount: number; maxPasswordAgeDays: number
  minPasswordAgeDays: number; lockoutThreshold: number; lockoutDurationMinutes: number; lockoutObservationWindowMinutes: number
}

// ---------------- File server ----------------

export type AccessLevel = 'read' | 'modify' | 'fullControl'
export interface ShareInfo { name: string; path: string; description?: string; accessBased: boolean; encrypted: boolean; currentUsers: number; isSystem: boolean }
export interface AclEntry { identity: string; sid: string; rights: string; type: string; inherited: boolean; appliesTo: string; pathOnly: boolean }
export interface FolderNode { name: string; relativePath: string; hasChildren: boolean; inheritanceEnabled: boolean; hasExplicitRules: boolean }
export interface FolderList { folders: FolderNode[]; truncated: boolean }
export interface HomeFolderSettings { root?: string | null; shareName: string; driveLetter: string; autoCreate: boolean }
export type HomeStatus = 'none' | 'ok' | 'missingFolder' | 'elsewhereConfigured' | 'needsRepair'
export interface HomeFolderUser { sam: string; name?: string; homeDirectory?: string; homeDrive?: string; status: HomeStatus; alsoHasAccess: string[] }
export interface HomeSetupResult { root: string; share: string; warnings: string[] }
export interface FolderAcl { path: string; owner?: string; inheritanceEnabled: boolean; entries: AclEntry[] }
export interface SessionInfo { sessionId: string; user?: string; computer?: string; openFiles: number; seconds: number }
export interface OpenFileInfo { fileId: string; path: string; user?: string; computer?: string; locks: number }
export interface QuotaInfo { path: string; limitBytes: number; usageBytes: number; softLimit: boolean; description?: string }
export interface ScreenInfo { path: string; groups: string[]; active: boolean }
export interface FsrmStatus { installed: boolean | null; moduleAvailable: boolean }

// ---------------- Monitoring / agents ----------------

export type Severity = 'info' | 'warning' | 'critical'
export interface Alert {
  key: string; severity: Severity; category: string; title: string; detail?: string; source?: string
  raisedUtc: string; lastSeenUtc: string; resolvedUtc?: string; acknowledgedBy?: string; count: number
}
export interface MetricPoint { at: string; cpu: number; memoryPercent: number }
export interface DefenderStatus {
  antivirusEnabled: boolean; realTimeProtection: boolean; signatureAgeDays: number; signatureVersion?: string
  lastQuickScan?: string; activeThreats: number; tamperProtected: boolean
  /** Up to 10 active threats by name (null from agents before 1.19, which send only the count). */
  threats?: ActiveThreat[] | null
}
export interface ActiveThreat { name: string; severity?: string; detected?: string; resource?: string; category: string }
export interface AgentSummary {
  id: string; machineName: string; domain?: string; online: boolean; lastSeenUtc?: string; lastIp?: string; os?: string; agentVersion?: string
  cpuPercent?: number; memoryPercent?: number; worstDiskPercent?: number; loggedOnUsers: string[]; defender?: DefenderStatus
  lastUpdateInstalled?: string; rebootPending: boolean; pendingCommands: number; lastCommand?: CommandView | null
  /** Agent 1.21+: whether ServerGuard cut this device off the network. */
  isolation?: IsolationState | null
  /** Alerts about this device are paused until then (the admin's own maintenance). */
  quietUntilUtc?: string | null; quietBy?: string | null
}
export interface IsolationState { isolated: boolean; since?: string | null; by?: string | null; allowed: string[] }
export type CommandStatus = 'waiting' | 'received' | 'done' | 'failed' | 'no-reply'
export interface CommandView {
  id: string; type: string; argument?: string; createdBy?: string; createdUtc: string; deliveredUtc?: string; completedUtc?: string
  status: CommandStatus; output?: string
}
export interface AgentDetail {
  summary: AgentSummary
  report?: {
    disks: { name: string; totalBytes: number; freeBytes: number }[]; ipAddresses: string[]; topProcesses: ProcessMetric[]; bootTimeUtc: string; memoryTotalBytes: number
    /** Agent 1.19+: programs by CPU, heavy programs, and since when memory stays above the limit. */
    topCpu?: ProcessMetric[] | null; heavy?: HeavyProcess[] | null; memoryHighSince?: string | null
  }
  software: { name: string; version?: string; publisher?: string }[]
  softwareUpdatedUtc?: string
  history: MetricPoint[]
  commands: CommandView[]
  /** What the agent did on its own, newest first. */
  actions?: PerformanceAction[]
}
export interface ProcessMetric { name: string; pid: number; memoryBytes: number; cpuPercent?: number }
export interface HeavyProcess { pid: number; name: string; cpuPercent: number; since: string; lowered: boolean }
export interface PerformanceAction { time: string; kind: string; target: string; detail: string }
export interface PerformancePolicy {
  lowerPriority: boolean; cpuPercent: number; minutes: number; memoryPercent: number
  cleanTemp: boolean; freePercent: number; tempAgeDays: number; neverTouch?: string[] | null
}
export interface Enrollment { key: string; server: string; thumbprint?: string; command: string; download: string }
export interface DashboardData {
  server: { history: MetricPoint[]; disks: { name: string; totalBytes: number; freeBytes: number }[] }
  ad?: { users: number; enabled: number; disabled: number; locked: number; passwordExpired: number; neverLoggedOn: number; computers: number }
  agents: { total: number; online: number; defenderIssues: number; rebootPending: number; outdated: number }
  backups: { id: string; name: string; last?: BackupRun }[]
  alerts: { critical: number; warning: number; info: number; recent: Alert[] }
}

// ---------------- Security ----------------

export type DetectionSeverity = 'low' | 'medium' | 'high' | 'critical'
export interface Detection { id: string; kind: string; severity: DetectionSeverity; title: string; detail: string; time: string; sourceIp?: string; user?: string; held?: boolean; device?: string }
export interface FirewallProfile { name: string; enabled: boolean; defaultInbound?: string; defaultOutbound?: string; logBlocked: boolean }
export interface BlockedIp { ip: string; reason: string; source: string; createdUtc: string; expiresUtc?: string; by?: string }
export interface RansomBlock { user: string; shares: string[]; reason: string; at: string; accountDisabled: boolean }
export interface SecurityOverview {
  eventLog: { available: boolean; error?: string; lastPoll?: string }
  last24h: Record<string, number>; critical24h: number; blockedIps: number; firewall: FirewallProfile[]; canaries: number
  integrity?: { baselineUtc?: string; files: number; changes: number; lastCheckUtc?: string }
  ransomBlocks: RansomBlock[]
}
export interface DefenderOverview {
  available: boolean; antivirusEnabled: boolean; realTimeProtection: boolean; behaviorMonitor: boolean; ioavProtection: boolean; tamperProtected: boolean
  signatureAgeDays: number; signatureVersion?: string; engineVersion?: string; quickScanEnd?: string; fullScanEnd?: string
  cloudProtection?: string; pua?: string; networkProtection?: string; controlledFolderAccess?: string; asrRulesEnabled: number; error?: string
}
export interface ThreatInfo { threatId: string; name?: string; severity?: string; detected?: string; resolved: boolean; resources: string[]; user?: string; process?: string; category: string }
export interface SecuritySettings {
  autoBlock: boolean; blockKnownDevices: boolean; blockHours: number; bruteForceThreshold: number; bruteForceWindowMinutes: number; sprayDistinctUsers: number
  sprayWindowMinutes: number; kerberoastServices: number; whitelist: string[]; ransomwareBlockSmb: boolean; ransomwareDisableAccount: boolean
  respondToFileScreen: boolean; integrityPaths: string[]; trustedPrograms?: string[]
}
export type DecoyVerdict = 'Trusted' | 'Mistake' | 'Unknown' | 'Change' | 'LocalProgram'
export interface DecoyAccess {
  at: string; path: string; action: 'read' | 'write' | 'delete'; source: 'share' | 'local'; user?: string; ip?: string; process?: string
  device?: string; knownIp: boolean; verdict: DecoyVerdict | ''; zeroTier: boolean
}
/** Ransomware recovery: one attack and the shared folders it touched. */
export interface RansomCase {
  id: string; device?: string | null; agentId?: string | null; ips: string[]; user?: string | null; startedUtc: string; sources: string[]
  folders: string[]; openedUtc: string; updatedUtc: string; closedUtc?: string | null; closedBy?: string | null; open: boolean
}
export interface FolderScan {
  folder: string; archive?: string | null; backupUtc?: string | null; changed: number; missing: number; new: number; restoreBytes: number
  changedExamples: string[]; missingExamples: string[]; newExamples: string[]; scannedUtc: string; error?: string | null
}
export interface RestoreReport { folder: string; archive: string; restored: number; quarantined: number; skipped: string[]; quarantineFolder: string; finishedUtc: string }
export interface RecoveryJob { caseId: string; folder: string; phase: 'restoring' | 'done' | 'failed'; startedUtc: string; result?: RestoreReport | null; error?: string | null }
export interface Canary { share: string; sharePath: string; path: string; createdUtc: string; state: 'ok' | 'changed' | 'missing'; last?: DecoyAccess }
export interface DecoyAudit { status: { share: boolean; fileSystem: boolean; error?: string }; readError?: string }
export interface FimStatus { baselineUtc?: string; files: number; paths: string[]; changes: { path: string; change: string; detectedUtc: string }[]; lastCheckUtc?: string }

// ---------------- Cloud ----------------

export type CloudKind = 's3' | 'googleDrive' | 'dropbox' | 'oneDrive'
export interface CloudTarget {
  id?: string; name: string; kind: CloudKind; enabled: boolean; endpoint?: string; region?: string; bucket?: string; accessKey?: string
  secretKey?: string; objectLockDays: number; objectLockMode: string; pathStyle: boolean; clientId?: string; clientSecret?: string
  accountName?: string; folder: string; keepLast: number; hasSecretKey?: boolean; hasClientSecret?: boolean; connected?: boolean
}
export interface RemoteFile { id: string; name: string; size: number; modified?: string }

// ---------------- Recovery / settings ----------------

export interface Readiness { score: number; checks: { key: string; ok: boolean; detail?: string }[] }
export interface RestoreTestResult { jobId: string; jobName: string; archive: string; testedUtc: string; passed: boolean; files: number; bytes: number; error?: string }
export interface NotificationSettings {
  minSeverity: Severity
  email: { enabled: boolean; host?: string; port: number; useSsl: boolean; user?: string; password?: string; from?: string; to?: string[] }
  telegram: { enabled: boolean; botToken?: string; chatId?: string }
  webhook: { enabled: boolean; url?: string }
  syslog: { enabled: boolean; host?: string; port: number; protocol: string; forwardAudit: boolean }
}

// ---------------- Employee activity ----------------

export type ActivityKind = 'web' | 'download' | 'file-open' | 'file-change' | 'share' | 'dns'
export const activityKinds: ActivityKind[] = ['web', 'download', 'file-open', 'file-change', 'share', 'dns']

export interface ActivityEvent {
  at: string
  kind: ActivityKind
  user?: string
  target: string
  detail?: string
  source?: string
  size?: number
  machine?: string
  ip?: string
}

export interface ActivitySettings {
  enabled: boolean
  web: boolean
  downloads: boolean
  recentFiles: boolean
  folderChanges: boolean
  dns: boolean
  shareAccess: boolean
  retentionDays: number
}

export interface ActivityStatus {
  settings: ActivitySettings
  usage: { days: number; bytes: number; oldest?: string }
  server?: { shareAuditEnabled: boolean; shareAuditError?: string; dnsInstalled: boolean; dnsLoggingEnabled: boolean; dnsLogPath?: string; dnsError?: string }
  monitorError?: string
  lastPoll?: string
}

// ---------------- Domain join (ServerGuard.Join.exe) ----------------

export interface Branch {
  id: string
  name: string
  prefix: string
  ouDn?: string
  useZeroTier: boolean
  nextNumber: number
  key: string
  joined: number
  nextName: string
  connection: BranchConnection
  subnets: string[]
  devices: number
  online: number
  lastSeen?: string
  zeroTierNetworks: string[]
  vpnDevice?: VpnDevice
  roamingZeroTier: boolean
}

export type BranchConnection = 'hq' | 'lan' | 'vpn' | 'zerotier'
export type VpnDevice = 'sophos' | 'mikrotik' | 'opnsense' | 'pfsense' | 'fortigate' | 'wireguard' | 'other'
export const vpnDevices: VpnDevice[] = ['sophos', 'mikrotik', 'opnsense', 'pfsense', 'fortigate', 'wireguard', 'other']

export interface BranchRequest {
  name: string; prefix: string; ouDn?: string; createOu: boolean; useZeroTier: boolean; connection: BranchConnection; subnets: string[]
  zeroTierNetworks: string[]; vpnDevice?: VpnDevice; roamingZeroTier: boolean
}

export interface ZtJoinOption { id: string; name: string; networkId: string; command?: string; problem?: 'serverNotOnZeroTier' | 'full'; used: number; max?: number; full: boolean; manual: boolean }

export interface JoinCommands {
  connection: BranchConnection; vpnDevice?: VpnDevice; vpn?: string; lan: string; zerotier?: string
  zerotierProblem?: 'zerotierNotConfigured' | 'serverNotOnZeroTier' | 'allFull'; zerotierManual: boolean; zerotierOptions: ZtJoinOption[]; download: string
}

export interface JoinRecord {
  id: string
  branch: string
  computerName: string
  previousName?: string
  os?: string
  zeroTierNodeId?: string
  zeroTierNetworkId?: string
  ip?: string
  status: 'provisioned' | 'completed' | 'failed'
  message?: string
  requestedUtc: string
  completedUtc?: string
}

export type ZtMode = 'manual' | 'central' | 'selfHosted'
export interface ZtNetworkView { id: string; name: string; mode: ZtMode; networkId: string; controllerUrl?: string; hasToken: boolean; serverAddress?: string; maxDevices?: number; used: number; accountId?: string }
/** A ZeroTier Central account: its token is never sent to the browser. */
export interface ZtAccountView { id: string; name: string; hasToken: boolean; networks: number }
export interface ZtDiscoveredNetwork { networkId: string; name?: string; members: number; addedAs?: string }
export interface ZtHealth { installed: boolean; serviceResponding: boolean; online: boolean; networkStatus?: string; controllerReachable: boolean; controllerLatencyMs?: number; problem?: string; checkedUtc: string; healthy: boolean; unknown: boolean }
export interface ZtNetworkStatus { id: string; name: string; networkId: string; adapterFound: boolean; alias?: string; address?: string; networkCategory?: string; health?: ZtHealth }
export interface ZeroTierInfo {
  networks: ZtNetworkView[]
  accounts: ZtAccountView[]
  server: { installed: boolean; isDomainController: boolean; domain?: string; domainError?: string; networks: ZtNetworkStatus[] }
}

export interface ZtMember {
  nodeId: string
  name?: string
  authorized: boolean
  ipAssignments: string[]
  lastSeen?: string
  physicalAddress?: string
  clientVersion?: string
}

// ---------------- Website insights ----------------

export interface DomainStat { domain: string; visits: number; users: number; days: number; firstSeen: string; lastSeen: string; new: boolean; suggested: boolean }
export interface UserDomainStat { domain: string; visits: number; days: number; lastVisit: string; share: number }
export interface UserStat { user: string; machines: string[]; visits: number; domains: number; activeDays: number; top: UserDomainStat[] }
export interface WebInsightsReport {
  from: string; to: string; visits: number; users: number; domains: number
  topDomains: DomainStat[]; perUser: UserStat[]; byDay: { date: string; visits: number; users: number }[]; newDomains: DomainStat[]; suggestedAllowlist: string[]
}

// ---------------- MCP (AI agents) ----------------

export type McpScope = 'read' | 'manage' | 'activity'
export interface ApiTokenView {
  id: string; name: string; prefix: string; scopes: McpScope[]; createdBy: string; createdUtc: string
  expiresUtc?: string; lastUsedUtc?: string; lastUsedFrom?: string; expired: boolean
}
export interface McpTool { name: string; description?: string; readOnly: boolean; destructive: boolean }

// ---------------- Website policy (default deny) ----------------

export type WebMode = 'off' | 'audit' | 'enforce'
export interface WebGroupRule { groupDn: string; groupName: string; unrestricted: boolean; domains: string[] }
export interface WebUserRule { user: string; domain: string; expiresUtc?: string; addedBy: string; addedUtc: string }
export interface WebException { user: string; expiresUtc: string; reason: string; by: string }
export interface WebFilterInfo {
  settings: { mode: WebMode; modeChangedUtc?: string; allowAll: string[]; groups: WebGroupRule[]; users: WebUserRule[]; exceptions: WebException[] }
  serverHosts: string[]
  pending: number
}
export interface SiteRequest {
  id: string; user: string; machine?: string; url: string; domain: string; reason: string; status: 'pending' | 'approved' | 'denied'
  createdUtc: string; decidedBy?: string; decidedUtc?: string; scope?: string; groupName?: string; expiresUtc?: string; note?: string
}
export interface WouldBlockReport {
  days: number; totalVisits: number; blockedVisits: number
  sites: { domain: string; visits: number; users: number; userNames: string[] }[]
  perUser: { user: string; domain: string; visits: number; days: number }[]
}

// ---------------- Software Center ----------------

export interface MissingAgent { name: string; os?: string; lastLogon?: string; distinguishedName: string }
export interface RolloutStatus {
  deployed: boolean; gpoId?: string; linkedTo: string[]; scriptPath?: string; agentVersion?: string; deployedUtc?: string
  adComputers: number; withAgent: number; missing: MissingAgent[]; error?: string
}
export type PackageKind = 'msi' | 'exe'
export type ResetJobState = 'requested' | 'checking' | 'copying-files' | 'preparing-disk' | 'downloading-image' | 'staging-kit' | 'installing' | 'resetting'
  | 'agent-back' | 'joining' | 'completed' | 'failed' | 'cancelled'
export type ResetMode = 'reset' | 'image'
export interface ResetStep { state: ResetJobState; ok: boolean; detail?: string | null; at: string }
export interface ResetJob {
  id: string; agentId: string; newAgentId?: string | null; oldName: string; newName: string; branch: string; keepName: boolean; state: ResetJobState
  steps: ResetStep[]; requestedBy: string; requestedUtc: string; resettingUtc?: string | null; doneUtc?: string | null
  /** 'image' = "Install fresh Windows and join" (agent 1.27+); missing on older servers = reset. */
  mode?: ResetMode; fromHqNow?: boolean
}
export type WindowsImageState = 'none' | 'uploaded' | 'extracting' | 'ready' | 'failed'
export interface ImageEdition { index: number; name: string; version: string; language: string; architecture: string }
export interface WindowsImageFile { name: string; sha256: string; size: number }
/** The server's one Windows image for fresh installs (the licence key itself is never sent). */
export interface WindowsImageView {
  state: WindowsImageState; isoName?: string | null; editions: ImageEdition[]; index?: number | null; edition?: string | null; version?: string | null
  language?: string | null; files: WindowsImageFile[]; error?: string | null; hasKey: boolean; updatedUtc?: string | null; updatedBy?: string | null
}
export interface ImageStartRequest { branchId: string; confirmName: string; noDataDriveOk: boolean; unsupportedHardwareOk: boolean; fromHqNow: boolean; restoreBackup?: boolean }
export type DpState = 'synced' | 'syncing' | 'off' | 'error' | 'doesNotFit'
/** A branch's distribution point (agent 1.26+). */
export interface DpStatus {
  branchId: string; branch: string; agentId: string; device: string; state: DpState; held: number; wanted: number; bytesUsed: number; wantedBytes: number
  quotaBytes: number; freeBytes?: number | null; lastSyncUtc?: string | null; seenUtc?: string | null; lastError?: string | null; fallbacks7d: number
  waiting: string[]; drive: string; quotaGb: number; windowStart: string; windowEnd: string; speedMbit: number; port: number; backupQuotaGb?: number
}
export interface DpCandidate {
  agentId: string; machine: string; version?: string | null; online: boolean; ip?: string | null; disks: { name: string; totalBytes: number; freeBytes: number }[]
  supported: boolean
}
export interface DpRequest { agentId: string; drive: string; quotaGb: number; windowStart: string; windowEnd: string; speedMbit: number; port: number; backupQuotaGb: number }

/** Branch backup (agent 1.27+): settings, one set per branch PC, its snapshots. The set's key never reaches the web. */
export interface BranchBackupSettings {
  enabled: boolean; retentionDays: number; windowStart: string; windowEnd: string; maxFileGb: number
  skipExtensions?: string[] | null; hqQuotaGb: number; branchSpeedMbit?: Record<string, number> | null
}
export interface BackupSnapshotView { id: string; at: string; files: number; bytes: number }
export type BackupSetState = 'ok' | 'late' | 'error' | 'old-home'
export interface BackupSetView {
  id: string; machine: string; branchId: string; branch: string; home: 'dp' | 'hq'; dpAgentId?: string | null; createdUtc: string
  lastUtc?: string | null; files: number; bytes: number; storeBytes: number; lastError?: string | null; full: boolean; state: BackupSetState
  snapshots: BackupSnapshotView[]
}
export interface ResetKitSettings { anyDeskPackageId?: string | null; zeroTierPackageId?: string | null }

export interface SoftwarePackage {
  id: string; name: string; version: string; kind: PackageKind; fileName: string; sha256: string; size: number; installArgs: string
  detectName: string; detectMinVersion?: string; uninstallArgs?: string; addedBy: string; addedUtc: string; ready: boolean
  /** Branch PCs download it from HQ at once instead of waiting for their distribution point. */
  urgent?: boolean
}
export type AssignmentTarget = 'all' | 'ou' | 'computerGroup' | 'userGroup' | 'computers'
export type PackageAction = 'install' | 'uninstall'
export interface SoftwareAssignment { id: string; packageId: string; target: AssignmentTarget; action: PackageAction; value?: string; label: string; addedBy: string; addedUtc: string }
export interface PackageSummary { package: SoftwarePackage; installed: number; installing: number; failed: number; removed: number; assignments: SoftwareAssignment[] }
export interface DeviceSoftwareStatus { machine: string; packageId: string; state: 'installed' | 'installing' | 'failed' | 'removing' | 'removed' | 'waiting'; exitCode?: number; message?: string; at: string }
export interface UserFoldersResult { path: string; shareName: string; unc: string }

export interface InventoryRow { name: string; publisher?: string; computers: number; versions: string[]; machines: string[] }
export interface Licence { id: string; product: string; owned: number; note?: string }
export interface LicenceRow { licence: Licence; installed: number; machines: string[]; overLimit: boolean }

// ---------------- Operations: LAPS, updates, joiners/leavers, self-service reset, DC health ----------------

export interface LapsSettings { passwordAgeDays: number; passwordLength: number; complexity: number }
export interface LapsComputer { name: string; os?: string; expires?: string; managed: boolean; distinguishedName: string }
export interface LapsStatus {
  moduleAvailable: boolean; schemaReady: boolean; enabled: boolean; gpoId?: string; linkedTo: string[]; settings: LapsSettings
  computers: number; managed: number; list: LapsComputer[]; error?: string
}
export interface LapsPassword { computer: string; account?: string; password: string; updated?: string; expires?: string }

export interface PendingUpdate { title: string; kb?: string; severity?: string }
export interface UpdateInstallResult { at: string; installed: number; failed: number; rebootRequired: boolean; error?: string }
export type UpdateStatus = 'installing' | 'requested' | 'reboot' | 'pending' | 'stale' | 'ok' | 'unknown'
export type BlockStatus = 'confirmed' | 'notBlocked' | 'stale' | 'unknown'
export interface UpdateBlockState { blocked: boolean; appliedByAgent: boolean; missing: string[]; checkedUtc: string; error?: string }
export interface UpdateBlockSetting { enabled: boolean; changedBy?: string; changedUtc?: string }
export interface DeviceUpdateRow {
  agentId: string; machine: string; online: boolean; os?: string; lastUpdateInstalled?: string; daysSinceUpdate?: number; rebootPending: boolean
  pending?: number; updates: PendingUpdate[]; scanUtc?: string; lastInstall?: UpdateInstallResult; installRequestedUtc?: string; status: UpdateStatus
  block?: UpdateBlockState; blockStatus: BlockStatus
}
export interface UpdateCatalogItem { kb: string; title: string; severity?: string; devices: number; approved: boolean; approvedBy?: string; approvedUtc?: string }
export interface UpdatesOverview {
  devices: number; upToDate: number; withPending: number; stale: number; rebootPending: number; rows: DeviceUpdateRow[]; catalog: UpdateCatalogItem[]
  block?: UpdateBlockSetting; blockConfirmed: number
}

export interface RoleTemplate { id: string; name: string; ouDn?: string; groups: string[]; department?: string; title?: string }
export interface LifecycleSettings { redirectedRoot?: string; archiveRoot?: string; disabledOuDn?: string }
export interface LifecycleStep { step: string; ok: boolean; detail?: string }
export interface LifecycleRecord { id: string; kind: 'onboard' | 'offboard'; user: string; by: string; at: string; steps: LifecycleStep[]; archivePath?: string; archiveState?: string }
export interface LifecycleInfo { templates: RoleTemplate[]; settings: LifecycleSettings; history: LifecycleRecord[] }
export interface EnrollStart { user: string; otpauthUri: string; qrPng: string; secret: string }
export interface OnboardResult { samAccountName: string; distinguishedName: string; password?: string; groups: string[]; reset?: EnrollStart }
export interface EnrollmentInfo { user: string; enrolledUtc: string; by: string; confirmed: boolean; lastResetUtc?: string }
export interface ResetOverview { enabled: boolean; enrollments: EnrollmentInfo[] }

export interface DcInfo { name: string; hostName?: string; site?: string; ip?: string; readOnly: boolean; globalCatalog: boolean; roles: string[]; os?: string }
export interface ReplicationFailure { server: string; partner?: string; failureCount: number; firstFailure?: string; lastError?: string }
export interface AdSite { name: string; subnets: string[] }
export interface DcHealthInfo { controllers: DcInfo[]; failures: ReplicationFailure[]; sites: AdSite[]; warnings: string[]; error?: string }

// ---------------- BitLocker ----------------

export interface BitLockerVolume { mountPoint: string; type: string; status: string; protection: string; percent: number; method?: string; removable: boolean; recoveryKeyIds: string[] }
export type BitLockerStatus = 'encrypted' | 'encrypting' | 'requested' | 'suspended' | 'keyMissing' | 'notEncrypted' | 'noTpm' | 'error' | 'unknown'
export interface BitLockerRow {
  agentId: string; machine: string; online: boolean; os?: string; isServer: boolean; tpmReady?: boolean; system?: BitLockerVolume
  dataEncrypted: number; dataTotal: number; keyIds: string[]; keysInAd?: boolean; requested: boolean; lastError?: string; reportedUtc?: string; status: BitLockerStatus
}
export interface BitLockerSettings { autoEncrypt: boolean; encryptDataDrives: boolean; includeServers: boolean }
export interface BitLockerOverview {
  policyDeployed: boolean; linkedTo: string[]; settings: BitLockerSettings; devices: number; encrypted: number; encrypting: number; notEncrypted: number
  noTpm: number; keyMissing: number; rows: BitLockerRow[]; adError?: string
}
export interface RecoveryKey { computer: string; keyId: string; password: string; created?: string }

// ---------------- App Control (WDAC) ----------------

export type AppControlMode = 'off' | 'audit' | 'enforce'
export type AppControlRuleKind = 'publisher' | 'hash' | 'path'
export interface AppControlSettings {
  mode: AppControlMode; enforceOnly?: string[]; excluded?: string[]; includeServers: boolean; allowProgramFiles: boolean; useIsg: boolean
}
export interface AppControlRule {
  id: string; kind: AppControlRuleKind; name: string; publisher?: string; issuer?: string; issuerTbs?: string; sha256?: string; sha1?: string; path?: string
  addedBy: string; addedUtc: string; note?: string
}
export interface AppControlRuleRequest {
  kind: AppControlRuleKind; name: string; publisher?: string; issuer?: string; issuerTbs?: string; sha256?: string; sha1?: string; path?: string; note?: string
}
export interface AppControlEventGroup {
  key: string; filePath: string; publisher?: string; issuer?: string; issuerTbs?: string; sha256?: string; sha1?: string; count: number; blocked: number
  machines: string[]; users: string[]; firstSeen: string; lastSeen: string; allowed: boolean
}
export interface AppControlDeviceRow {
  agentId: string; machine: string; online: boolean; os?: string; isServer: boolean; wanted: AppControlMode; applied?: AppControlMode; upToDate: boolean
  rebootNeeded: boolean; supported?: boolean; error?: string; events: number; reportedUtc?: string
}
export interface AppControlPolicyInfo { policyId: string; version: number; builtUtc: string; builtBy: string; rules: number; auditSha256: string; enforceSha256: string }
export interface AppControlOverview {
  settings: AppControlSettings; policy?: AppControlPolicyInfo; buildError?: string; rules: AppControlRule[]; devices: AppControlDeviceRow[]
  inScope: number; audit: number; enforce: number; errors: number; pending: number; eventGroups: number; templateFound: boolean
}

// ---------------- Credential protection (LSA protection / Credential Guard / Tier 0 silo) ----------------

export type LsaMode = 'off' | 'audit' | 'enforce'
export interface CredentialSettings {
  lsaMode: LsaMode; lsaEnforceOnly?: string[] | null; credentialGuard: boolean; credentialGuardOnly?: string[] | null
  disableWDigest: boolean; excluded?: string[] | null; includeServers: boolean
}
export interface AgentCredentialOrders { managed: boolean; lsaMode: LsaMode; credentialGuard: boolean; disableWDigest: boolean }
export interface AgentCredentialReport {
  managed: boolean; lsaMode?: LsaMode | null; lsaProtected: boolean; lsaConfigured: boolean; lsaAudit: boolean
  credentialGuardRunning: boolean; credentialGuardConfigured: boolean; vbsRunning: boolean; vbsCapable?: boolean | null; secureBoot?: boolean | null; tpm?: boolean | null
  edition?: string | null; editionSupported: boolean; isDomainController: boolean; wDigestOff: boolean; rebootNeeded: boolean; error?: string | null; osBuild: number
}
export interface CredentialDeviceRow {
  agentId: string; machine: string; online: boolean; os?: string | null; isServer: boolean; wanted: AgentCredentialOrders
  report?: AgentCredentialReport | null; upToDate: boolean; lsaEvents: number; reportedUtc?: string | null
}
export interface LsaEventGroup { file: string; count: number; blocked: number; machines: string[]; firstSeen: string; lastSeen: string }
export interface CredentialOverview {
  settings: CredentialSettings; devices: CredentialDeviceRow[]; lsaEvents: LsaEventGroup[]; inScope: number; reporting: number; lsaProtected: number
  credentialGuardRunning: number; restartNeeded: number; cgUnsupported: number; wDigestOn: number; errors: number
}
export interface SiloMember { dn: string; name: string; sam?: string | null; objectClass: string; granted: boolean; assigned: boolean }
export interface SiloEvent { at: string; id: number; audit: boolean; message: string }
export interface SiloStatus {
  domainMode?: string | null; supported: boolean; armoringDeployed: boolean; exists: boolean; enforced: boolean; tgtMinutes: number
  members: SiloMember[]; breakGlass: string[]; events: SiloEvent[]; eventsError?: string | null; error?: string | null
}
export interface SiloRequest { members: string[]; tgtMinutes: number; enforce: boolean }

// ---------------- Decoy (honey) accounts ----------------

export type HoneyHitKind = 'kerberoast' | 'asrep-roast' | 'logon-attempt' | 'logon-success'
export interface HoneySettings { blockSource: boolean; disableRequester: boolean }
export interface HoneyAccount {
  id: string; sam: string; dn: string; displayName: string; spn?: string | null; asRep: boolean; looksAdmin: boolean
  createdUtc: string; createdBy: string; hits: number; lastHitUtc?: string | null
}
export interface HoneyHit { at: string; account: string; kind: HoneyHitKind; eventId: number; sourceIp?: string | null; requester?: string | null; workstation?: string | null }
export interface HoneyAuditStatus { subcategory: string; success: boolean; failure: boolean }
export interface HoneyOverview {
  settings: HoneySettings; accounts: HoneyAccount[]; hits: HoneyHit[]; audit: HoneyAuditStatus[]; auditError?: string | null
  lastPoll?: string | null; watchError?: string | null
}
export interface HoneyCreateRequest { sam: string; displayName?: string; ouDn?: string; description?: string; kerberoast: boolean; asRep: boolean; looksAdmin: boolean }

// ---------------- code signing ----------------
export interface SignedFile {
  role: string; name: string; path: string; version?: string | null; exists: boolean; signed: boolean; valid: boolean; problem?: string | null
  subject?: string | null; issuer?: string | null; thumbprint?: string | null; notAfter?: string | null; timestampUtc?: string | null; selfSigned: boolean
}
export interface CodeSigningOverview {
  verdict: string; warnings: string[]; publisher?: string | null; thumbprint?: string | null; certificateExpires?: string | null; files: SignedFile[]
  internal?: boolean
}
export interface SigningProfile { publisherName: string; organization?: string | null; city?: string | null; state?: string | null; country?: string | null }
export interface IssuedCertificate { serial: string; thumbprint: string; issuedBy: string; issuedUtc: string; notAfter: string; purpose?: string | null }
export interface AuthorityCertView { subject: string; thumbprint: string; notAfter: string }
export interface SigningAuthorityView {
  exists: boolean; profile?: SigningProfile | null; root?: AuthorityCertView | null; issuing?: AuthorityCertView | null; identityOid?: string | null
  createdUtc?: string | null; createdBy?: string | null; rootTrustedHere: boolean; defaultDays: number; issued: IssuedCertificate[]
}
export interface IssuedPfx { fileName: string; pfxBase64: string; password: string; certificate: IssuedCertificate }

// ---------------- Sysmon & SIEM ----------------
export interface SysmonSettings {
  enabled: boolean; only?: string[] | null; excluded?: string[] | null; includeServers: boolean; takeOver: boolean; forwardToWazuh: boolean
  detect: boolean; customConfig?: string | null; allowLsass?: string[] | null; mutedRules?: string[] | null; wazuhManager?: string | null
}
export interface SysmonBinary { version: string; sha256: string; size: number; signer: string; addedUtc: string; addedBy: string; source: string }
export interface SysmonHit { at: string; rule: string; severity: 'critical' | 'high' | 'medium'; eventId: number; image?: string | null; parent?: string | null; detail?: string | null; user?: string | null }
export interface AgentSysmonReport {
  managed: boolean; installed: boolean; running: boolean; version?: string | null; installedByServerGuard: boolean; configSha256?: string | null
  wazuhInstalled: boolean; wazuhRunning: boolean; wazuhForwarding: boolean; error?: string | null
}
export interface SysmonDeviceRow { agentId: string; machine: string; online: boolean; os?: string | null; wanted: boolean; report?: AgentSysmonReport | null; upToDate: boolean; hits: number; reportedUtc?: string | null }
export interface SysmonRuleCount { rule: string; severity: 'critical' | 'high' | 'medium'; count: number; machines: number; last: string }
export interface SysmonOverview {
  settings: SysmonSettings; binary?: SysmonBinary | null; configSha256: string; customConfig: boolean; configMissing: string[]
  devices: SysmonDeviceRow[]; hits: { machine: string; hit: SysmonHit }[]; rules: SysmonRuleCount[]
  inScope: number; installed: number; running: number; outdated: number; errors: number; wazuhInstalled: number; wazuhForwarding: number
}
export const SYSMON_RULES = ['lsass-access', 'lsass-thread', 'credential-tool', 'shadow-delete', 'log-clear', 'encoded-powershell', 'download-cradle',
  'office-shell', 'add-admin', 'unsigned-driver', 'process-tampering'] as const

// ---------------- Attack paths ----------------

export interface PathStep { from: string; fromClass: string; edge: string; to: string; toClass: string }
export interface ExposedPrincipal { name: string; class: string; key: string; enabled: boolean; broad: boolean; hops: number; path: PathStep[] }
export interface AttackFinding { kind: string; severity: 'critical' | 'high' | 'medium'; subject: string; object?: string | null }
export interface AttackPathReport {
  scannedUtc: string; seconds: number; domain: string; nodes: number; edges: number; tier0: number; exposedCount: number; broadCount: number
  exposed: ExposedPrincipal[]; findings: AttackFinding[]; tier0Accounts: string[]; sessions: number; error?: string | null
}
export interface AttackPathTrend { at: string; exposed: number; broad: number; findings: number }
export interface AttackPathOverview { last?: AttackPathReport | null; history: AttackPathTrend[]; running: boolean }

// ---------------- AD security assessment ----------------

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low'
export interface FindingItem { name: string; dn: string; detail?: string }
export interface Finding { id: string; severity: FindingSeverity; penalty: number; count: number; items: FindingItem[]; fix?: string }
export interface AssessmentReport {
  at: string; score: number; grade: string; findings: Finding[]; passed: string[]; users: number; computers: number; error?: string
  history?: { at: string; score: number }[]
}
export interface FixResult { done: string[]; failed: { item: string; error: string }[] }

// ---------------- governance: approvals, just-in-time admin, requests, helpdesk ----------------
export interface Approval {
  id: string; kind: string; method: string; path: string; query?: string; body?: string; requestedBy: string; requestedUtc: string; status: string
  summary?: string; reason?: string; decidedBy?: string; decidedUtc?: string; note?: string; usedUtc?: string
}
export interface ApprovalSettings { enabled?: string[]; approverRoles?: string[]; executeWindowMinutes: number; pendingHours: number; adminsSkip?: boolean }
export interface ApprovalsInfo { settings: ApprovalSettings; canApprove: boolean; kinds: string[]; items: Approval[] }
export interface Elevation {
  id: string; user: string; group: string; minutes: number; reason: string; requestedBy: string; requestedUtc: string; status: string
  approvalId?: string; approvedBy?: string; startUtc?: string; endUtc?: string; adTimeToLive: boolean; error?: string; endedBy?: string
}
export interface PrivilegedSettings { eligibleGroups?: string[]; maxMinutes: number; requireApproval: boolean }
export interface AdminMember { group: string; name: string; sam?: string; objectClass: string; dn: string; temporary: boolean; builtIn: boolean }
export interface PrivilegedOverview {
  settings: PrivilegedSettings; pamFeature: boolean; active: Elevation[]; pending: Elevation[]; history: Elevation[]
  standing: AdminMember[]; protectedUsers: { name: string; samAccountName?: string; objectClass: string; distinguishedName: string }[]
  tiering: { deployed: boolean; gpoId?: string; linkedTo: string[]; updatedUtc?: string }; error?: string
}
export interface MyElevations { groups: string[]; maxMinutes: number; requireApproval: boolean; canApprove: boolean; items: Elevation[] }
export interface RequestItem { id: string; kind: 'group' | 'software' | 'other'; name: string; description?: string; groupDn?: string; packageId?: string; approval: string; enabled: boolean; category?: string }
export interface EmployeeRequest {
  id: string; number: number; user: string; displayName?: string; itemId?: string; kind: string; title: string; details?: string; computer?: string
  status: string; manager?: string; createdUtc: string; steps: { by: string; at: string; action: string; note?: string }[]; result?: string
}
export interface DeviceSnapshot { machine: string; os?: string; ips: string[]; cpu: number; memoryPercent: number; disks: string[]; rebootPending: boolean; defender?: string; lastSeen?: string; boot?: string }
export interface Ticket {
  id: string; number: number; user: string; computer?: string; subject: string; description: string; category: string; priority: string; status: string
  createdUtc: string; updatedUtc: string; comments: { by: string; at: string; text: string; internal: boolean }[]; assignedTo?: string
  hasScreenshot: boolean; device?: DeviceSnapshot; resolvedUtc?: string
  firstResponseUtc?: string; history?: { at: string; status: string; by: string }[]
}

// ---------------- service desk: SLA and knowledge base ----------------
export interface SlaTarget { responseMinutes: number; resolveMinutes: number; aroundTheClock: boolean }
/** Day names as the API sends them: "sunday" … "saturday". */
export interface BusinessHours { days: string[]; start: string; end: string; timeZone?: string | null; holidays?: string[] }
export interface SlaSettings { enabled: boolean; targets: Record<string, SlaTarget>; hours: BusinessHours; warnPercent: number; escalateTo?: string | null; alertAtRisk: boolean }
export interface SlaClock { targetMinutes: number; usedMinutes: number; dueUtc?: string | null; doneUtc?: string | null; state: string }
export interface TicketSla { ticketId: string; number: number; priority: string; response: SlaClock; resolve: SlaClock; worst: string }
export interface SlaRow { key: string; tickets: number; responseDone: number; responseMet: number; resolveDone: number; resolveMet: number; avgResponseMinutes?: number | null; avgResolveMinutes?: number | null }
export interface SlaReport { days: number; overall: SlaRow; byPriority: SlaRow[]; byAssignee: SlaRow[]; openAtRisk: number; openBreached: number }
export interface SlaOverview { settings: SlaSettings; tickets: TicketSla[]; report: SlaReport }
export interface Article {
  id: string; number: number; title: string; body: string; category: string; tags: string[]; audience: 'everyone' | 'it'; published: boolean
  createdBy: string; createdUtc: string; updatedBy: string; updatedUtc: string; views: number; helpful: number; notHelpful: number; solved: number
  sentToUsers: number; fromTicket?: number | null
}
export interface ArticleRequest { title: string; body: string; category: string; tags: string[]; audience: 'everyone' | 'it'; published: boolean; fromTicket?: number | null }
export interface ArticleHit { article: Article; score: number }
export interface RecurringProblem { words: string[]; category: string; count: number; tickets: number[]; last: string }

// ---------------- network: SNMP, Sophos, printers, certificates ----------------
export interface NetworkDevice {
  id: string; name: string; host: string; kind: string; community?: string; version: number; port: number; enabled: boolean
  watchInterfaces?: string[]; tonerWarnPercent: number; branch?: string
}
export interface InterfaceState { index: number; name: string; adminUp: boolean; operUp: boolean; inMbps?: number; outMbps?: number }
export interface Supply { name: string; percent?: number }
export interface StorageUse { name: string; totalGb: number; usedGb: number; percent: number }
export interface DeviceState {
  id: string; reachable: boolean; lastPollUtc?: string; lastOkUtc?: string; error?: string; failures: number; sysName?: string; sysDescr?: string
  uptimeSeconds?: number; interfaces: InterfaceState[]; upsStatus?: string; batteryPercent?: number; runtimeMinutes?: number; onBattery?: boolean
  supplies?: Supply[]; pageCount?: number; printerStatus?: string; storage?: StorageUse[]; systemStatus?: string; temperatureC?: number; diskProblems?: string[]
}
export interface DeviceView { device: NetworkDevice; state?: DeviceState; problems: string[] }
export interface SophosSettings {
  enabled: boolean; host?: string; port: number; user?: string; password?: string; certThumbprint?: string
  syncBlocklist: boolean; receiveSyslog: boolean; syslogPort: number; snmpDeviceId?: string
}
export interface SophosStatus {
  settings: SophosSettings; connected: boolean; error?: string; lastSyncUtc?: string; blockedOnFirewall: number; syncErrors: string[]
  tunnels: { name: string; status: string }[]; links: InterfaceState[]; logCount: number
}
export interface FirewallLog { at: string; source: string; type?: string; component?: string; subType?: string; status?: string; srcIp?: string; dstIp?: string; user?: string; message: string }
export interface PrinterView {
  id?: string; name: string; unc: string; driver?: string; location?: string; status?: string; port?: string; branchId?: string; managed: boolean; onServer: boolean
}
export interface PrinterBranch { id: string; name: string; prefix: string; hasOu: boolean }
export interface PrinterDriverInfo { name: string; manufacturer?: string }
export interface PrinterRecord { id: string; unc: string; branchId?: string; managed: boolean; host?: string; driver?: string }
export interface PrinterAssignment { id: string; unc: string; target: string; targetDn?: string; targetName?: string; default: boolean; targetBranch?: string }
export interface PrinterOverview {
  printServer: string; local: boolean; printers: PrinterView[]; branches: PrinterBranch[]; assignments: PrinterAssignment[]; deployed: boolean; gpoId?: string
  deployedUtc?: string; allowServerDrivers: boolean; error?: string
}
export interface WifiProfile { ssid: string; method: string; npsServerName: string; caThumbprint?: string; wpa3: boolean }
export interface WatchedCert { source: string; subject: string; issuer?: string; notAfter: string; daysLeft: number; thumbprint?: string; error?: string }
export interface CertOverview {
  caInstalledHere: boolean; cas: { name: string; host?: string; thumbprint?: string; expires?: string }[]
  settings: { endpoints?: string[]; warnDays: number; autoEnrollDeployed: boolean; wifi?: WifiProfile; wifiDeployedUtc?: string }
  certificates: WatchedCert[]; gpoId?: string; error?: string
}

// ---------------- platform: reports, branch admins, standby, Microsoft 365 ----------------
export interface ReportSchedule {
  id: string; name: string; enabled: boolean; frequency: string; dayOfWeek: number; dayOfMonth: number; hour: number; sections: string[]
  excel: boolean; html: boolean; email: boolean; emailTo?: string[]; telegram: boolean; language: string; lastRunUtc?: string; lastResult?: string
}
export interface BranchAdmin { id: string; principal: string; branches: string[]; resetPasswords: boolean; enableDisable: boolean; deviceCommands: boolean }
export interface BranchRef { id: string; name: string; ouDn?: string; connection: string }
export interface ScopedUser { samAccountName: string; displayName?: string; enabled: boolean; lockedOut: boolean; passwordExpired: boolean; lastLogon?: string; title?: string }
export interface ScopedDevice {
  id: string; machine: string; online: boolean; lastSeen?: string; ip?: string; os?: string; users: string[]; worstDiskPercent?: number; antivirusOn?: boolean; rebootPending: boolean
}
export interface ScopedBranch { id: string; name: string; ouDn?: string; connection: string; users: ScopedUser[]; devices: ScopedDevice[]; error?: string }
export interface MyBranches { branches: ScopedBranch[]; resetPasswords: boolean; enableDisable: boolean; deviceCommands: boolean }
export interface StandbySettings {
  role: string; peerUrl?: string; sharedKey?: string; intervalMinutes: number
  primaryUrl?: string; autoFailover: boolean; failoverMinutes: number; witnesses?: string[]
}
export interface FailoverServer { url: string; thumbprint?: string }
export interface StandbyFailoverView {
  armed: boolean; primaryOkUtc?: string; primaryError?: string; primaryUnverified: boolean; witnessOkUtc?: string; witnessError?: string
  pausedUntilUtc?: string; failoverAtUtc?: string; waiting?: string
}
export interface StandbyStatus {
  settings: StandbySettings; lastSentUtc?: string; lastSendError?: string; sendFailures: number; lastReceivedUtc?: string; lastReceivedFrom?: string
  peerIntervalMinutes?: number; snapshots: { name: string; at: string; bytes: number }[]; restorePending: boolean; dataDirectory: string
  secretsSent: number; secretsReceived: number; peerThumbprint?: string; failover?: StandbyFailoverView; tookOverUtc?: string; tookOverHow?: string
  supersededUtc?: string; supersededBy?: string; agentFailover: FailoverServer[]
}
export interface M365Settings {
  enabled: boolean; tenantId?: string; clientId?: string; clientSecret?: string; mode: string; domain?: string; usageLocation: string
  licences?: string[]; autoOnboard: boolean; autoOffboard: boolean
}
export interface M365Sku { skuId: string; skuPartNumber: string; enabled: number; consumed: number }
export interface M365Action { id: string; kind: string; user: string; upn?: string; status: string; detail?: string; at: string; attempts: number; tempPassword?: string }
export interface M365Overview { settings: M365Settings; actions: M365Action[]; lastLifecycleSeen?: string }

// ---------- access reviews (1.10.0) ----------
export interface ReviewTemplateRequest {
  name: string; groups: string[]; reviewer: string; fallbackReviewer?: string | null; durationDays: number; frequency: string
  defaultDecision: string; autoRemove: boolean; enabled: boolean
}
export interface ReviewTemplate extends ReviewTemplateRequest { id: string; createdUtc: string; lastStartedUtc?: string }
export interface ReviewItem {
  id: string; groupDn: string; groupName: string; privileged: boolean; memberSam: string; memberName: string; memberDn: string; reviewer?: string
  decision: string; decidedBy?: string; decidedUtc?: string; note?: string; applied?: string; applyError?: string
}
export interface ReviewCampaign {
  id: string; templateId?: string; name: string; startedBy: string; startedUtc: string; dueUtc: string; defaultDecision: string; autoRemove: boolean
  items: ReviewItem[]; closed: boolean; closedUtc?: string; reminderUtc?: string; warnings?: string[]
}
export interface ReviewCampaignSummary {
  id: string; templateId?: string; name: string; startedUtc: string; dueUtc: string; closed: boolean; total: number; pending: number; keep: number
  remove: number; needsIt: number; reviewers: number
}
export interface ReviewOverview { templates: { template: ReviewTemplate; nextStart?: string }[]; campaigns: ReviewCampaignSummary[] }

// ---------- asset register (CMDB) ----------
export interface HardwareInfo {
  manufacturer?: string | null; model?: string | null; serialNumber?: string | null; uuid?: string | null; sku?: string | null; kind: string
  biosVendor?: string | null; biosVersion?: string | null; biosDate?: string | null; cpu?: string | null; logicalCpus: number; memoryBytes: number
  macAddresses: string[]
}
export interface AssetEvent { at: string; by: string; what: string; detail?: string | null }
export interface Asset {
  id: string; tag: string; name: string; kind: string; status: string; manufacturer?: string | null; model?: string | null
  serialNumber?: string | null; computerName?: string | null; holder?: string | null; holderName?: string | null; assignedUtc?: string | null
  department?: string | null; location?: string | null; supplier?: string | null; invoiceNumber?: string | null; purchaseDate?: string | null
  cost?: number | null; warrantyEnds?: string | null; notes?: string | null; createdUtc: string; updatedUtc: string; history: AssetEvent[]
}
export interface AssetRequest {
  tag?: string | null; name: string; kind?: string | null; status?: string | null; manufacturer?: string | null; model?: string | null
  serialNumber?: string | null; computerName?: string | null; holder?: string | null; holderName?: string | null; department?: string | null
  location?: string | null; supplier?: string | null; invoiceNumber?: string | null; purchaseDate?: string | null; cost?: number | null
  warrantyEnds?: string | null; notes?: string | null; warrantyMonths?: number | null
}
export interface AssetLive {
  agentId: string; machineName: string; online: boolean; lastSeenUtc?: string | null; os?: string | null; loggedOnUsers: string[]
  hardware?: HardwareInfo | null; serialMismatch: boolean
}
export interface AssetView { asset: Asset; warranty: 'none' | 'ok' | 'expiring' | 'expired'; warrantyDaysLeft?: number | null; live?: AssetLive | null; collectFrom?: string | null }
export interface DiscoveredDevice { agentId: string; machineName: string; online: boolean; lastSeenUtc?: string | null; os?: string | null; hardware?: HardwareInfo | null; loggedOnUser?: string | null }
export interface AssetSettings { warnDays: number; alerts: boolean; tagPrefix: string; currency: string }
export interface AssetSummary {
  total: number; byStatus: Record<string, number>; byKind: Record<string, number>; warrantyExpiring: number; warrantyExpired: number
  noWarrantyDate: number; toCollect: number; inUseWithoutHolder: number; discovered: number; serialMismatches: number; totalCost: number
}
export interface AssetOverview { settings: AssetSettings; summary: AssetSummary; assets: AssetView[]; discovered: DiscoveredDevice[] }
export interface AssetImportResult { added: number; updated: number; errors: string[] }
export interface AssetLookup { asset?: Asset | null; warranty?: string | null; warrantyDaysLeft?: number | null }

// ---------- approvals from Telegram / Teams ----------
export interface ChatApprovalSettings {
  telegram: boolean; requireCode: boolean; teams: boolean; teamsUrl?: string | null; publicUrl?: string | null; linkDays: number; notifyRequester: boolean; threatButtons: boolean
}
export interface ChatLinkView { user: string; telegramName?: string | null; linkedUtc: string; refreshedUtc: string; expiresUtc: string; active: boolean; canApprove: boolean }
export interface ChatSettingsView { settings: ChatApprovalSettings; botConfigured: boolean; links: ChatLinkView[] }
export interface MyChatStatus { telegramEnabled: boolean; botName?: string | null; link?: ChatLinkView | null; canApprove: boolean }
export interface ChatLinkCode { code: string; expiresUtc: string; deepLink?: string | null }

export interface LiveEvent {
  seq: number; epoch: string; at: string; kind: 'security' | 'account' | 'device' | 'admin' | 'system'; severity: 'info' | 'warning' | 'critical'
  title: string; detail?: string | null; device?: string | null; user?: string | null; ip?: string | null; agentId?: string | null
  link?: string | null; branch?: string | null; policy: string
}

export interface LiveBranch { branchId: string; name: string; devices: number; online: number; connection: string; lastSeen?: string | null }

/** Raw-body PUT with progress (fetch has no upload progress): installers and Windows ISOs are several GB. */
export function uploadFile(url: string, file: File, onProgress: (pct: number) => void) {
  return new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('PUT', url)
    xhr.withCredentials = true
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.upload.onprogress = e => e.lengthComputable && onProgress((100 * e.loaded) / e.total)
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) return resolve()
      let msg = xhr.statusText
      try { msg = JSON.parse(xhr.responseText).error ?? msg } catch { /* not json */ }
      reject(new ApiError(xhr.status, msg))
    }
    xhr.onerror = () => reject(new ApiError(0, 'Upload failed'))
    xhr.send(file)
  })
}
