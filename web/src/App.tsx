import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { MfaGate } from './components/MfaGate'
import { Layout, navItems } from './components/Layout'
import { Dashboard } from './pages/Dashboard'
import { Audit } from './pages/Audit'
import { ComingSoon } from './pages/ComingSoon'
import { Domain } from './pages/Domain'
import { Users } from './pages/Users'
import { Devices } from './pages/Devices'
import { Backup } from './pages/Backup'
import { GroupPolicy } from './pages/GroupPolicy'
import { Shares } from './pages/Shares'
import { Security } from './pages/Security'
import { Cloud } from './pages/Cloud'
import { Recovery } from './pages/Recovery'
import { SettingsPage } from './pages/SettingsPage'
import { Activity } from './pages/Activity'
import { JoinDevices } from './pages/JoinDevices'
import { Insights } from './pages/Insights'
import { AiAgents } from './pages/AiAgents'
import { WebPolicy } from './pages/WebPolicy'
import { SoftwareCenter } from './pages/SoftwareCenter'
import { Laps } from './pages/Laps'
import { BitLocker } from './pages/BitLocker'
import { AppControl } from './pages/AppControl'
import { CredentialProtection } from './pages/CredentialProtection'
import { HoneyAccounts } from './pages/HoneyAccounts'
import { AttackPaths } from './pages/AttackPaths'
import { Sysmon } from './pages/Sysmon'
import { CodeSigning } from './pages/CodeSigning'
import { SecurityAssessment } from './pages/SecurityAssessment'
import { Updates } from './pages/Updates'
import { TimeSync } from './pages/TimeSync'
import { Lifecycle } from './pages/Lifecycle'
import { Approvals } from './pages/Approvals'
import { AccessReviews } from './pages/AccessReviews'
import { Privileged } from './pages/Privileged'
import { Helpdesk } from './pages/Helpdesk'
import { Assets } from './pages/Assets'
import { Network } from './pages/Network'
import { Certificates } from './pages/Certificates'
import { Reports } from './pages/Reports'
import { BranchAdmins, MyBranch } from './pages/Branches'
import { M365 } from './pages/M365'
import { Standby } from './pages/Standby'

export default function App() {
  return (
    <BrowserRouter>
      <MfaGate>
        {me => (
          <Routes>
            <Route element={<Layout me={me} />}>
              <Route index element={me.roles.length ? <Dashboard me={me} /> : <MyBranch />} />
              <Route path="audit" element={<Audit />} />
              <Route path="domain" element={<Domain me={me} />} />
              <Route path="users" element={<Users me={me} />} />
              <Route path="devices" element={<Devices me={me} />} />
              <Route path="backup" element={<Backup />} />
              <Route path="gpo" element={<GroupPolicy me={me} />} />
              <Route path="shares" element={<Shares me={me} />} />
              <Route path="security" element={<Security me={me} />} />
              <Route path="cloud" element={<Cloud />} />
              <Route path="recovery" element={<Recovery />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="activity" element={<Activity />} />
              <Route path="join" element={<JoinDevices />} />
              <Route path="insights" element={<Insights />} />
              <Route path="ai" element={<AiAgents />} />
              <Route path="webpolicy" element={<WebPolicy />} />
              <Route path="software" element={<SoftwareCenter />} />
              <Route path="laps" element={<Laps me={me} />} />
              <Route path="bitlocker" element={<BitLocker me={me} />} />
              <Route path="app-control" element={<AppControl />} />
              <Route path="credential-protection" element={<CredentialProtection />} />
              <Route path="decoys" element={<HoneyAccounts />} />
              <Route path="attack-paths" element={<AttackPaths />} />
              <Route path="sysmon" element={<Sysmon />} />
              <Route path="assessment" element={<SecurityAssessment me={me} />} />
              <Route path="updates" element={<Updates />} />
              <Route path="time" element={<TimeSync />} />
              <Route path="lifecycle" element={<Lifecycle me={me} />} />
              <Route path="approvals" element={<Approvals me={me} />} />
              <Route path="access-reviews" element={<AccessReviews me={me} />} />
              <Route path="privileged" element={<Privileged me={me} />} />
              <Route path="helpdesk" element={<Helpdesk me={me} />} />
              <Route path="assets" element={<Assets me={me} />} />
              <Route path="network" element={<Network me={me} />} />
              <Route path="certificates" element={<Certificates me={me} />} />
              <Route path="reports" element={<Reports me={me} />} />
              <Route path="branch-admins" element={<BranchAdmins />} />
              <Route path="my-branch" element={<MyBranch />} />
              <Route path="m365" element={<M365 />} />
              <Route path="standby" element={<Standby />} />
              <Route path="code-signing" element={<CodeSigning me={me} />} />
              {navItems.filter(n => n.phase).map(n => (
                <Route key={n.path} path={n.path.slice(1)} element={<ComingSoon titleKey={`nav.${n.key}`} phase={n.phase!} />} />
              ))}
              <Route path="*" element={me.roles.length ? <Dashboard me={me} /> : <MyBranch />} />
            </Route>
          </Routes>
        )}
      </MfaGate>
    </BrowserRouter>
  )
}
