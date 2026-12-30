import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  IconButton, LinearProgress, Link, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead,
  TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import TerminalIcon from '@mui/icons-material/Terminal'
import KeyIcon from '@mui/icons-material/VpnKey'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import CheckIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import DownloadIcon from '@mui/icons-material/Download'
import {
  api, vpnDevices, type Branch, type BranchConnection, type BranchRequest, type JoinCommands, type JoinRecord, type VpnDevice, type ZeroTierInfo, type ZtMember,
  type ZtAccountView, type ZtDiscoveredNetwork, type ZtMode, type ZtNetworkStatus, type ZtNetworkView,
  type DpStatus,
} from '../api'
import { ConfirmDialog, CopyField, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'
import { useNavigate } from 'react-router-dom'
import { ResetKitTab } from './resetJoin/ResetJoin'
import { BranchDevicesTab } from './distribution/BranchDevicesTab'
import { WithSteps } from '../components/StepsPanel'
import { useSteps } from '../components/steps'

const TAB = { branches: 0, devices: 1, reset: 2, zerotier: 3, history: 4 } as const

export function JoinDevices() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [tab, setTab] = useState<number>(TAB.branches)
  const go = (n: number) => () => setTab(n)
  const toDevices = () => navigate('/devices')
  const steps = [
    useSteps('join.steps.branches', { 1: [t('steps.go.devices'), go(TAB.devices)], 2: [t('steps.go.zerotier'), go(TAB.zerotier)] }),
    useSteps('join.steps.devices', { 0: [t('steps.go.branches'), go(TAB.branches)] }),
    useSteps('join.steps.reset', { 2: [t('steps.go.pcs'), toDevices] }),
    useSteps('join.steps.zerotier', { 2: [t('steps.go.branches'), go(TAB.branches)] }),
    useSteps('join.steps.history'),
  ]
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.join')}</Typography>
      <Alert severity="info">{t('join.intro')}</Alert>
      <Tabs value={tab} onChange={(_, v: number) => setTab(v)} variant="scrollable">
        <Tab label={t('join.tab.branches')} />
        <Tab label={t('bd.tab')} />
        <Tab label={t('resetJoin.flow.tab')} />
        <Tab label="ZeroTier" />
        <Tab label={t('join.tab.history')} />
      </Tabs>
      <WithSteps steps={steps[tab]}>
        {tab === TAB.branches && <Branches onDevices={go(TAB.devices)} />}
        {tab === TAB.devices && <BranchDevicesTab />}
        {tab === TAB.reset && <ResetKitTab />}
        {tab === TAB.zerotier && <ZeroTier />}
        {tab === TAB.history && <History />}
      </WithSteps>
    </Stack>
  )
}

// ---------------- branches ----------------

function Branches({ onDevices }: { onDevices: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const branches = useQuery({ queryKey: ['join-branches'], queryFn: () => api.get<Branch[]>('/api/join/branches') })
  const dps = useQuery({ queryKey: ['dp'], queryFn: () => api.get<DpStatus[]>('/api/distribution-points'), refetchInterval: 60000 })
  const [edit, setEdit] = useState<Branch | 'new' | null>(null)
  const [commands, setCommands] = useState<Branch | null>(null)
  const [del, setDel] = useState<Branch | null>(null)
  const [rotate, setRotate] = useState<Branch | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['join-branches'] })
  const remove = useMutation({ mutationFn: (b: Branch) => api.del(`/api/join/branches/${b.id}`), onSuccess: () => { setDel(null); refresh() }, onError: e => notify(e.message, 'error') })
  const rot = useMutation({ mutationFn: (b: Branch) => api.post(`/api/join/branches/${b.id}/rotate`), onSuccess: () => { setRotate(null); refresh(); notify(t('join.keyRotated')) }, onError: e => notify(e.message, 'error') })

  return (
    <Stack spacing={2}>
      <Box><Button variant="contained" startIcon={<AddIcon />} onClick={() => setEdit('new')}>{t('join.addBranch')}</Button></Box>
      {branches.isError && <QueryError error={branches.error} />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('join.branch')}</TableCell><TableCell>{t('join.nextName')}</TableCell><TableCell>OU</TableCell>
              <TableCell>{t('join.network')}</TableCell><TableCell>{t('bd.column')}</TableCell><TableCell>{t('join.joined')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {(branches.data ?? []).map(b => (
                <TableRow key={b.id} hover>
                  <TableCell><b>{b.name}</b></TableCell>
                  <TableCell dir="ltr" sx={{ fontFamily: 'Consolas, monospace' }}>{b.nextName}</TableCell>
                  <TableCell dir="ltr"><Typography variant="caption">{b.ouDn ?? t('ous.defaultContainer')}</Typography></TableCell>
                  <TableCell>
                    <Chip size="small" color={b.connection === 'zerotier' ? 'secondary' : b.connection === 'vpn' ? 'primary' : b.connection === 'lan' ? 'info' : 'default'}
                      label={b.connection === 'vpn' && b.vpnDevice ? `VPN · ${t(`join.dev.${b.vpnDevice}`)}` : t(`join.conn.${b.connection}`)} />
                    {b.roamingZeroTier && <Chip size="small" variant="outlined" color="secondary" sx={{ mx: 0.5 }} label="+ ZeroTier" />}
                    {b.subnets.length > 0 && <Typography variant="caption" color="text.secondary" display="block" dir="ltr">{b.subnets.join(', ')}</Typography>}
                    {b.devices > 0 && <Typography variant="caption" color={b.online > 0 ? 'success.main' : 'error.main'} display="block">
                      {t('join.onlineOf', { online: b.online, total: b.devices })}</Typography>}
                  </TableCell>
                  <TableCell>
                    {(() => {
                      const dp = dps.data?.find(d => d.branchId === b.id)
                      return (
                        <Tooltip title={t('bd.open')}>
                          <Chip size="small" clickable onClick={onDevices} variant={dp ? 'filled' : 'outlined'} color={dp ? 'primary' : 'default'}
                            label={dp ? <span dir="ltr">{dp.device}</span> : t('bd.noDevice')} />
                        </Tooltip>
                      )
                    })()}
                  </TableCell>
                  <TableCell>{b.joined}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    <Button size="small" startIcon={<TerminalIcon />} onClick={() => setCommands(b)}>{t('join.howTo')}</Button>
                    <Tooltip title={t('join.edit')}><IconButton size="small" onClick={() => setEdit(b)}><EditIcon fontSize="small" /></IconButton></Tooltip>
                    <Tooltip title={t('join.rotateKey')}><IconButton size="small" onClick={() => setRotate(b)}><KeyIcon fontSize="small" /></IconButton></Tooltip>
                    <Tooltip title={t('common.delete')}><IconButton size="small" color="error" onClick={() => setDel(b)}><DeleteIcon fontSize="small" /></IconButton></Tooltip>
                  </TableCell>
                </TableRow>
              ))}
              {branches.data?.length === 0 && <TableRow><TableCell colSpan={7} align="center">{t('join.noBranches')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      {edit && <BranchDialog branch={edit === 'new' ? null : edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      {commands && <CommandsDialog branch={commands} onClose={() => setCommands(null)} />}
      <ConfirmDialog open={!!del} danger title={t('join.deleteBranch')} text={t('join.deleteBranchText', { name: del?.name })} busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del)} onClose={() => setDel(null)} />
      <ConfirmDialog open={!!rotate} title={t('join.rotateKey')} text={t('join.rotateKeyText')} busy={rot.isPending}
        onConfirm={() => rotate && rot.mutate(rotate)} onClose={() => setRotate(null)} />
    </Stack>
  )
}

function BranchDialog({ branch, onClose, onSaved }: { branch: Branch | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const zt = useQuery({ queryKey: ['join-zt'], queryFn: () => api.get<ZeroTierInfo>('/api/join/zerotier') })
  const [f, setF] = useState<BranchRequest>({
    name: branch?.name ?? '', prefix: branch?.prefix ?? '', ouDn: branch?.ouDn ?? '', createOu: !branch, useZeroTier: branch?.useZeroTier ?? false,
    connection: branch?.connection ?? 'hq', subnets: branch?.subnets ?? [], zeroTierNetworks: branch?.zeroTierNetworks ?? [],
    vpnDevice: branch?.vpnDevice ?? 'sophos', roamingZeroTier: branch?.roamingZeroTier ?? false,
  })
  const save = useMutation({
    mutationFn: () => branch ? api.put(`/api/join/branches/${branch.id}`, f) : api.post('/api/join/branches', f),
    onSuccess: onSaved, onError: e => notify(e.message, 'error'),
  })
  const prefix = f.prefix.toUpperCase()
  const networks = zt.data?.networks ?? []
  const usesZt = f.connection === 'zerotier' || f.roamingZeroTier
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{branch ? branch.name : t('join.addBranch')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField label={t('join.branchName')} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder={t('join.branchNameHint')} />
          <TextField label={t('join.prefix')} value={f.prefix} onChange={e => setF({ ...f, prefix: e.target.value.replace(/[^A-Za-z0-9]/g, '').slice(0, 7) })}
            helperText={prefix.length >= 2 ? t('join.prefixExample', { name: `${prefix}-PC-001` }) : t('join.prefixHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <OuSelect label={f.createOu ? t('join.parentOu') : 'OU'} value={f.ouDn ?? ''} onChange={dn => setF({ ...f, ouDn: dn })}
            emptyLabel={f.createOu ? t('join.domainRoot') : undefined}
            exclude={dn => /(^|,)OU=Domain Controllers,/i.test(dn)} helperText={t('join.noDcOu')} />
          <FormControlLabel control={<Checkbox checked={f.createOu} onChange={e => setF({ ...f, createOu: e.target.checked })} />}
            label={t('join.createOu', { name: f.name || '…' })} />
          <TextField select label={t('join.connection')} value={f.connection}
            onChange={e => { const c = e.target.value as BranchConnection; setF({ ...f, connection: c, useZeroTier: c === 'zerotier' }) }}
            helperText={t(`join.connHelp.${f.connection}`)}>
            {(['hq', 'lan', 'vpn', 'zerotier'] as const).map(c => <MenuItem key={c} value={c}>{t(`join.conn.${c}`)}</MenuItem>)}
          </TextField>
          {f.connection === 'vpn' && (
            <TextField select label={t('join.vpnDevice')} value={f.vpnDevice ?? 'sophos'} onChange={e => setF({ ...f, vpnDevice: e.target.value as VpnDevice })}>
              {vpnDevices.map(d => <MenuItem key={d} value={d}>{t(`join.dev.${d}`)}</MenuItem>)}
            </TextField>
          )}
          {f.connection !== 'zerotier' && (
            <FormControlLabel control={<Checkbox checked={f.roamingZeroTier} onChange={e => setF({ ...f, roamingZeroTier: e.target.checked })} />}
              label={<Box><Typography variant="body2">{t('join.roaming')}</Typography><Typography variant="caption" color="text.secondary">{t('join.roamingHelp')}</Typography></Box>} />
          )}
          {usesZt && networks.length > 1 && (
            <Autocomplete multiple size="small" options={networks.map(n => n.id)} value={f.zeroTierNetworks}
              getOptionLabel={id => { const n = networks.find(x => x.id === id); return n ? `${n.name} (${n.networkId})` : id }}
              onChange={(_, v) => setF({ ...f, zeroTierNetworks: v })}
              renderInput={p => <TextField {...p} label={t('join.ztNetworks')} helperText={t('join.ztNetworksHelp')} />} />
          )}
          <Autocomplete multiple freeSolo size="small" options={[] as string[]} value={f.subnets} onChange={(_, v) => setF({ ...f, subnets: v.map(x => x.trim()).filter(Boolean) })}
            renderInput={p => <TextField {...p} label={t('join.subnets')} placeholder="192.168.2.0/24" helperText={t('join.subnetsHelp')}
              slotProps={{ htmlInput: { ...p.inputProps, dir: 'ltr' } }} />} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending || !f.name.trim() || prefix.length < 2} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function CommandsDialog({ branch, onClose }: { branch: Branch; onClose: () => void }) {
  const { t } = useTranslation()
  const c = useQuery({ queryKey: ['join-commands', branch.id], queryFn: () => api.get<JoinCommands>(`/api/join/branches/${branch.id}/commands`) })
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{t('join.howTo')}: {branch.name}</DialogTitle>
      <DialogContent>
        {c.isError && <QueryError error={c.error} />}
        {c.data && <Stack spacing={2}>
          <Box>
            <Typography fontWeight={600} gutterBottom>1. {t('join.step1')}</Typography>
            <Button variant="outlined" startIcon={<DownloadIcon />} component={Link} href={c.data.download}>ServerGuard.Join.exe</Button>
            <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 0.5 }}>{t('join.step1Help')}</Typography>
          </Box>
          <Box>
            <Typography fontWeight={600} gutterBottom>2. {t('join.step2')}</Typography>
            {branch.connection === 'vpn' || branch.connection === 'lan' ? (
              c.data.vpn ? <CopyField value={c.data.vpn} /> : <Alert severity="warning">{t('join.noLanAddress')}</Alert>
            ) : branch.connection === 'zerotier' ? (
              c.data.zerotier ? <CopyField value={c.data.zerotier} />
                : <Alert severity="warning">{t(`join.problem.${c.data.zerotierProblem}`)}</Alert>
            ) : <CopyField value={c.data.lan} />}
            {branch.connection !== 'hq' && <Typography variant="caption" color="text.secondary">{t('join.lanAlso')}: <span dir="ltr">{c.data.lan}</span></Typography>}
          </Box>
          {branch.connection !== 'zerotier' && branch.roamingZeroTier && (
            <Box>
              <Typography fontWeight={600} gutterBottom>{t('join.ztAlt')}</Typography>
              {c.data.zerotier ? <CopyField value={c.data.zerotier} /> : <Alert severity="warning">{t(`join.problem.${c.data.zerotierProblem ?? 'zerotierNotConfigured'}`)}</Alert>}
            </Box>
          )}
          {c.data.zerotierOptions.length > 1 && (
            <Box>
              <Typography variant="body2" fontWeight={600}>{t('join.otherNetworks')}</Typography>
              <Stack spacing={0.5} sx={{ mt: 0.5 }}>
                {c.data.zerotierOptions.map(o => (
                  <Stack key={o.id} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <Chip size="small" color={o.full ? 'error' : o.command ? 'success' : 'warning'} label={o.name} />
                    <Typography variant="caption" dir="ltr">{o.networkId}</Typography>
                    <Typography variant="caption" color="text.secondary">{o.max ? t('join.usage', { used: o.used, max: o.max }) : t('join.usageNoMax', { used: o.used })}</Typography>
                    {o.problem && <Typography variant="caption" color="warning.main">{t(`join.problem.${o.problem}`)}</Typography>}
                    {o.command && !o.full && o.command !== c.data?.zerotier && <Box sx={{ width: '100%' }}><CopyField value={o.command} /></Box>}
                  </Stack>
                ))}
              </Stack>
            </Box>
          )}
          <Box>
            <Typography fontWeight={600} gutterBottom>3. {t('join.step3')}</Typography>
            <Typography variant="body2">{branch.connection === 'zerotier' ? t(c.data.zerotierManual ? 'join.step3ZtManual' : 'join.step3Zt') : t('join.step3Lan')}</Typography>
            {(branch.connection === 'vpn' || branch.connection === 'lan') && <Alert severity="info" sx={{ mt: 1 }}>
              {t('join.vpnDhcp', { path: t(`join.dhcpPath.${branch.connection === 'lan' ? 'lan' : branch.vpnDevice ?? 'sophos'}`) })}</Alert>}
          </Box>
          <Alert severity="success">{t('join.noPassword')}</Alert>
        </Stack>}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

// ---------------- ZeroTier (one or more networks) ----------------

function ZeroTier() {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const info = useQuery({ queryKey: ['join-zt'], queryFn: () => api.get<ZeroTierInfo>('/api/join/zerotier'), refetchInterval: 60_000 })
  const [edit, setEdit] = useState<ZtNetworkView | 'new' | null>(null)
  const [del, setDel] = useState<ZtNetworkView | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['join-zt'] })
  const remove = useMutation({ mutationFn: (n: ZtNetworkView) => api.del(`/api/join/zerotier/networks/${n.id}`), onSuccess: () => { setDel(null); refresh() }, onError: e => notify(e.message, 'error') })
  const priv = useMutation({ mutationFn: () => api.post('/api/join/zerotier/private'), onSuccess: refresh, onError: e => notify(e.message, 'error') })
  if (info.isError) return <QueryError error={info.error} />
  if (!info.data) return <LinearProgress />
  const srv = info.data.server
  const anyPublic = srv.networks.some(n => n.networkCategory === 'Public')
  return (
    <Stack spacing={2}>
      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('join.thisServer')}</Typography>
        <Check ok={srv.isDomainController} label={srv.isDomainController ? t('join.isDc', { domain: srv.domain }) : t('join.notDc')} />
        <Check ok={srv.installed} label={srv.installed ? t('join.ztInstalled') : t('join.noAdapter')} />
        {srv.networks.some(n => n.adapterFound) && <Stack direction="row" alignItems="center" justifyContent="space-between">
          <Check ok={!anyPublic} label={anyPublic ? t('join.someProfilePublic') : t('join.allPrivate')} />
          {anyPublic && <Button size="small" disabled={priv.isPending} onClick={() => priv.mutate()}>{t('join.makePrivate')}</Button>}
        </Stack>}
        <Typography variant="caption" color="text.secondary">{t('join.serverHelp')} {t('join.multiHelp')}</Typography>
      </Stack></CardContent></Card>

      <Accounts accounts={info.data.accounts} onChanged={refresh} />

      <Box><Button variant="contained" startIcon={<AddIcon />} onClick={() => setEdit('new')}>{t('join.addNetwork')}</Button></Box>
      {info.data.networks.length === 0 && <Alert severity="info">{t('join.noNetworks')}</Alert>}
      {info.data.networks.map(n => (
        <NetworkCard key={n.id} n={n} account={info.data.accounts.find(a => a.id === n.accountId)} status={srv.networks.find(s => s.id === n.id)}
          onEdit={() => setEdit(n)} onDelete={() => setDel(n)} />
      ))}
      {edit && <NetworkDialog network={edit === 'new' ? null : edit} accounts={info.data.accounts} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      <ConfirmDialog open={!!del} danger title={t('join.deleteNetwork')} text={t('join.deleteNetworkText', { name: del?.name })} busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del)} onClose={() => setDel(null)} />
    </Stack>
  )
}

// ZeroTier Central accounts: one API token each, used by every network of that account. The token never comes back from the server.
function Accounts({ accounts, onChanged }: { accounts: ZtAccountView[]; onChanged: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [edit, setEdit] = useState<ZtAccountView | 'new' | null>(null)
  const [del, setDel] = useState<ZtAccountView | null>(null)
  const [discover, setDiscover] = useState<ZtAccountView | null>(null)
  const remove = useMutation({ mutationFn: (a: ZtAccountView) => api.del(`/api/join/zerotier/accounts/${a.id}`),
    onSuccess: () => { setDel(null); onChanged() }, onError: e => { setDel(null); notify(e.message, 'error') } })
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Stack direction="row" alignItems="center" spacing={1}>
        <Typography fontWeight={600}>{t('join.accounts')}</Typography>
        <Box flexGrow={1} />
        <Button size="small" startIcon={<AddIcon />} onClick={() => setEdit('new')}>{t('join.addAccount')}</Button>
      </Stack>
      <Typography variant="caption" color="text.secondary">{t('join.accountsHelp')}</Typography>
      {accounts.length === 0 && <Alert severity="info">{t('join.noAccounts')}</Alert>}
      {accounts.map(a => (
        <Stack key={a.id} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap
          sx={{ border: 1, borderColor: 'divider', borderRadius: 1, px: 1.5, py: 1 }}>
          <KeyIcon fontSize="small" color="action" />
          <Typography fontWeight={600}>{a.name}</Typography>
          {a.hasToken && <Chip size="small" color="success" variant="outlined" label={t('join.tokenOk')} />}
          <Chip size="small" label={a.networks ? t('join.accountNetworks', { count: a.networks }) : t('join.accountNoNetworks')} />
          <Box flexGrow={1} />
          <Button size="small" onClick={() => setDiscover(a)}>{t('join.showNetworks')}</Button>
          <Tooltip title={t('join.edit')}><IconButton size="small" onClick={() => setEdit(a)}><EditIcon fontSize="small" /></IconButton></Tooltip>
          <Tooltip title={t('common.delete')}><IconButton size="small" color="error" onClick={() => setDel(a)}><DeleteIcon fontSize="small" /></IconButton></Tooltip>
        </Stack>
      ))}
      {edit && <AccountDialog account={edit === 'new' ? null : edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChanged() }} />}
      {discover && <DiscoverDialog account={discover} onClose={() => setDiscover(null)} onAdded={onChanged} />}
      <ConfirmDialog open={!!del} danger title={t('join.deleteAccount')} text={t('join.deleteAccountText', { name: del?.name })} busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del)} onClose={() => setDel(null)} />
    </Stack></CardContent></Card>
  )
}

function AccountDialog({ account, onClose, onSaved }: { account: ZtAccountView | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [name, setName] = useState(account?.name ?? '')
  const [token, setToken] = useState('')
  const save = useMutation({
    mutationFn: () => account ? api.put(`/api/join/zerotier/accounts/${account.id}`, { name, token }) : api.post('/api/join/zerotier/accounts', { name, token }),
    onSuccess: onSaved, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{account ? account.name : t('join.addAccount')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField size="small" label={t('join.accountName')} placeholder={t('join.accountNameHint')} value={name} onChange={e => setName(e.target.value)} />
        <TextField size="small" type="password" label="API Access Token" value={token} autoComplete="off"
          placeholder={account?.hasToken ? t('join.tokenSaved') : ''} onChange={e => setToken(e.target.value)}
          helperText={`${t('join.tokenHelpCentral')} ${account ? t('join.accountTokenHelp') : ''}`} slotProps={{ htmlInput: { dir: 'ltr' } }} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending || (!account && !token.trim())} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

/** The networks an account's token can see: add any of them to ServerGuard in one click. */
function DiscoverDialog({ account, onClose, onAdded }: { account: ZtAccountView; onClose: () => void; onAdded: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const found = useQuery({ queryKey: ['join-zt-discover', account.id], queryFn: () => api.get<ZtDiscoveredNetwork[]>(`/api/join/zerotier/accounts/${account.id}/networks`), retry: false })
  const add = useMutation({
    mutationFn: (n: ZtDiscoveredNetwork) => api.post('/api/join/zerotier/networks', { name: n.name ?? n.networkId, mode: 'central', networkId: n.networkId, accountId: account.id }),
    onSuccess: () => { void found.refetch(); onAdded() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('join.discoverTitle', { name: account.name })}</DialogTitle>
      <DialogContent><Stack spacing={1.5}>
        {found.isPending && <LinearProgress />}
        {found.isError && <QueryError error={found.error} />}
        {found.data && (found.data.length === 0
          ? <Alert severity="info">{t('join.discoverEmpty')}</Alert>
          : <Alert severity="success">{t('join.discoverOk', { count: found.data.length })}</Alert>)}
        {found.data?.map(n => (
          <Stack key={n.networkId} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography fontWeight={600}>{n.name ?? '—'}</Typography>
            <Chip size="small" variant="outlined" label={<span dir="ltr">{n.networkId}</span>} />
            <Chip size="small" label={t('join.members', { count: n.members })} />
            <Box flexGrow={1} />
            {n.addedAs
              ? <Chip size="small" color="success" icon={<CheckIcon />} label={t('join.alreadyAdded')} />
              : <Button size="small" variant="outlined" startIcon={<AddIcon />} disabled={add.isPending} onClick={() => add.mutate(n)}>{t('join.addThis')}</Button>}
          </Stack>
        ))}
      </Stack></DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

function NetworkCard({ n, account, status, onEdit, onDelete }: { n: ZtNetworkView; account?: ZtAccountView; status?: ZtNetworkStatus; onEdit: () => void; onDelete: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const hasApi = n.mode !== 'manual'
  const test = useMutation({ mutationFn: () => api.post<{ id: string; name?: string; members: number }>(`/api/join/zerotier/networks/${n.id}/test`),
    onSuccess: r => notify(t('join.ztOk', { name: r.name ?? r.id, members: r.members })), onError: e => notify(e.message, 'error') })
  const h = status?.health
  const full = !!n.maxDevices && n.used >= n.maxDevices
  return (
    <Card>
      <CardContent><Stack spacing={1}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography fontWeight={700}>{n.name}</Typography>
          <Chip size="small" variant="outlined" label={<span dir="ltr">{n.networkId}</span>} />
          <Chip size="small" label={t(`join.mode.${n.mode}`)} />
          {account && <Chip size="small" color="primary" variant="outlined" icon={<KeyIcon />} label={account.name} />}
          <Chip size="small" color={full ? 'error' : 'default'} label={n.maxDevices ? t('join.usage', { used: n.used, max: n.maxDevices }) : t('join.usageNoMax', { used: n.used })} />
          <Box flexGrow={1} />
          {hasApi && <Button size="small" disabled={test.isPending} onClick={() => test.mutate()}>{t('join.test')}</Button>}
          <Tooltip title={t('join.edit')}><IconButton size="small" onClick={onEdit}><EditIcon fontSize="small" /></IconButton></Tooltip>
          <Tooltip title={t('common.delete')}><IconButton size="small" color="error" onClick={onDelete}><DeleteIcon fontSize="small" /></IconButton></Tooltip>
        </Stack>
        <Check ok={!!status?.adapterFound || !!n.serverAddress} label={status?.address ? t('join.adapter', { address: status.address }) : t('join.notOnNetwork')} />
        {status?.networkCategory && <Check ok={status.networkCategory !== 'Public'} label={t('join.profile', { category: status.networkCategory })} />}
        {h && <Box>
          <Check ok={h.healthy} label={h.healthy ? t('join.ztHealthy', { ms: h.controllerLatencyMs ?? '?' }) : h.unknown ? t('join.ztUnknown') : t('join.ztUnhealthy')} />
          {h.problem && <Typography variant="caption" color="error" dir="ltr" component="div">{h.problem}</Typography>}
        </Box>}
        {!hasApi && <Typography variant="caption" color="text.secondary">{t('join.manualHelp')}</Typography>}
      </Stack></CardContent>
      {hasApi && <Members id={n.id} />}
    </Card>
  )
}

function NetworkDialog({ network, accounts, onClose, onSaved }: { network: ZtNetworkView | null; accounts: ZtAccountView[]; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [v, setV] = useState({
    name: network?.name ?? '', mode: (network?.mode ?? 'manual') as ZtMode, networkId: network?.networkId ?? '', controllerUrl: network?.controllerUrl ?? '',
    token: '', serverAddress: network?.serverAddress ?? '', maxDevices: network?.maxDevices?.toString() ?? '',
    accountId: network?.accountId ?? (accounts.length === 1 ? accounts[0].id : ''),
  })
  const save = useMutation({
    mutationFn: () => {
      const central = v.mode === 'central'
      const body = { ...v, maxDevices: v.maxDevices.trim() ? Number(v.maxDevices) : null, accountId: central && v.accountId ? v.accountId : null, token: central ? '' : v.token }
      return network ? api.put(`/api/join/zerotier/networks/${network.id}`, body) : api.post('/api/join/zerotier/networks', body)
    },
    onSuccess: onSaved, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{network ? network.name : t('join.addNetwork')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField size="small" label={t('join.networkName')} placeholder={t('join.networkNameHint')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} />
        <TextField select size="small" label={t('join.ztMode')} value={v.mode} onChange={e => setV({ ...v, mode: e.target.value as ZtMode })}>
          <MenuItem value="manual">{t('join.ztManual')}</MenuItem>
          <MenuItem value="central">ZeroTier Central (my.zerotier.com)</MenuItem>
          <MenuItem value="selfHosted">{t('join.ztSelf')}</MenuItem>
        </TextField>
        <TextField size="small" label="Network ID" value={v.networkId} onChange={e => setV({ ...v, networkId: e.target.value.trim() })} slotProps={{ htmlInput: { dir: 'ltr', maxLength: 16 } }} />
        {v.mode === 'selfHosted' && <TextField size="small" label={t('join.ztUrl')} placeholder="http://controller:9993" value={v.controllerUrl}
          onChange={e => setV({ ...v, controllerUrl: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />}
        {v.mode === 'manual' && <Alert severity="info">{t('join.manualHelp')}</Alert>}
        {v.mode === 'central' && (accounts.length === 0
          ? <Alert severity="warning">{t('join.noAccountYet')}</Alert>
          : <TextField select size="small" label={t('join.account')} value={v.accountId} onChange={e => setV({ ...v, accountId: e.target.value })}
              helperText={!v.accountId ? t('join.chooseAccount') : undefined}>
              {accounts.map(a => <MenuItem key={a.id} value={a.id}>{a.name}</MenuItem>)}
            </TextField>)}
        {v.mode === 'selfHosted' && <TextField size="small" type="password" label="authtoken.secret" value={v.token}
          placeholder={network?.hasToken ? t('join.tokenSaved') : ''} onChange={e => setV({ ...v, token: e.target.value })} helperText={t('join.tokenHelpSelf')} />}
        <TextField size="small" label={t('join.serverAddress')} value={v.serverAddress}
          onChange={e => setV({ ...v, serverAddress: e.target.value.trim() })} helperText={t('join.serverAddressHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <TextField size="small" type="number" label={t('join.maxDevices')} value={v.maxDevices} onChange={e => setV({ ...v, maxDevices: e.target.value })} helperText={t('join.maxDevicesHelp')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending || v.networkId.length !== 16 || (v.mode === 'central' && !v.accountId)} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function Members({ id }: { id: string }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const members = useQuery({ queryKey: ['join-zt-members', id], queryFn: () => api.get<ZtMember[]>(`/api/join/zerotier/networks/${id}/members`), refetchInterval: 15_000 })
  const act = useMutation({
    mutationFn: ({ node, action }: { node: string; action: 'approve' | 'reject' }) => api.post(`/api/join/zerotier/networks/${id}/members/${node}/${action}`),
    onSuccess: () => void members.refetch(), onError: e => notify(e.message, 'error'),
  })
  const pending = (members.data ?? []).filter(m => !m.authorized)
  return (
    <>
      <CardContent sx={{ py: 0 }}>
        <Typography fontWeight={600}>{t('join.devices')} {pending.length > 0 && <Chip size="small" color="warning" label={t('join.waiting', { count: pending.length })} />}</Typography>
        <Typography variant="caption" color="text.secondary">{t('join.devicesHelp')}</Typography>
      </CardContent>
      {members.isError && <Box sx={{ p: 2 }}><QueryError error={members.error} /></Box>}
      <TableContainer sx={{ maxHeight: 420 }}>
        <Table size="small" stickyHeader>
          <TableHead><TableRow>
            <TableCell>{t('join.node')}</TableCell><TableCell>{t('join.memberName')}</TableCell><TableCell>{t('join.ztIp')}</TableCell>
            <TableCell>{t('join.publicIp')}</TableCell><TableCell>{t('join.lastSeen')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>
            {(members.data ?? []).map(m => (
              <TableRow key={m.nodeId} hover sx={m.authorized ? undefined : { bgcolor: 'warning.light', '& td': { color: 'warning.contrastText' } }}>
                <TableCell dir="ltr" sx={{ fontFamily: 'Consolas, monospace' }}>{m.nodeId}</TableCell>
                <TableCell dir="ltr">{m.name ?? '—'}</TableCell>
                <TableCell dir="ltr">{m.ipAssignments.join(', ') || '—'}</TableCell>
                <TableCell dir="ltr">{m.physicalAddress ?? '—'}</TableCell>
                <TableCell>{m.lastSeen ? fmtDate(m.lastSeen, i18n.language) : '—'}</TableCell>
                <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                  {m.authorized ? <Chip size="small" color="success" label={t('join.approved')} /> : <>
                    <Button size="small" variant="contained" color="success" disabled={act.isPending} onClick={() => act.mutate({ node: m.nodeId, action: 'approve' })}>{t('join.approve')}</Button>
                    <Button size="small" color="inherit" disabled={act.isPending} onClick={() => act.mutate({ node: m.nodeId, action: 'reject' })}>{t('join.reject')}</Button>
                  </>}
                </TableCell>
              </TableRow>
            ))}
            {members.data?.length === 0 && <TableRow><TableCell colSpan={6} align="center">{t('join.noMembers')}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </TableContainer>
    </>
  )
}

function Check({ ok, label }: { ok: boolean; label: string }) {
  return (
    <Stack direction="row" spacing={1} alignItems="center">
      {ok ? <CheckIcon color="success" fontSize="small" /> : <ErrorIcon color="warning" fontSize="small" />}
      <Typography variant="body2">{label}</Typography>
    </Stack>
  )
}

// ---------------- history ----------------

function History() {
  const { t, i18n } = useTranslation()
  const h = useQuery({ queryKey: ['join-history'], queryFn: () => api.get<JoinRecord[]>('/api/join/history'), refetchInterval: 20_000 })
  const color = (s: JoinRecord['status']) => (s === 'completed' ? 'success' : s === 'failed' ? 'error' : 'warning')
  return (
    <Card>
      {h.isError && <Box sx={{ p: 2 }}><QueryError error={h.error} /></Box>}
      <TableContainer>
        <Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('act.time')}</TableCell><TableCell>{t('join.branch')}</TableCell><TableCell>{t('join.device')}</TableCell>
            <TableCell>{t('join.status')}</TableCell><TableCell>{t('join.details')}</TableCell>
          </TableRow></TableHead>
          <TableBody>
            {(h.data ?? []).map(r => (
              <TableRow key={r.id} hover>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(r.completedUtc ?? r.requestedUtc, i18n.language)}</TableCell>
                <TableCell>{r.branch}</TableCell>
                <TableCell dir="ltr"><b>{r.computerName}</b> <Typography variant="caption" color="text.secondary">← {r.previousName}</Typography></TableCell>
                <TableCell><Chip size="small" color={color(r.status)} label={t(`join.st.${r.status}`)} /></TableCell>
                <TableCell dir="ltr"><Typography variant="caption">{[r.os, r.ip, r.zeroTierNodeId && `ZT ${r.zeroTierNodeId}${r.zeroTierNetworkId ? ` @ ${r.zeroTierNetworkId}` : ''}`, r.message].filter(Boolean).join(' · ')}</Typography></TableCell>
              </TableRow>
            ))}
            {h.data?.length === 0 && <TableRow><TableCell colSpan={5} align="center">{t('join.noHistory')}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </TableContainer>
    </Card>
  )
}
