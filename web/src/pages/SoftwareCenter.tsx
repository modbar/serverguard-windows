import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, IconButton,
  LinearProgress, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField,
  Switch, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import AddIcon from '@mui/icons-material/Add'
import UploadIcon from '@mui/icons-material/UploadFile'
import {
  ApiError, api, formatBytes, ouPath, type AdComputer, type AdGroup, type AssignmentTarget, type DeviceSoftwareStatus, type InventoryRow, type LicenceRow, type PackageAction, type PackageKind,
  type PackageSummary, type RolloutStatus, type SoftwarePackage, type UserFoldersResult,
} from '../api'
import { ConfirmDialog, CopyField, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

export function SoftwareCenter() {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.software')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab label={t('sc.tab.rollout')} />
        <Tab label={t('sc.tab.packages')} />
        <Tab label={t('sc.tab.inventory')} />
        <Tab label={t('sc.tab.folders')} />
      </Tabs>
      {tab === 0 && <Rollout />}
      {tab === 1 && <Packages />}
      {tab === 2 && <Inventory />}
      {tab === 3 && <UserFolders />}
    </Stack>
  )
}

// ---------------- agent rollout ----------------

function Rollout() {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const status = useQuery({ queryKey: ['sc-rollout'], queryFn: () => api.get<RolloutStatus>('/api/software/rollout') })
  const [targets, setTargets] = useState<string[]>([])
  const [ou, setOu] = useState('')
  const [confirm, setConfirm] = useState(false)
  const deploy = useMutation({
    mutationFn: () => api.post<RolloutStatus>('/api/software/rollout', { targetDns: targets }),
    onSuccess: d => { qc.setQueryData(['sc-rollout'], d); setConfirm(false); notify(t('sc.rollout.deployed')) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  if (status.isError) return <QueryError error={status.error} />
  if (!status.data) return <LinearProgress />
  const s = status.data
  const add = (dn: string) => { if (dn && !targets.includes(dn)) setTargets([...targets, dn]); setOu('') }
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sc.rollout.help')}</Alert>
      {s.error && <Alert severity="warning">{s.error}</Alert>}
      <Card><CardContent><Stack spacing={1.5}>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
          <Typography fontWeight={600}>{t('sc.rollout.state')}</Typography>
          <Chip size="small" color={s.deployed ? 'success' : 'default'} label={s.deployed ? t('sc.rollout.active') : t('sc.rollout.notDeployed')} />
          {s.agentVersion && <Chip size="small" label={`${t('sc.rollout.version')} ${s.agentVersion}`} />}
          {s.deployedUtc && <Typography variant="caption" color="text.secondary">{fmtDate(s.deployedUtc, i18n.language)}</Typography>}
        </Stack>
        {s.linkedTo.length > 0 && (
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            <Typography variant="body2">{t('sc.rollout.linkedTo')}</Typography>
            {s.linkedTo.map(dn => <Chip key={dn} size="small" variant="outlined" label={dn.toUpperCase().startsWith('OU=') ? ouPath(dn) : t('sc.rollout.domain')} />)}
          </Stack>
        )}
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <OuSelect size="small" label={t('sc.rollout.addTarget')} value={ou} onChange={add} emptyLabel={t('sc.rollout.pickOu')} sx={{ minWidth: 280 }} />
          <Button size="small" onClick={() => add('domain')}>{t('sc.rollout.wholeDomain')}</Button>
        </Stack>
        {targets.length > 0 && (
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            {targets.map(dn => <Chip key={dn} label={dn === 'domain' ? t('sc.rollout.domain') : ouPath(dn)} onDelete={() => setTargets(targets.filter(x => x !== dn))} />)}
          </Stack>
        )}
        <Box>
          <Button variant="contained" disabled={targets.length === 0 && !s.deployed} onClick={() => setConfirm(true)}>
            {s.deployed ? t('sc.rollout.update') : t('sc.rollout.deploy')}
          </Button>
        </Box>
        <Typography variant="caption" color="text.secondary">{t('sc.rollout.restartNote')}</Typography>
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('sc.rollout.coverage', { with: s.withAgent, total: s.adComputers })}</Typography>
        <LinearProgress variant="determinate" value={s.adComputers ? (100 * s.withAgent) / s.adComputers : 0} sx={{ height: 8, borderRadius: 4 }} />
        {s.missing.length > 0 ? (
          <TableContainer sx={{ maxHeight: 360 }}>
            <Table size="small" stickyHeader>
              <TableHead><TableRow>
                <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('sc.rollout.os')}</TableCell>
                <TableCell>{t('sc.rollout.lastLogon')}</TableCell><TableCell>{t('sc.rollout.ou')}</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {s.missing.map(m => (
                  <TableRow key={m.distinguishedName}>
                    <TableCell>{m.name}</TableCell><TableCell>{m.os ?? '—'}</TableCell>
                    <TableCell>{fmtDate(m.lastLogon, i18n.language)}</TableCell>
                    <TableCell><small dir="ltr">{m.distinguishedName.split(',').slice(1).join(',')}</small></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        ) : s.adComputers > 0 && <Alert severity="success">{t('sc.rollout.allCovered')}</Alert>}
      </Stack></CardContent></Card>

      <ConfirmDialog open={confirm} title={t('sc.rollout.confirmTitle')} text={t('sc.rollout.confirmText')} busy={deploy.isPending}
        onConfirm={() => deploy.mutate()} onClose={() => setConfirm(false)} />
    </Stack>
  )
}

// ---------------- packages ----------------

function Packages() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const list = useQuery({ queryKey: ['sc'], queryFn: () => api.get<PackageSummary[]>('/api/software') })
  const [adding, setAdding] = useState(false)
  const [assignFor, setAssignFor] = useState<SoftwarePackage | null>(null)
  const [statusFor, setStatusFor] = useState<SoftwarePackage | null>(null)
  const [deleting, setDeleting] = useState<SoftwarePackage | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['sc'] })
  const del = useMutation({
    mutationFn: (id: string) => api.del(`/api/software/packages/${id}`),
    onSuccess: () => { refresh(); setDeleting(null) }, onError: e => notify(e.message, 'error'),
  })
  const unassign = useMutation({
    mutationFn: (id: string) => api.del(`/api/software/assignments/${id}`),
    onSuccess: refresh, onError: e => notify(e.message, 'error'),
  })
  const urgent = useMutation({
    mutationFn: (p: { id: string; urgent: boolean }) => api.post(`/api/software/packages/${p.id}/urgent`, { urgent: p.urgent }),
    onSuccess: refresh, onError: e => notify(e.message, 'error'),
  })
  if (list.isError) return <QueryError error={list.error} />
  if (!list.data) return <LinearProgress />
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sc.pkg.help')}</Alert>
      <Box><Button variant="contained" startIcon={<AddIcon />} onClick={() => setAdding(true)}>{t('sc.pkg.add')}</Button></Box>
      {list.data.length === 0 && <Alert severity="info">{t('sc.pkg.empty')}</Alert>}
      {list.data.map(s => (
        <Card key={s.package.id}><CardContent><Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography fontWeight={700}>{s.package.name}</Typography>
            <Chip size="small" label={s.package.version} />
            <Chip size="small" variant="outlined" label={s.package.kind.toUpperCase()} />
            {!s.package.ready && <Chip size="small" color="warning" label={t('sc.pkg.removalOnly')} />}
            {s.package.ready && <Typography variant="caption" color="text.secondary" dir="ltr">{s.package.fileName} · {formatBytes(s.package.size)}</Typography>}
            <Box flexGrow={1} />
            <Chip size="small" color="success" label={`${t('sc.state.installed')} ${s.installed}`} />
            <Chip size="small" color="info" label={`${t('sc.state.installing')} ${s.installing}`} />
            <Chip size="small" color={s.failed ? 'error' : 'default'} label={`${t('sc.state.failed')} ${s.failed}`} />
            {s.removed > 0 && <Chip size="small" label={`${t('sc.state.removed')} ${s.removed}`} />}
          </Stack>
          {s.package.ready && <Typography variant="caption" color="text.secondary" dir="ltr" sx={{ wordBreak: 'break-all' }}>SHA-256 {s.package.sha256}</Typography>}
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
            <Typography variant="body2">{t('sc.pkg.assignedTo')}</Typography>
            {s.assignments.length === 0 && <Typography variant="body2" color="text.secondary">{t('sc.pkg.notAssigned')}</Typography>}
            {s.assignments.map(a => (
              <Chip key={a.id} size="small" color={a.action === 'uninstall' ? 'error' : 'default'} variant={a.action === 'uninstall' ? 'outlined' : 'filled'}
                label={`${a.action === 'uninstall' ? t('sc.assign.removeFrom') + ' ' : ''}${t(`sc.target.${a.target}`)}: ${a.target === 'ou' && a.value ? ouPath(a.value) : a.label}`}
                onDelete={() => unassign.mutate(a.id)} />
            ))}
          </Stack>
          <Stack direction="row" spacing={1}>
            <Button size="small" onClick={() => setAssignFor(s.package)}>{t('sc.pkg.assign')}</Button>
            <Button size="small" onClick={() => setStatusFor(s.package)}>{t('sc.pkg.status')}</Button>
            {s.package.ready && <Tooltip title={t('sc.pkg.urgentHint')}>
              <FormControlLabel sx={{ mx: 1 }} label={<Typography variant="body2">{t('sc.pkg.urgent')}</Typography>}
                control={<Switch size="small" checked={!!s.package.urgent} disabled={urgent.isPending}
                  onChange={e => urgent.mutate({ id: s.package.id, urgent: e.target.checked })} />} />
            </Tooltip>}
            <Tooltip title={t('common.delete')}><IconButton size="small" onClick={() => setDeleting(s.package)}><DeleteIcon fontSize="small" /></IconButton></Tooltip>
          </Stack>
        </Stack></CardContent></Card>
      ))}
      {adding && <AddPackage onClose={() => { setAdding(false); refresh() }} />}
      {assignFor && <AssignDialog pkg={assignFor} onClose={() => { setAssignFor(null); refresh() }} />}
      {statusFor && <StatusDialog pkg={statusFor} onClose={() => setStatusFor(null)} />}
      <ConfirmDialog open={!!deleting} danger title={t('sc.pkg.deleteTitle')} text={t('sc.pkg.deleteText', { name: deleting?.name ?? '' })}
        busy={del.isPending} onConfirm={() => deleting && del.mutate(deleting.id)} onClose={() => setDeleting(null)} />
    </Stack>
  )
}

const argPresets: { k: string; kind: PackageKind; v: string }[] = [
  { k: 'msi', kind: 'msi', v: '' },
  { k: 'inno', kind: 'exe', v: '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' },
  { k: 'nsis', kind: 'exe', v: '/S' },
  { k: 'installshield', kind: 'exe', v: '/s /v"/qn /norestart"' },
]

function AddPackage({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [f, setF] = useState({ name: '', version: '', kind: 'msi' as PackageKind, installArgs: '', detectName: '', detectMinVersion: '', serverPath: '', uninstallArgs: '' })
  const [source, setSource] = useState<'upload' | 'server' | 'none'>('upload')
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<number | null>(null)
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value })

  const save = async () => {
    setBusy(true)
    try {
      const p = await api.post<SoftwarePackage>('/api/software/packages', {
        ...f, detectName: f.detectName || f.name, detectMinVersion: f.detectMinVersion || null, uninstallArgs: f.uninstallArgs || null,
        serverPath: source === 'server' ? f.serverPath : null,
      })
      if (source === 'upload' && file) {
        setProgress(0)
        await upload(`/api/software/packages/${p.id}/file?fileName=${encodeURIComponent(file.name)}`, file, setProgress)
      }
      notify(t('sc.pkg.added'))
      onClose()
    } catch (e) {
      notify((e as Error).message, 'error')
    } finally { setBusy(false); setProgress(null) }
  }
  const ok = f.name.trim() && f.version.trim() && (source === 'upload' ? !!file : source === 'server' ? !!f.serverPath.trim() : true)
  return (
    <Dialog open fullWidth maxWidth="sm" onClose={busy ? undefined : onClose}>
      <DialogTitle>{t('sc.pkg.add')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <Stack direction="row" spacing={1}>
          <TextField fullWidth label={t('sc.pkg.name')} value={f.name} onChange={set('name')} helperText={t('sc.pkg.nameHelp')} />
          <TextField sx={{ width: 160 }} label={t('sc.pkg.version')} value={f.version} onChange={set('version')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        </Stack>
        <ToggleButtonGroup exclusive size="small" value={source} onChange={(_, v) => v && setSource(v)}>
          <ToggleButton value="upload">{t('sc.pkg.upload')}</ToggleButton>
          <ToggleButton value="server">{t('sc.pkg.serverPath')}</ToggleButton>
          <ToggleButton value="none">{t('sc.pkg.noInstaller')}</ToggleButton>
        </ToggleButtonGroup>
        {source === 'none' ? <Alert severity="info">{t('sc.pkg.noInstallerHelp')}</Alert> : source === 'upload' ? (
          <Button component="label" variant="outlined" startIcon={<UploadIcon />}>
            {file ? `${file.name} (${formatBytes(file.size)})` : t('sc.pkg.chooseFile')}
            <input hidden type="file" accept=".msi,.exe" onChange={e => {
              const x = e.target.files?.[0] ?? null
              setFile(x)
              if (x) setF(prev => ({ ...prev, kind: x.name.toLowerCase().endsWith('.exe') ? 'exe' : 'msi' }))
            }} />
          </Button>
        ) : (
          <TextField label={t('sc.pkg.serverPath')} value={f.serverPath} onChange={e => {
            const v = e.target.value
            setF(prev => ({ ...prev, serverPath: v, kind: v.toLowerCase().endsWith('.exe') ? 'exe' : 'msi' }))
          }} placeholder="D:\Installers\7z2408-x64.msi" helperText={t('sc.pkg.serverPathHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        )}
        <TextField select label={t('sc.pkg.kind')} value={f.kind} onChange={set('kind')}>
          <MenuItem value="msi">MSI</MenuItem><MenuItem value="exe">EXE</MenuItem>
        </TextField>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          {argPresets.filter(p => p.kind === f.kind).map(p => (
            <Chip key={p.k} size="small" label={t(`sc.preset.${p.k}`)} onClick={() => setF({ ...f, installArgs: p.v })} />
          ))}
        </Stack>
        <TextField label={t('sc.pkg.args')} value={f.installArgs} onChange={set('installArgs')}
          helperText={f.kind === 'msi' ? t('sc.pkg.argsMsi') : t('sc.pkg.argsExe')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <Stack direction="row" spacing={1}>
          <TextField fullWidth label={t('sc.pkg.detectName')} value={f.detectName} onChange={set('detectName')} placeholder={f.name}
            helperText={t('sc.pkg.detectHelp')} />
          <TextField sx={{ width: 160 }} label={t('sc.pkg.minVersion')} value={f.detectMinVersion} onChange={set('detectMinVersion')} placeholder={f.version}
            slotProps={{ htmlInput: { dir: 'ltr' } }} />
        </Stack>
        <TextField label={t('sc.pkg.uninstallArgs')} value={f.uninstallArgs} onChange={set('uninstallArgs')} placeholder="/S"
          helperText={t('sc.pkg.uninstallArgsHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        {progress !== null && <LinearProgress variant="determinate" value={progress} />}
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!ok || busy} onClick={save}>{t('common.add')}</Button>
      </DialogActions>
    </Dialog>
  )
}

/** Raw-body PUT with progress (fetch has no upload progress). */
function upload(url: string, file: File, onProgress: (pct: number) => void) {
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

function AssignDialog({ pkg, onClose }: { pkg: SoftwarePackage; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [target, setTarget] = useState<AssignmentTarget>('all')
  const [action, setAction] = useState<PackageAction>(pkg.ready ? 'install' : 'uninstall')
  const [ou, setOu] = useState('')
  const [group, setGroup] = useState<AdGroup | null>(null)
  const [computers, setComputers] = useState<string[]>([])
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups'), enabled: target === 'computerGroup' || target === 'userGroup' })
  const pcs = useQuery({ queryKey: ['computers'], queryFn: () => api.get<AdComputer[]>('/api/directory/computers'), enabled: target === 'computers' })
  const save = useMutation({
    mutationFn: () => {
      const value = target === 'ou' ? ou : target === 'computers' ? computers.join(',') : target === 'all' ? null : group?.distinguishedName
      const label = target === 'ou' ? ouPath(ou) : target === 'computers' ? computers.join(', ') : target === 'all' ? null : group?.name
      return api.post('/api/software/assignments', { packageId: pkg.id, target, value, label, action })
    },
    onSuccess: () => { notify(t('sc.assign.done')); onClose() }, onError: e => notify(e.message, 'error'),
  })
  const ok = target === 'all' || (target === 'ou' && ou) || (target === 'computers' && computers.length > 0) || ((target === 'computerGroup' || target === 'userGroup') && group)
  return (
    <Dialog open fullWidth maxWidth="sm" onClose={onClose}>
      <DialogTitle>{t('sc.assign.title', { name: `${pkg.name} ${pkg.version}` })}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <ToggleButtonGroup exclusive size="small" value={action} onChange={(_, v) => v && setAction(v)}>
          <ToggleButton value="install" disabled={!pkg.ready}>{t('sc.assign.install')}</ToggleButton>
          <ToggleButton value="uninstall" color="error">{t('sc.assign.uninstall')}</ToggleButton>
        </ToggleButtonGroup>
        {action === 'uninstall' && <Alert severity="warning">{t('sc.assign.uninstallHelp')}</Alert>}
        <TextField select label={t('sc.assign.target')} value={target} onChange={e => setTarget(e.target.value as AssignmentTarget)}>
          {(['all', 'ou', 'computerGroup', 'userGroup', 'computers'] as const).map(k => <MenuItem key={k} value={k}>{t(`sc.target.${k}`)}</MenuItem>)}
        </TextField>
        <Alert severity="info">{t(`sc.assign.help.${target}`)}</Alert>
        {target === 'ou' && <OuSelect label={t('sc.target.ou')} value={ou} onChange={setOu} emptyLabel={t('sc.rollout.pickOu')} />}
        {(target === 'computerGroup' || target === 'userGroup') && (
          <Autocomplete options={groups.data ?? []} loading={groups.isLoading} value={group} onChange={(_, v) => setGroup(v)}
            getOptionLabel={g => g.name} isOptionEqualToValue={(a, b) => a.distinguishedName === b.distinguishedName}
            renderInput={p => <TextField {...p} label={t(`sc.target.${target}`)} />} />
        )}
        {target === 'computers' && (
          <Autocomplete multiple freeSolo options={(pcs.data ?? []).map(c => c.name)} value={computers} onChange={(_, v) => setComputers(v)}
            renderInput={p => <TextField {...p} label={t('sc.target.computers')} helperText={t('sc.assign.computersHelp')} />} />
        )}
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!ok || save.isPending} onClick={() => save.mutate()}>{t('sc.pkg.assign')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function StatusDialog({ pkg, onClose }: { pkg: SoftwarePackage; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const st = useQuery({ queryKey: ['sc-status', pkg.id], queryFn: () => api.get<DeviceSoftwareStatus[]>(`/api/software/status?packageId=${pkg.id}`), refetchInterval: 15000 })
  const color = (s: string) => s === 'installed' || s === 'removed' ? 'success' : s === 'failed' ? 'error' : s === 'waiting' ? 'default' : 'info'
  return (
    <Dialog open fullWidth maxWidth="md" onClose={onClose}>
      <DialogTitle>{t('sc.status.title', { name: `${pkg.name} ${pkg.version}` })}</DialogTitle>
      <DialogContent>
        {st.isError && <QueryError error={st.error} />}
        {!st.data ? <LinearProgress /> : st.data.length === 0 ? <Alert severity="info">{t('sc.status.none')}</Alert> : (
          <TableContainer>
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('sc.status.state')}</TableCell>
                <TableCell>{t('sc.status.message')}</TableCell><TableCell>{t('sc.status.at')}</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {st.data.map(d => (
                  <TableRow key={d.machine}>
                    <TableCell>{d.machine}</TableCell>
                    <TableCell><Chip size="small" color={color(d.state)} label={t(`sc.state.${d.state}`)} /></TableCell>
                    <TableCell><small dir="ltr">{d.exitCode !== undefined && d.exitCode !== null ? `[${d.exitCode}] ` : ''}{d.message}</small></TableCell>
                    <TableCell>{fmtDate(d.at, i18n.language)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

// ---------------- inventory & licences ----------------

function Inventory() {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [q, setQ] = useState('')
  const [machines, setMachines] = useState<{ title: string; list: string[] } | null>(null)
  const inv = useQuery({ queryKey: ['sc-inventory'], queryFn: () => api.get<InventoryRow[]>('/api/software/inventory') })
  const lic = useQuery({ queryKey: ['sc-licences'], queryFn: () => api.get<LicenceRow[]>('/api/software/licences') })
  const [nl, setNl] = useState({ product: '', owned: '', note: '' })
  const add = useMutation({
    mutationFn: () => api.post('/api/software/licences', { product: nl.product, owned: Number(nl.owned), note: nl.note || null }),
    onSuccess: () => { setNl({ product: '', owned: '', note: '' }); void qc.invalidateQueries({ queryKey: ['sc-licences'] }) }, onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({
    mutationFn: (id: string) => api.del(`/api/software/licences/${id}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['sc-licences'] }), onError: e => notify(e.message, 'error'),
  })
  const rows = (inv.data ?? []).filter(r => !q || r.name.toLowerCase().includes(q.toLowerCase()) || (r.publisher ?? '').toLowerCase().includes(q.toLowerCase()))
  return (
    <Stack spacing={2}>
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('sc.lic.title')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('sc.lic.help')}</Typography>
        {lic.data?.map(l => (
          <Stack key={l.licence.id} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography fontWeight={600}>{l.licence.product}</Typography>
            <Chip size="small" color={l.overLimit ? 'error' : 'success'} label={t('sc.lic.usage', { used: l.installed, owned: l.licence.owned })}
              onClick={() => setMachines({ title: l.licence.product, list: l.machines })} />
            {l.overLimit && <Typography variant="caption" color="error">{t('sc.lic.over', { n: l.installed - l.licence.owned })}</Typography>}
            {l.licence.note && <Typography variant="caption" color="text.secondary">{l.licence.note}</Typography>}
            <IconButton size="small" onClick={() => del.mutate(l.licence.id)}><DeleteIcon fontSize="small" /></IconButton>
          </Stack>
        ))}
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <TextField size="small" label={t('sc.lic.product')} value={nl.product} onChange={e => setNl({ ...nl, product: e.target.value })} placeholder="AutoCAD" />
          <TextField size="small" type="number" label={t('sc.lic.owned')} value={nl.owned} onChange={e => setNl({ ...nl, owned: e.target.value })} sx={{ width: 130 }} />
          <TextField size="small" label={t('sc.lic.note')} value={nl.note} onChange={e => setNl({ ...nl, note: e.target.value })} />
          <Button disabled={!nl.product || nl.owned === '' || add.isPending} onClick={() => add.mutate()}>{t('common.add')}</Button>
        </Stack>
      </Stack></CardContent></Card>
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('sc.inv.title', { n: inv.data?.length ?? 0 })}</Typography>
        <Typography variant="body2" color="text.secondary">{t('sc.inv.help')}</Typography>
        <TextField size="small" placeholder={t('common.search')} value={q} onChange={e => setQ(e.target.value)} sx={{ maxWidth: 320 }} />
        {inv.isError && <QueryError error={inv.error} />}
        {!inv.data ? <LinearProgress /> : (
          <TableContainer sx={{ maxHeight: 560 }}>
            <Table size="small" stickyHeader>
              <TableHead><TableRow>
                <TableCell>{t('sc.pkg.name')}</TableCell><TableCell>{t('sc.inv.publisher')}</TableCell>
                <TableCell>{t('sc.inv.computers')}</TableCell><TableCell>{t('sc.inv.versions')}</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {rows.slice(0, 500).map(r => (
                  <TableRow key={r.name} hover sx={{ cursor: 'pointer' }} onClick={() => setMachines({ title: r.name, list: r.machines })}>
                    <TableCell dir="ltr" sx={{ textAlign: 'start' }}>{r.name}</TableCell><TableCell>{r.publisher ?? '—'}</TableCell>
                    <TableCell>{r.computers}</TableCell><TableCell><small dir="ltr">{r.versions.slice(0, 4).join(', ')}{r.versions.length > 4 ? '…' : ''}</small></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </Stack></CardContent></Card>
      <Dialog open={!!machines} onClose={() => setMachines(null)} fullWidth maxWidth="xs">
        <DialogTitle>{machines?.title}</DialogTitle>
        <DialogContent>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{machines?.list.map(m => <Chip key={m} size="small" label={m} />)}</Stack>
        </DialogContent>
        <DialogActions><Button onClick={() => setMachines(null)}>{t('common.close')}</Button></DialogActions>
      </Dialog>
    </Stack>
  )
}

// ---------------- folder redirection ----------------

function UserFolders() {
  const { t } = useTranslation()
  const notify = useNotify()
  const [path, setPath] = useState('C:\\Shares\\UserFolders')
  const [share, setShare] = useState('UserFolders$')
  const [result, setResult] = useState<UserFoldersResult | null>(null)
  const prepare = useMutation({
    mutationFn: () => api.post<UserFoldersResult>('/api/software/user-folders', { path, shareName: share }),
    onSuccess: r => { setResult(r); notify(t('sc.uf.ready')) }, onError: e => notify(e.message, 'error'),
  })
  const unc = result?.unc ?? `\\\\SERVER\\${share}`
  const steps = t('sc.uf.steps', { returnObjects: true, unc }) as string[]
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sc.uf.help')}</Alert>
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('sc.uf.step1')}</Typography>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1}>
          <TextField size="small" fullWidth label={t('sc.uf.path')} value={path} onChange={e => setPath(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField size="small" sx={{ minWidth: 200 }} label={t('sc.uf.share')} value={share} onChange={e => setShare(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <Button variant="contained" disabled={prepare.isPending || !path || !share} onClick={() => prepare.mutate()} sx={{ whiteSpace: 'nowrap' }}>{t('sc.uf.prepare')}</Button>
        </Stack>
        <Typography variant="caption" color="text.secondary">{t('sc.uf.aclNote')}</Typography>
        {result && <><Typography variant="body2">{t('sc.uf.unc')}</Typography><CopyField value={result.unc} /></>}
      </Stack></CardContent></Card>
      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('sc.uf.step2')}</Typography>
        <Box component="ol" sx={{ m: 0, ps: 3, '& li': { mb: 0.75 } }}>
          {steps.map((s, i) => (
            <li key={i}><Typography variant="body2">
              {s.split(unc).flatMap((part, j) => j === 0 ? [part] : [<bdi key={j} dir="ltr"><b>{unc}</b></bdi>, part])}
            </Typography></li>
          ))}
        </Box>
        <Alert severity="warning">{t('sc.uf.ouWarning')}</Alert>
        <Alert severity="info">{t('sc.uf.branchNote')}</Alert>
      </Stack></CardContent></Card>
    </Stack>
  )
}
