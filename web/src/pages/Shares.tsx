import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, IconButton, LinearProgress, MenuItem, Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/CreateNewFolder'
import SecurityIcon from '@mui/icons-material/Security'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import CloseIcon from '@mui/icons-material/HighlightOff'
import RemoveIcon from '@mui/icons-material/RemoveCircleOutline'
import RefreshIcon from '@mui/icons-material/Refresh'
import ShieldIcon from '@mui/icons-material/Shield'
import type { Me } from '../api'
import {
  api, formatBytes, type AccessLevel, type AdGroup, type FolderAcl, type FsrmStatus, type Operation, type OpenFileInfo,
  type QuotaInfo, type ScreenInfo, type SessionInfo, type ShareInfo,
} from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, useNotify } from '../components/common'
import { OperationDialog } from '../components/OperationDialog'

const q = (name: string) => `?name=${encodeURIComponent(name)}`

export function Shares({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const manage = can(me.roles, 'manageDirectory')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.shares')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab label={t('shares.tabShares')} />
        <Tab label={t('shares.tabConnected')} />
        <Tab label={t('shares.tabFsrm')} />
      </Tabs>
      {tab === 0 && <ShareList manage={manage} />}
      {tab === 1 && <Connected manage={manage} />}
      {tab === 2 && <Fsrm manage={manage} />}
    </Stack>
  )
}

/** Group/account picker: domain groups as suggestions, free text accepted (DOMAIN\name). */
function IdentityInput({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups'), retry: false })
  return (
    <Autocomplete freeSolo fullWidth options={(groups.data ?? []).filter(g => !g.isCritical || g.name.includes('Users')).map(g => g.samAccountName)}
      inputValue={value} onInputChange={(_, v) => onChange(v)}
      renderInput={p => <TextField {...p} size="small" label={label} slotProps={{ htmlInput: { ...p.inputProps, dir: 'ltr' } }} />} />
  )
}

function LevelSelect({ value, onChange }: { value: AccessLevel; onChange: (v: AccessLevel) => void }) {
  const { t } = useTranslation()
  return (
    <TextField select size="small" value={value} onChange={e => onChange(e.target.value as AccessLevel)} sx={{ minWidth: 150 }}>
      <MenuItem value="read">{t('shares.level.read')}</MenuItem>
      <MenuItem value="modify">{t('shares.level.modify')}</MenuItem>
      <MenuItem value="fullControl">{t('shares.level.fullControl')}</MenuItem>
    </TextField>
  )
}

// ---------------- Shares ----------------

function ShareList({ manage }: { manage: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const shares = useQuery({ queryKey: ['shares'], queryFn: () => api.get<ShareInfo[]>('/api/files/shares') })
  const [showSystem, setShowSystem] = useState(false)
  const [creating, setCreating] = useState(false)
  const [perm, setPerm] = useState<ShareInfo | null>(null)
  const [removing, setRemoving] = useState<ShareInfo | null>(null)

  const refresh = () => void qc.invalidateQueries({ queryKey: ['shares'] })
  const update = useMutation({
    mutationFn: ({ s, body }: { s: ShareInfo; body: { accessBased?: boolean; encrypt?: boolean } }) => api.put(`/api/files/share${q(s.name)}`, body),
    onSuccess: () => { notify(t('shares.updated')); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: (s: ShareInfo) => api.del(`/api/files/share${q(s.name)}`),
    onSuccess: () => { setRemoving(null); notify(t('shares.removed')); refresh() },
    onError: e => { setRemoving(null); notify(e.message, 'error') },
  })

  const rows = (shares.data ?? []).filter(s => showSystem || !s.isSystem)
  return (
    <Stack spacing={2}>
      <Stack direction="row" spacing={1} alignItems="center">
        {manage && <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>{t('shares.newShare')}</Button>}
        <FormControlLabel control={<Checkbox checked={showSystem} onChange={e => setShowSystem(e.target.checked)} />} label={t('shares.showSystem')} />
      </Stack>
      {shares.isFetching && <LinearProgress />}
      {shares.isError && <QueryError error={shares.error} />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('shares.name')}</TableCell><TableCell>{t('shares.path')}</TableCell>
                <TableCell>{t('shares.abe')}</TableCell><TableCell>{t('shares.encrypt')}</TableCell>
                <TableCell>{t('shares.users')}</TableCell><TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(s => (
                <TableRow key={s.name} hover>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>{s.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{s.description}</Typography>
                  </TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{s.path}</TableCell>
                  <TableCell>
                    <Switch size="small" checked={s.accessBased} disabled={!manage || s.isSystem}
                      onChange={e => update.mutate({ s, body: { accessBased: e.target.checked } })} />
                  </TableCell>
                  <TableCell>
                    <Switch size="small" checked={s.encrypted} disabled={!manage || s.isSystem}
                      onChange={e => update.mutate({ s, body: { encrypt: e.target.checked } })} />
                  </TableCell>
                  <TableCell>{s.currentUsers}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    {!s.name.endsWith('$') && (
                      <Tooltip title={t('shares.permissions')}><IconButton size="small" onClick={() => setPerm(s)}><SecurityIcon /></IconButton></Tooltip>
                    )}
                    {manage && !s.isSystem && (
                      <Tooltip title={t('shares.remove')}><IconButton size="small" onClick={() => setRemoving(s)}><DeleteIcon /></IconButton></Tooltip>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {shares.data && rows.length === 0 && <TableRow><TableCell colSpan={6} align="center">{t('shares.none')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      {creating && <CreateShareDialog onClose={() => setCreating(false)} />}
      {perm && <PermissionsDialog share={perm} manage={manage} onClose={() => setPerm(null)} />}
      <ConfirmDialog open={!!removing} danger busy={remove.isPending} title={t('shares.remove')}
        text={t('shares.removeConfirm', { name: removing?.name, path: removing?.path })}
        onConfirm={() => removing && remove.mutate(removing)} onClose={() => setRemoving(null)} />
    </Stack>
  )
}

function CreateShareDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [f, setF] = useState({ name: '', path: '', description: '', accessBased: true, encrypt: false })
  const [pathTouched, setPathTouched] = useState(false)
  const [perms, setPerms] = useState<{ identity: string; level: AccessLevel }[]>([{ identity: '', level: 'modify' }])
  const path = pathTouched ? f.path : f.name ? `D:\\Shares\\${f.name}` : ''

  const create = useMutation({
    mutationFn: () => api.post('/api/files/shares', { ...f, path, permissions: perms.filter(p => p.identity.trim()) }),
    onSuccess: () => { notify(t('shares.created', { name: f.name })); void qc.invalidateQueries({ queryKey: ['shares'] }); onClose() },
  })

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('shares.newShare')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {create.isError && <Alert severity="error">{create.error.message}</Alert>}
          <TextField autoFocus required label={t('shares.name')} placeholder="Sales" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} />
          <TextField required label={t('shares.path')} value={path} helperText={t('shares.pathHelp')}
            onChange={e => { setPathTouched(true); setF({ ...f, path: e.target.value }) }} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField label={t('common.description')} value={f.description} onChange={e => setF({ ...f, description: e.target.value })} />
          <Typography variant="subtitle2">{t('shares.whoHasAccess')}</Typography>
          <Typography variant="caption" color="text.secondary">{t('shares.baselineHelp')}</Typography>
          {perms.map((p, i) => (
            <Stack key={i} direction="row" spacing={1} alignItems="center">
              <IdentityInput label={t('shares.group')} value={p.identity}
                onChange={v => setPerms(perms.map((x, j) => (j === i ? { ...x, identity: v } : x)))} />
              <LevelSelect value={p.level} onChange={v => setPerms(perms.map((x, j) => (j === i ? { ...x, level: v } : x)))} />
              <IconButton onClick={() => setPerms(perms.filter((_, j) => j !== i))}><RemoveIcon /></IconButton>
            </Stack>
          ))}
          <Box><Button size="small" onClick={() => setPerms([...perms, { identity: '', level: 'read' }])}>{t('shares.addGroup')}</Button></Box>
          <FormControlLabel control={<Switch checked={f.accessBased} onChange={e => setF({ ...f, accessBased: e.target.checked })} />}
            label={t('shares.abeHelp')} />
          <FormControlLabel control={<Switch checked={f.encrypt} onChange={e => setF({ ...f, encrypt: e.target.checked })} />}
            label={t('shares.encryptHelp')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.name || !path || create.isPending} onClick={() => create.mutate()}>{t('common.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function PermissionsDialog({ share, manage, onClose }: { share: ShareInfo; manage: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const key = ['share-acl', share.name]
  const acl = useQuery({ queryKey: key, queryFn: () => api.get<FolderAcl>(`/api/files/share/permissions${q(share.name)}`) })
  const [identity, setIdentity] = useState('')
  const [level, setLevel] = useState<AccessLevel>('modify')
  const grant = useMutation({
    mutationFn: () => api.post(`/api/files/share/permissions${q(share.name)}`, { identity, level }),
    onSuccess: () => { notify(t('shares.granted')); setIdentity(''); void qc.invalidateQueries({ queryKey: key }) },
    onError: e => notify(e.message, 'error'),
  })
  const revoke = useMutation({
    mutationFn: (sid: string) => api.post(`/api/files/share/permissions/revoke${q(share.name)}`, { identity: sid }),
    onSuccess: () => { notify(t('shares.revoked')); void qc.invalidateQueries({ queryKey: key }) },
    onError: e => notify(e.message, 'error'),
  })
  const protectedSids = ['S-1-5-18', 'S-1-5-32-544']

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{t('shares.permissions')}: {share.name}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ direction: 'ltr', textAlign: 'start', mb: 1 }}>{share.path}</Typography>
        {acl.isError && <QueryError error={acl.error} />}
        {acl.data && !acl.data.inheritanceEnabled && <Chip size="small" color="success" variant="outlined" label={t('shares.inheritanceOff')} sx={{ mb: 1 }} />}
        {acl.data?.inheritanceEnabled && <Alert severity="info" sx={{ mb: 1 }}>{t('shares.inheritanceOn')}</Alert>}
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>{t('shares.group')}</TableCell><TableCell>{t('shares.access')}</TableCell>
              <TableCell>{t('shares.appliesTo')}</TableCell><TableCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {acl.data?.entries.map((e, i) => (
              <TableRow key={i}>
                <TableCell sx={{ direction: 'ltr' }}>{e.identity}{e.type === 'Deny' && <Chip size="small" color="error" label="Deny" sx={{ mx: 1 }} />}</TableCell>
                <TableCell>{t(`shares.rights.${e.rights}`, { defaultValue: e.rights })}</TableCell>
                <TableCell><Typography variant="caption">{e.inherited ? t('shares.inherited') : t(`shares.applies.${e.appliesTo}`, { defaultValue: e.appliesTo })}</Typography></TableCell>
                <TableCell align="right">
                  {manage && !e.inherited && !protectedSids.includes(e.sid) && e.sid !== 'S-1-3-0' && (
                    <Tooltip title={t('shares.revoke')}><IconButton size="small" onClick={() => revoke.mutate(e.sid)}><RemoveIcon /></IconButton></Tooltip>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {manage && (
          <Stack direction="row" spacing={1} sx={{ mt: 2 }} alignItems="center">
            <IdentityInput label={t('shares.group')} value={identity} onChange={setIdentity} />
            <LevelSelect value={level} onChange={setLevel} />
            <Button variant="contained" disabled={!identity || grant.isPending} onClick={() => grant.mutate()}>{t('shares.grant')}</Button>
          </Stack>
        )}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

// ---------------- Who is connected ----------------

function Connected({ manage }: { manage: boolean }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const sessions = useQuery({ queryKey: ['smb-sessions'], queryFn: () => api.get<SessionInfo[]>('/api/files/sessions'), refetchInterval: 30_000 })
  const files = useQuery({ queryKey: ['smb-files'], queryFn: () => api.get<OpenFileInfo[]>('/api/files/open-files'), refetchInterval: 30_000 })
  const [closing, setClosing] = useState<{ kind: 'file' | 'session'; id: string; label: string } | null>(null)
  const close = useMutation({
    mutationFn: (c: { kind: 'file' | 'session'; id: string }) =>
      api.post(`/api/files/${c.kind === 'file' ? 'open-files' : 'sessions'}/close?id=${encodeURIComponent(c.id)}`),
    onSuccess: () => { setClosing(null); notify(t('shares.closed')); void sessions.refetch(); void files.refetch() },
    onError: e => { setClosing(null); notify(e.message, 'error') },
  })
  const dur = (s: number) => s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : `${Math.floor(s / 60)}m`

  return (
    <Stack spacing={2}>
      <Box><Button startIcon={<RefreshIcon />} onClick={() => { void sessions.refetch(); void files.refetch() }}>{t('common.refresh')}</Button></Box>
      {sessions.isError && <QueryError error={sessions.error} />}
      <Card>
        <CardContent sx={{ pb: 0 }}><Typography fontWeight={600}>{t('shares.sessions')} ({sessions.data?.length ?? 0})</Typography></CardContent>
        <TableContainer>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('audit.actor')}</TableCell><TableCell>{t('shares.computer')}</TableCell>
              <TableCell>{t('shares.openFiles')}</TableCell><TableCell>{t('backup.duration')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {sessions.data?.map(s => (
                <TableRow key={s.sessionId} hover>
                  <TableCell sx={{ direction: 'ltr' }}>{s.user}</TableCell><TableCell sx={{ direction: 'ltr' }}>{s.computer}</TableCell>
                  <TableCell>{s.openFiles}</TableCell><TableCell>{dur(s.seconds)}</TableCell>
                  <TableCell align="right">{manage && (
                    <Tooltip title={t('shares.disconnect')}><IconButton size="small"
                      onClick={() => setClosing({ kind: 'session', id: s.sessionId, label: `${s.user} @ ${s.computer}` })}><CloseIcon /></IconButton></Tooltip>
                  )}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      <Card>
        <CardContent sx={{ pb: 0 }}><Typography fontWeight={600}>{t('shares.openFiles')} ({files.data?.length ?? 0})</Typography></CardContent>
        <TableContainer sx={{ maxHeight: 420 }}>
          <Table size="small" stickyHeader>
            <TableHead><TableRow>
              <TableCell>{t('shares.file')}</TableCell><TableCell>{t('audit.actor')}</TableCell><TableCell>{t('shares.computer')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {files.data?.map(f => (
                <TableRow key={f.fileId} hover>
                  <TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{f.path}</TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{f.user}</TableCell><TableCell sx={{ direction: 'ltr' }}>{f.computer}</TableCell>
                  <TableCell align="right">{manage && (
                    <Tooltip title={t('shares.closeFile')}><IconButton size="small"
                      onClick={() => setClosing({ kind: 'file', id: f.fileId, label: f.path })}><CloseIcon /></IconButton></Tooltip>
                  )}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      <ConfirmDialog open={!!closing} danger busy={close.isPending} title={closing?.kind === 'file' ? t('shares.closeFile') : t('shares.disconnect')}
        text={t('shares.closeConfirm', { what: closing?.label })} onConfirm={() => closing && close.mutate(closing)} onClose={() => setClosing(null)} />
    </Stack>
  )
}

// ---------------- FSRM ----------------

function Fsrm({ manage }: { manage: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const status = useQuery({ queryKey: ['fsrm'], queryFn: () => api.get<FsrmStatus>('/api/files/fsrm') })
  const ready = status.data?.installed === true || status.data?.moduleAvailable === true
  const quotas = useQuery({ queryKey: ['quotas'], queryFn: () => api.get<QuotaInfo[]>('/api/files/quotas'), enabled: ready })
  const screens = useQuery({ queryKey: ['screens'], queryFn: () => api.get<ScreenInfo[]>('/api/files/screens'), enabled: ready })
  const [opId, setOpId] = useState<string | null>(null)
  const [quota, setQuota] = useState({ path: '', gb: 10, softLimit: false })
  const [screen, setScreen] = useState({ path: '', blockRansomware: true, blockExecutables: false })

  const install = useMutation({
    mutationFn: () => api.post<Operation>('/api/files/fsrm/install'),
    onSuccess: op => setOpId(op.id),
    onError: e => notify(e.message, 'error'),
  })
  const addQuota = useMutation({
    mutationFn: () => api.post('/api/files/quotas', { path: quota.path, limitBytes: Math.round(quota.gb * 1024 ** 3), softLimit: quota.softLimit }),
    onSuccess: () => { notify(t('shares.quotaSaved')); void qc.invalidateQueries({ queryKey: ['quotas'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const delQuota = useMutation({
    mutationFn: (path: string) => api.del(`/api/files/quotas?path=${encodeURIComponent(path)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['quotas'] }),
    onError: e => notify(e.message, 'error'),
  })
  const addScreen = useMutation({
    mutationFn: () => api.post('/api/files/screens', screen),
    onSuccess: () => { notify(t('shares.screenSaved')); void qc.invalidateQueries({ queryKey: ['screens'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const delScreen = useMutation({
    mutationFn: (path: string) => api.del(`/api/files/screens?path=${encodeURIComponent(path)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['screens'] }),
    onError: e => notify(e.message, 'error'),
  })

  if (status.isError) return <QueryError error={status.error} />
  if (!status.data) return <LinearProgress />
  if (!ready) {
    return (
      <Alert severity="warning" action={manage &&
        <Button color="inherit" disabled={install.isPending} onClick={() => install.mutate()}>{t('shares.installFsrm')}</Button>}>
        {t('shares.fsrmMissing')}
        <OperationDialog id={opId} title={t('shares.installFsrm')} onClose={() => { setOpId(null); void status.refetch() }} />
      </Alert>
    )
  }

  return (
    <Stack spacing={2}>
      <Card>
        <CardContent>
          <Stack direction="row" spacing={1} alignItems="center"><ShieldIcon color="error" /><Typography fontWeight={600}>{t('shares.screensTitle')}</Typography></Stack>
          <Typography variant="body2" color="text.secondary" sx={{ my: 1 }}>{t('shares.screensHelp')}</Typography>
          {manage && (
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }} sx={{ mb: 2 }}>
              <TextField size="small" label={t('shares.path')} placeholder="D:\Shares" value={screen.path} sx={{ minWidth: 260 }}
                onChange={e => setScreen({ ...screen, path: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <FormControlLabel control={<Checkbox checked={screen.blockRansomware} onChange={e => setScreen({ ...screen, blockRansomware: e.target.checked })} />}
                label={t('shares.blockRansomware')} />
              <FormControlLabel control={<Checkbox checked={screen.blockExecutables} onChange={e => setScreen({ ...screen, blockExecutables: e.target.checked })} />}
                label={t('shares.blockExecutables')} />
              <Button variant="contained" disabled={!screen.path || addScreen.isPending} onClick={() => addScreen.mutate()}>{t('common.add')}</Button>
            </Stack>
          )}
          <Table size="small">
            <TableBody>
              {screens.data?.map(s => (
                <TableRow key={s.path}>
                  <TableCell sx={{ direction: 'ltr' }}>{s.path}</TableCell>
                  <TableCell>{s.groups.map(g => <Chip key={g} size="small" label={g} sx={{ m: 0.25 }} />)}</TableCell>
                  <TableCell>{s.active ? t('shares.blocking') : t('shares.monitorOnly')}</TableCell>
                  <TableCell align="right">{manage && <IconButton size="small" onClick={() => delScreen.mutate(s.path)}><DeleteIcon /></IconButton>}</TableCell>
                </TableRow>
              ))}
              {screens.data?.length === 0 && <TableRow><TableCell colSpan={4}>{t('shares.noScreens')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <Typography fontWeight={600}>{t('shares.quotasTitle')}</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ my: 1 }}>{t('shares.quotasHelp')}</Typography>
          {manage && (
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }} sx={{ mb: 2 }}>
              <TextField size="small" label={t('shares.path')} placeholder="D:\Shares\Sales" value={quota.path} sx={{ minWidth: 260 }}
                onChange={e => setQuota({ ...quota, path: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <TextField size="small" type="number" label="GB" value={quota.gb} sx={{ width: 110 }}
                onChange={e => setQuota({ ...quota, gb: Number(e.target.value) })} />
              <FormControlLabel control={<Checkbox checked={quota.softLimit} onChange={e => setQuota({ ...quota, softLimit: e.target.checked })} />}
                label={t('shares.softLimit')} />
              <Button variant="contained" disabled={!quota.path || quota.gb <= 0 || addQuota.isPending} onClick={() => addQuota.mutate()}>{t('common.save')}</Button>
            </Stack>
          )}
          <Table size="small">
            <TableBody>
              {quotas.data?.map(x => {
                const pct = x.limitBytes ? Math.min(100, (x.usageBytes / x.limitBytes) * 100) : 0
                return (
                  <TableRow key={x.path}>
                    <TableCell sx={{ direction: 'ltr' }}>{x.path}</TableCell>
                    <TableCell sx={{ minWidth: 220 }}>
                      <LinearProgress variant="determinate" value={pct} color={pct > 90 ? 'error' : pct > 75 ? 'warning' : 'primary'} sx={{ height: 8, borderRadius: 4 }} />
                      <Typography variant="caption">{formatBytes(x.usageBytes)} / {formatBytes(x.limitBytes)} {x.softLimit && `(${t('shares.softLimit')})`}</Typography>
                    </TableCell>
                    <TableCell align="right">{manage && <IconButton size="small" onClick={() => delQuota.mutate(x.path)}><DeleteIcon /></IconButton>}</TableCell>
                  </TableRow>
                )
              })}
              {quotas.data?.length === 0 && <TableRow><TableCell colSpan={3}>{t('shares.noQuotas')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </Stack>
  )
}
