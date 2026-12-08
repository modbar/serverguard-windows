import { useMemo, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  Divider, FormControlLabel, Grid, IconButton, InputAdornment, LinearProgress, MenuItem, Stack, Switch, Tab, Table,
  TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import KeyIcon from '@mui/icons-material/VpnKey'
import AddIcon from '@mui/icons-material/AddCircleOutline'
import PlayIcon from '@mui/icons-material/PlayArrow'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import VerifiedIcon from '@mui/icons-material/VerifiedUser'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import RestoreIcon from '@mui/icons-material/SettingsBackupRestore'
import PrintIcon from '@mui/icons-material/Print'
import SearchIcon from '@mui/icons-material/Search'
import ArticleIcon from '@mui/icons-material/Article'
import {
  api, formatBytes, type ArchiveInfo, type ArchiveManifest, type BackupCapabilities, type BackupJob, type BackupRun,
  type CloudTarget, type JobView, type Operation, type RunStatus, type VaultStatus,
} from '../api'
import { ConfirmDialog, CopyField, fmtDate, useNotify } from '../components/common'
import { LogBox, OperationDialog } from '../components/OperationDialog'

const statusColor = (s: RunStatus) => (s === 'succeeded' ? 'success' : s === 'warning' ? 'warning' : s === 'failed' ? 'error' : 'primary')

export function Backup() {
  const { t } = useTranslation()
  const vault = useQuery({ queryKey: ['vault'], queryFn: () => api.get<VaultStatus>('/api/backup/vault') })
  const [tab, setTab] = useState(0)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.backup')}</Typography>
      {vault.isError && <Alert severity="error">{vault.error.message}</Alert>}
      {vault.data && <VaultCard status={vault.data} />}
      {vault.data?.initialized && (
        <>
          <CurrentRun />
          <Tabs value={tab} onChange={(_, v) => setTab(v)}>
            <Tab label={t('backup.tabJobs')} />
            <Tab label={t('backup.tabHistory')} />
            <Tab label={t('backup.tabArchives')} />
          </Tabs>
          {tab === 0 && <Jobs />}
          {tab === 1 && <History />}
          {tab === 2 && <Archives />}
        </>
      )}
    </Stack>
  )
}

// ---------------- Vault / Recovery Key ----------------

function VaultCard({ status }: { status: VaultStatus }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [key, setKey] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [check, setCheck] = useState('')
  const [confirmCreate, setConfirmCreate] = useState(false)

  const create = useMutation({
    mutationFn: () => api.post<{ recoveryKey: string }>('/api/backup/vault/init'),
    onSuccess: r => { setConfirmCreate(false); setKey(r.recoveryKey) },
    onError: e => { setConfirmCreate(false); notify(e.message, 'error') },
  })
  const verify = useMutation({
    mutationFn: (k: string) => api.post<{ valid: boolean }>('/api/backup/vault/check', { recoveryKey: k }),
    onSuccess: r => notify(r.valid ? t('backup.keyValid') : t('backup.keyInvalid'), r.valid ? 'success' : 'error'),
    onError: e => notify(e.message, 'error'),
  })

  const print = () => {
    const w = window.open('', '_blank', 'width=700,height=500')
    if (!w || !key) return
    const doc = w.document
    doc.title = 'ServerGuard Recovery Key'
    const h = doc.createElement('h2'); h.textContent = 'ServerGuard — Backup Recovery Key'
    const p = doc.createElement('p'); p.textContent = `${t('backup.printNote')} ${new Date().toLocaleString()}`
    const k = doc.createElement('pre'); k.textContent = key
    k.style.cssText = 'font-size:20px;border:2px solid #000;padding:16px;white-space:pre-wrap;word-break:break-all'
    doc.body.append(h, p, k)
    w.print()
  }

  if (!status.initialized || key) {
    return (
      <Card sx={{ borderColor: 'warning.main' }}>
        <CardContent>
          <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
            <KeyIcon color="warning" /><Typography variant="subtitle1" fontWeight={600}>{t('backup.vaultTitle')}</Typography>
          </Stack>
          {!key ? (
            <>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('backup.vaultExplain')}</Typography>
              <Stack direction="row" spacing={1}>
                <Button variant="contained" startIcon={<KeyIcon />} onClick={() => setConfirmCreate(true)}>{t('backup.createKey')}</Button>
                <Button component={RouterLink} to="/recovery">{t('backup.restoreExistingKey')}</Button>
              </Stack>
              <ConfirmDialog open={confirmCreate} busy={create.isPending} title={t('backup.createKey')} text={t('backup.createKeyConfirm')}
                onConfirm={() => create.mutate()} onClose={() => setConfirmCreate(false)} />
            </>
          ) : (
            <Stack spacing={2}>
              <Alert severity="error">{t('backup.recoveryWarning')}</Alert>
              <CopyField value={key} />
              <Stack direction="row" spacing={1} flexWrap="wrap">
                <Button variant="outlined" startIcon={<PrintIcon />} onClick={print}>{t('backup.print')}</Button>
              </Stack>
              <FormControlLabel control={<Checkbox checked={saved} onChange={e => setSaved(e.target.checked)} />} label={t('backup.savedIt')} />
              <Button variant="contained" disabled={!saved} onClick={() => { setKey(null); void qc.invalidateQueries({ queryKey: ['vault'] }) }}>
                {t('common.done')}
              </Button>
            </Stack>
          )}
        </CardContent>
      </Card>
    )
  }

  return (
    <Card>
      <CardContent>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }} justifyContent="space-between">
          <Stack direction="row" spacing={1} alignItems="center">
            <KeyIcon color="success" />
            <Box>
              <Typography fontWeight={600}>{t('backup.vaultReady')}</Typography>
              <Typography variant="caption" color="text.secondary" sx={{ direction: 'ltr', display: 'block' }}>
                {t('backup.fingerprint')}: {status.fingerprint} · {fmtDate(status.createdUtc, i18n.language)}
              </Typography>
            </Box>
          </Stack>
          <Stack direction="row" spacing={1}>
            <TextField size="small" placeholder={t('backup.checkKeyPlaceholder')} value={check} onChange={e => setCheck(e.target.value)}
              slotProps={{ htmlInput: { dir: 'ltr' } }} sx={{ minWidth: 280 }} />
            <Button variant="outlined" disabled={!check || verify.isPending} onClick={() => verify.mutate(check)}>{t('backup.checkKey')}</Button>
          </Stack>
        </Stack>
      </CardContent>
    </Card>
  )
}

// ---------------- Running backup ----------------

function CurrentRun() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const current = useQuery({
    queryKey: ['backup-current'],
    queryFn: () => api.get<BackupRun | null>('/api/backup/current'),
    refetchInterval: q => {
      const running = q.state.data?.status === 'running'
      if (!running) {
        void qc.invalidateQueries({ queryKey: ['backup-jobs'] })
        void qc.invalidateQueries({ queryKey: ['backup-runs'] })
      }
      return running ? 2000 : 15000
    },
  })
  const r = current.data
  if (!r || r.status !== 'running') return null
  return (
    <Card sx={{ borderColor: 'primary.main' }}>
      <CardContent>
        <Typography fontWeight={600} gutterBottom>{t('backup.running', { name: r.jobName })}</Typography>
        <LinearProgress sx={{ mb: 1 }} />
        <LogBox lines={r.log} height={200} />
      </CardContent>
    </Card>
  )
}

// ---------------- Jobs ----------------

const newJob = (): BackupJob => ({
  name: '', enabled: true, includeConfig: true, includeAdExport: true, includeGpo: true, includeSystemState: false,
  systemStateVolume: null, folders: [], useVss: true, destinations: [],
  cloudTargets: [],
  schedule: { kind: 'daily', time: '02:00', days: [0, 1, 2, 3, 4, 5, 6], intervalHours: 6 },
  retention: { keepLast: 7, keepWeekly: 4, keepMonthly: 6 }, verifyAfterBackup: true,
})

function Jobs() {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const jobs = useQuery({ queryKey: ['backup-jobs'], queryFn: () => api.get<JobView[]>('/api/backup/jobs') })
  const [editing, setEditing] = useState<BackupJob | null>(null)
  const [deleting, setDeleting] = useState<BackupJob | null>(null)

  const run = useMutation({
    mutationFn: (id: string) => api.post<BackupRun>(`/api/backup/jobs/${id}/run`),
    onSuccess: () => { notify(t('backup.started'), 'info'); void qc.invalidateQueries({ queryKey: ['backup-current'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({
    mutationFn: (id: string) => api.del(`/api/backup/jobs/${id}`),
    onSuccess: () => { setDeleting(null); notify(t('backup.jobDeleted')); void qc.invalidateQueries({ queryKey: ['backup-jobs'] }) },
  })

  const sched = (j: BackupJob) => j.schedule.kind === 'manual' ? t('backup.manual')
    : j.schedule.kind === 'hourly' ? t('backup.everyHours', { n: j.schedule.intervalHours })
      : j.schedule.days.length === 7 ? t('backup.dailyAt', { time: j.schedule.time })
        : t('backup.daysAt', { days: j.schedule.days.map(d => t(`backup.day${d}`)).join('، '), time: j.schedule.time })

  return (
    <Stack spacing={2}>
      <Box><Button variant="contained" startIcon={<AddIcon />} onClick={() => setEditing(newJob())}>{t('backup.newJob')}</Button></Box>
      {jobs.isError && <Alert severity="error">{jobs.error.message}</Alert>}
      {jobs.data?.length === 0 && <Alert severity="info">{t('backup.noJobs')}</Alert>}
      <Grid container spacing={2}>
        {jobs.data?.map(({ job, nextRun, lastRun }) => (
          <Grid key={job.id} size={{ xs: 12, lg: 6 }}>
            <Card sx={{ height: '100%', opacity: job.enabled ? 1 : 0.6 }}>
              <CardContent>
                <Stack direction="row" justifyContent="space-between" alignItems="flex-start">
                  <Box>
                    <Typography variant="subtitle1" fontWeight={700}>{job.name}</Typography>
                    <Typography variant="body2" color="text.secondary">{sched(job)}</Typography>
                  </Box>
                  <Stack direction="row">
                    <Tooltip title={t('backup.runNow')}><IconButton color="primary" onClick={() => run.mutate(job.id!)}><PlayIcon /></IconButton></Tooltip>
                    <Tooltip title={t('users.action.edit')}><IconButton onClick={() => setEditing(job)}><EditIcon /></IconButton></Tooltip>
                    <Tooltip title={t('common.delete')}><IconButton onClick={() => setDeleting(job)}><DeleteIcon /></IconButton></Tooltip>
                  </Stack>
                </Stack>
                <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ my: 1 }}>
                  {job.includeConfig && <Chip size="small" label={t('backup.srcConfig')} />}
                  {job.includeAdExport && <Chip size="small" label={t('backup.srcAd')} />}
                  {job.includeGpo && <Chip size="small" label={t('backup.srcGpo')} />}
                  {job.includeSystemState && <Chip size="small" color="secondary" label={t('backup.srcSystemState')} />}
                  {job.folders.map(f => <Chip key={f} size="small" variant="outlined" label={f} sx={{ direction: 'ltr' }} />)}
                </Stack>
                <Typography variant="caption" color="text.secondary" component="div" sx={{ direction: 'ltr', textAlign: 'start' }}>
                  → {job.destinations.join('  |  ')}
                </Typography>
                <Divider sx={{ my: 1 }} />
                <Stack direction="row" justifyContent="space-between" flexWrap="wrap" gap={1}>
                  <Typography variant="body2">
                    {t('backup.lastRun')}: {lastRun
                      ? <><Chip size="small" color={statusColor(lastRun.status)} label={t(`backup.status.${lastRun.status}`)} /> {fmtDate(lastRun.startedUtc, i18n.language)}</>
                      : '—'}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">{t('backup.nextRun')}: {nextRun ? fmtDate(nextRun, i18n.language) : '—'}</Typography>
                </Stack>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
      {editing && <JobEditor job={editing} onClose={() => setEditing(null)} />}
      <ConfirmDialog open={!!deleting} danger busy={del.isPending} title={t('backup.deleteJob')}
        text={t('backup.deleteJobConfirm', { name: deleting?.name })} onConfirm={() => deleting && del.mutate(deleting.id!)} onClose={() => setDeleting(null)} />
    </Stack>
  )
}

function JobEditor({ job, onClose }: { job: BackupJob; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const caps = useQuery({ queryKey: ['backup-caps'], queryFn: () => api.get<BackupCapabilities>('/api/backup/capabilities') })
  const [j, setJ] = useState<BackupJob>(job)
  const [opId, setOpId] = useState<string | null>(null)
  const set = (patch: Partial<BackupJob>) => setJ({ ...j, ...patch })

  const save = useMutation({
    mutationFn: () => j.id ? api.put(`/api/backup/jobs/${j.id}`, j) : api.post('/api/backup/jobs', j),
    onSuccess: () => { notify(t('backup.jobSaved')); void qc.invalidateQueries({ queryKey: ['backup-jobs'] }); onClose() },
  })
  const installWsb = useMutation({
    mutationFn: () => api.post<Operation>('/api/backup/install-wsb'),
    onSuccess: op => setOpId(op.id),
    onError: e => notify(e.message, 'error'),
  })

  const volumes = (caps.data?.volumes ?? []).filter(v => v.name.toUpperCase() !== caps.data?.systemDrive)

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{j.id ? t('backup.editJob') : t('backup.newJob')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {save.isError && <Alert severity="error">{save.error.message}</Alert>}
          <Stack direction="row" spacing={2} alignItems="center">
            <TextField fullWidth required label={t('backup.jobName')} placeholder={t('backup.jobNamePlaceholder')} value={j.name}
              onChange={e => set({ name: e.target.value })} />
            <FormControlLabel control={<Switch checked={j.enabled} onChange={e => set({ enabled: e.target.checked })} />} label={t('backup.enabled')} />
          </Stack>

          <Typography variant="subtitle2">{t('backup.whatToBackup')}</Typography>
          <Grid container>
            {([
              ['includeConfig', 'srcConfig', 'srcConfigHelp', true],
              ['includeAdExport', 'srcAd', 'srcAdHelp', caps.data?.activeDirectoryModule !== false],
              ['includeGpo', 'srcGpo', 'srcGpoHelp', caps.data?.groupPolicyModule !== false],
              ['includeSystemState', 'srcSystemState', 'srcSystemStateHelp', true],
            ] as const).map(([field, label, help, available]) => (
              <Grid key={field} size={{ xs: 12, sm: 6 }}>
                <FormControlLabel
                  control={<Checkbox checked={j[field]} onChange={e => set({ [field]: e.target.checked })} />}
                  label={<Box><Typography variant="body2">{t(`backup.${label}`)}</Typography>
                    <Typography variant="caption" color={available ? 'text.secondary' : 'warning.main'}>
                      {available ? t(`backup.${help}`) : t('backup.notAvailableHere')}
                    </Typography></Box>} />
              </Grid>
            ))}
          </Grid>

          {j.includeSystemState && (
            <Stack spacing={1}>
              {caps.data?.windowsServerBackup === false && (
                <Alert severity="warning" action={
                  <Button color="inherit" disabled={installWsb.isPending} onClick={() => installWsb.mutate()}>{t('backup.installWsb')}</Button>
                }>{t('backup.wsbMissing')}</Alert>
              )}
              <TextField select label={t('backup.systemStateVolume')} value={j.systemStateVolume ?? ''} helperText={t('backup.systemStateVolumeHelp')}
                onChange={e => set({ systemStateVolume: e.target.value })}>
                {volumes.map(v => (
                  <MenuItem key={v.name} value={v.name}>{v.name} {v.label} — {formatBytes(v.freeBytes)} {t('dashboard.free')}</MenuItem>
                ))}
              </TextField>
            </Stack>
          )}

          <PathList label={t('backup.folders')} help={t('backup.foldersHelp')} placeholder="D:\Shares" values={j.folders} onChange={v => set({ folders: v })} />
          {j.folders.length > 0 && (
            <FormControlLabel control={<Checkbox checked={j.useVss} onChange={e => set({ useVss: e.target.checked })} />} label={t('backup.useVss')} />
          )}

          <Divider />
          <PathList label={t('backup.destinations')} help={t('backup.destinationsHelp')} placeholder="E:\ServerGuardBackups  /  \\nas01\backups"
            values={j.destinations} onChange={v => set({ destinations: v })} />

          <CloudTargetsPicker value={j.cloudTargets ?? []} onChange={v => set({ cloudTargets: v })} />

          <Divider />
          <Typography variant="subtitle2">{t('backup.schedule')}</Typography>
          <ToggleButtonGroup exclusive size="small" value={j.schedule.kind}
            onChange={(_, v) => v && set({ schedule: { ...j.schedule, kind: v } })}>
            <ToggleButton value="daily">{t('backup.kindDaily')}</ToggleButton>
            <ToggleButton value="hourly">{t('backup.kindHourly')}</ToggleButton>
            <ToggleButton value="manual">{t('backup.manual')}</ToggleButton>
          </ToggleButtonGroup>
          {j.schedule.kind === 'daily' && (
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }}>
              <TextField type="time" label={t('backup.time')} value={j.schedule.time} sx={{ width: 140 }}
                onChange={e => set({ schedule: { ...j.schedule, time: e.target.value } })} slotProps={{ inputLabel: { shrink: true } }} />
              <ToggleButtonGroup size="small" value={j.schedule.days}
                onChange={(_, v: number[]) => set({ schedule: { ...j.schedule, days: v } })}>
                {[6, 0, 1, 2, 3, 4, 5].map(d => <ToggleButton key={d} value={d}>{t(`backup.day${d}`)}</ToggleButton>)}
              </ToggleButtonGroup>
            </Stack>
          )}
          {j.schedule.kind === 'hourly' && (
            <TextField select label={t('backup.interval')} value={j.schedule.intervalHours} sx={{ width: 200 }}
              onChange={e => set({ schedule: { ...j.schedule, intervalHours: Number(e.target.value) } })}>
              {[1, 2, 3, 4, 6, 8, 12].map(h => <MenuItem key={h} value={h}>{t('backup.everyHours', { n: h })}</MenuItem>)}
            </TextField>
          )}

          <Typography variant="subtitle2">{t('backup.retention')}</Typography>
          <Stack direction="row" spacing={2}>
            {(['keepLast', 'keepWeekly', 'keepMonthly'] as const).map(k => (
              <TextField key={k} type="number" label={t(`backup.${k}`)} value={j.retention[k]} sx={{ width: 150 }}
                onChange={e => set({ retention: { ...j.retention, [k]: Number(e.target.value) } })} />
            ))}
          </Stack>
          <FormControlLabel control={<Checkbox checked={j.verifyAfterBackup} onChange={e => set({ verifyAfterBackup: e.target.checked })} />}
            label={t('backup.verifyAfter')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!j.name || j.destinations.length === 0 || save.isPending} onClick={() => save.mutate()}>
          {t('common.save')}
        </Button>
      </DialogActions>
      <OperationDialog id={opId} title={t('backup.installWsb')} onClose={() => { setOpId(null); void caps.refetch() }} />
    </Dialog>
  )
}

function CloudTargetsPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const { t } = useTranslation()
  const targets = useQuery({ queryKey: ['cloud'], queryFn: () => api.get<CloudTarget[]>('/api/cloud/targets') })
  const list = targets.data ?? []
  if (list.length === 0) return <Typography variant="caption" color="text.secondary">{t('backup.noCloud')}</Typography>
  return (
    <Autocomplete multiple options={list.map(x => x.id!)} value={value} onChange={(_, v) => onChange(v)}
      getOptionLabel={id => { const x = list.find(c => c.id === id); return x ? `${x.name} (${t(`cloud.kind.${x.kind}`)})` : id }}
      renderInput={p => <TextField {...p} label={t('backup.cloudTargets')} helperText={t('backup.cloudTargetsHelp')} />} />
  )
}

function PathList({ label, help, placeholder, values, onChange }: {
  label: string; help: string; placeholder: string; values: string[]; onChange: (v: string[]) => void
}) {
  return (
    <Autocomplete multiple freeSolo options={[] as string[]} value={values} onChange={(_, v) => onChange(v.map(x => x.trim()).filter(Boolean))}
      renderValue={(value, getItemProps) => value.map((option, index) => {
        const { key, ...itemProps } = getItemProps({ index })
        return <Chip key={key} size="small" label={option} sx={{ direction: 'ltr' }} {...itemProps} />
      })}
      renderInput={p => <TextField {...p} label={label} placeholder={placeholder} helperText={help} />} />
  )
}

// ---------------- History ----------------

function History() {
  const { t, i18n } = useTranslation()
  const runs = useQuery({ queryKey: ['backup-runs'], queryFn: () => api.get<BackupRun[]>('/api/backup/runs') })
  const [open, setOpen] = useState<string | null>(null)
  const detail = useQuery({ queryKey: ['backup-run', open], queryFn: () => api.get<BackupRun>(`/api/backup/runs/${open}`), enabled: !!open })

  const duration = (r: BackupRun) => r.finishedUtc
    ? `${Math.max(1, Math.round((new Date(r.finishedUtc).getTime() - new Date(r.startedUtc).getTime()) / 60000))} min` : '…'

  return (
    <Card>
      <TableContainer>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>{t('audit.time')}</TableCell><TableCell>{t('backup.job')}</TableCell><TableCell>{t('users.status')}</TableCell>
              <TableCell>{t('backup.files')}</TableCell><TableCell>{t('backup.size')}</TableCell><TableCell>{t('backup.duration')}</TableCell>
              <TableCell>{t('backup.trigger')}</TableCell><TableCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {runs.data?.map(r => (
              <TableRow key={r.id} hover>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(r.startedUtc, i18n.language)}</TableCell>
                <TableCell>{r.jobName}</TableCell>
                <TableCell>
                  <Chip size="small" color={statusColor(r.status)} label={t(`backup.status.${r.status}`)} />
                  {r.verified && <Tooltip title={t('backup.verified')}><VerifiedIcon color="success" fontSize="small" sx={{ verticalAlign: 'middle', mx: 0.5 }} /></Tooltip>}
                </TableCell>
                <TableCell>{r.fileCount || '—'}</TableCell>
                <TableCell>{r.archiveBytes ? formatBytes(r.archiveBytes) : '—'}</TableCell>
                <TableCell>{duration(r)}</TableCell>
                <TableCell>{r.trigger === 'schedule' ? t('backup.triggerSchedule') : r.actor}</TableCell>
                <TableCell><IconButton size="small" onClick={() => setOpen(r.id)}><ArticleIcon /></IconButton></TableCell>
              </TableRow>
            ))}
            {runs.data?.length === 0 && <TableRow><TableCell colSpan={8} align="center">{t('backup.noRuns')}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </TableContainer>
      <Dialog open={!!open} onClose={() => setOpen(null)} maxWidth="md" fullWidth>
        <DialogTitle>{detail.data?.jobName} — {detail.data && fmtDate(detail.data.startedUtc, i18n.language)}</DialogTitle>
        <DialogContent>
          {detail.data?.error && <Alert severity="error" sx={{ mb: 1 }}>{detail.data.error}</Alert>}
          {detail.data?.archiveName && (
            <Typography variant="body2" sx={{ mb: 1, direction: 'ltr' }}>{detail.data.archiveName} → {detail.data.copiedTo.join(', ')}</Typography>
          )}
          <LogBox lines={detail.data?.log ?? []} height={420} />
        </DialogContent>
        <DialogActions><Button onClick={() => setOpen(null)}>{t('common.close')}</Button></DialogActions>
      </Dialog>
    </Card>
  )
}

// ---------------- Archives (browse / verify / restore) ----------------

function Archives() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const archives = useQuery({ queryKey: ['backup-archives'], queryFn: () => api.get<ArchiveInfo[]>('/api/backup/archives') })
  const [browse, setBrowse] = useState<ArchiveInfo | null>(null)
  const [restore, setRestore] = useState<ArchiveInfo | null>(null)
  const [op, setOp] = useState<{ id: string; title: string } | null>(null)

  const verify = useMutation({
    mutationFn: (a: ArchiveInfo) => api.post<Operation>('/api/backup/archives/verify', { path: a.path }),
    onSuccess: (o, a) => setOp({ id: o.id, title: `${t('backup.verify')}: ${a.fileName}` }),
    onError: e => notify(e.message, 'error'),
  })

  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('backup.archivesHelp')}</Alert>
      {archives.isFetching && <LinearProgress />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('audit.time')}</TableCell><TableCell>{t('backup.job')}</TableCell><TableCell>{t('backup.location')}</TableCell>
                <TableCell>{t('backup.size')}</TableCell><TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {archives.data?.map(a => (
                <TableRow key={a.path} hover>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(a.createdUtc, i18n.language)}</TableCell>
                  <TableCell>
                    {a.jobName}
                    {a.error && <Chip size="small" color="error" label={t('backup.damaged')} sx={{ mx: 0.5 }} />}
                    {!a.error && !a.currentVault && <Chip size="small" color="warning" label={t('backup.otherVault')} sx={{ mx: 0.5 }} />}
                  </TableCell>
                  <TableCell title={a.location} sx={{
                    direction: 'ltr', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                  }}>{a.location}</TableCell>
                  <TableCell>{formatBytes(a.sizeBytes)}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    <Tooltip title={t('backup.browse')}><span><IconButton size="small" disabled={!!a.error} onClick={() => setBrowse(a)}><FolderOpenIcon /></IconButton></span></Tooltip>
                    <Tooltip title={t('backup.verify')}><span><IconButton size="small" disabled={!!a.error || !a.currentVault} onClick={() => verify.mutate(a)}><VerifiedIcon /></IconButton></span></Tooltip>
                    <Tooltip title={t('backup.restore')}><span><IconButton size="small" disabled={!!a.error} onClick={() => setRestore(a)}><RestoreIcon /></IconButton></span></Tooltip>
                  </TableCell>
                </TableRow>
              ))}
              {archives.data?.length === 0 && <TableRow><TableCell colSpan={5} align="center">{t('backup.noArchives')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      {browse && <BrowseDialog archive={browse} onClose={() => setBrowse(null)} />}
      {restore && <RestoreDialog archive={restore} onClose={() => setRestore(null)}
        onStarted={id => { setOp({ id, title: `${t('backup.restore')}: ${restore.fileName}` }); setRestore(null) }} />}
      <OperationDialog id={op?.id ?? null} title={op?.title ?? ''} onClose={() => setOp(null)} />
    </Stack>
  )
}

function useManifest(archive: ArchiveInfo, recoveryKey: string) {
  return useQuery({
    queryKey: ['manifest', archive.path, recoveryKey],
    queryFn: () => api.post<ArchiveManifest>('/api/backup/archives/manifest', { path: archive.path, recoveryKey: recoveryKey || null }),
    enabled: archive.currentVault || recoveryKey.length > 40,
    retry: false,
  })
}

function BrowseDialog({ archive, onClose }: { archive: ArchiveInfo; onClose: () => void }) {
  const { t } = useTranslation()
  const [recoveryKey, setRecoveryKey] = useState('')
  const [search, setSearch] = useState('')
  const manifest = useManifest(archive, recoveryKey)
  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (manifest.data?.entries ?? []).filter(e => !q || e.path.toLowerCase().includes(q)).slice(0, 500)
  }, [manifest.data, search])

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ direction: 'ltr' }}>{archive.fileName}</DialogTitle>
      <DialogContent>
        {!archive.currentVault && <RecoveryKeyField value={recoveryKey} onChange={setRecoveryKey} />}
        {manifest.isError && <Alert severity="error">{manifest.error.message}</Alert>}
        {manifest.data && (
          <Stack spacing={1}>
            <Typography variant="body2">
              {t('backup.manifestSummary', {
                files: manifest.data.entries.length, size: formatBytes(manifest.data.totalBytes), stored: formatBytes(archive.sizeBytes),
              })}
            </Typography>
            {manifest.data.warnings.length > 0 && (
              <Alert severity="warning"><b>{t('backup.warnings')}:</b><LogBox lines={manifest.data.warnings} height={120} /></Alert>
            )}
            <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)}
              slotProps={{ input: { startAdornment: <InputAdornment position="start"><SearchIcon /></InputAdornment> } }} />
            <TableContainer sx={{ maxHeight: 360 }}>
              <Table size="small" stickyHeader>
                <TableBody>
                  {rows.map(e => (
                    <TableRow key={e.path}>
                      <TableCell sx={{ direction: 'ltr', fontFamily: 'Consolas, monospace', fontSize: 12 }}>{e.path}</TableCell>
                      <TableCell sx={{ whiteSpace: 'nowrap' }}>{formatBytes(e.size)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Stack>
        )}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

function RecoveryKeyField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation()
  return (
    <Stack spacing={1} sx={{ mb: 2 }}>
      <Alert severity="warning">{t('backup.otherVaultHelp')}</Alert>
      <TextField fullWidth label={t('backup.recoveryKey')} value={value} onChange={e => onChange(e.target.value.trim())}
        slotProps={{ htmlInput: { dir: 'ltr' } }} />
    </Stack>
  )
}

function RestoreDialog({ archive, onClose, onStarted }: { archive: ArchiveInfo; onClose: () => void; onStarted: (opId: string) => void }) {
  const { t } = useTranslation()
  const [recoveryKey, setRecoveryKey] = useState('')
  const stamp = archive.createdUtc.slice(0, 16).replace(/[-:T]/g, '')
  const [destination, setDestination] = useState(`${archive.location.slice(0, 3)}ServerGuard-Restore\\${stamp}`)
  const [prefix, setPrefix] = useState('')
  const [strip, setStrip] = useState(false)
  const manifest = useManifest(archive, recoveryKey)

  // Offer the top-level groups (config, ad, gpo, files/<folder>, systemstate) as restore choices.
  const groups = useMemo(() => {
    const set = new Set<string>()
    for (const e of manifest.data?.entries ?? []) {
      const parts = e.path.split('/')
      set.add(parts[0] === 'files' && parts.length > 2 ? `files/${parts[1]}/` : `${parts[0]}/`)
    }
    return [...set].sort()
  }, [manifest.data])

  const start = useMutation({
    mutationFn: () => api.post<Operation>('/api/backup/archives/restore',
      { path: archive.path, destination, prefix: prefix || null, recoveryKey: recoveryKey || null, stripPrefix: strip && !!prefix }),
    onSuccess: op => onStarted(op.id),
  })

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('backup.restore')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">{t('backup.restoreHelp')}</Alert>
          {!archive.currentVault && <RecoveryKeyField value={recoveryKey} onChange={setRecoveryKey} />}
          {start.isError && <Alert severity="error">{start.error.message}</Alert>}
          {manifest.isError && <Alert severity="error">{manifest.error.message}</Alert>}
          <TextField select label={t('backup.whatToRestore')} value={prefix} onChange={e => setPrefix(e.target.value)}
            slotProps={{ select: { displayEmpty: true }, inputLabel: { shrink: true } }}>
            <MenuItem value="">{t('backup.everything')}</MenuItem>
            {groups.map(g => <MenuItem key={g} value={g} sx={{ direction: 'ltr' }}>{g}</MenuItem>)}
          </TextField>
          {prefix && <FormControlLabel control={<Checkbox checked={strip} onChange={e => setStrip(e.target.checked)} />} label={t('backup.stripPrefix')} />}
          <TextField label={t('backup.restoreTo')} value={destination} onChange={e => setDestination(e.target.value)}
            helperText={t('backup.restoreToHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" startIcon={<RestoreIcon />} disabled={!destination || start.isPending || (!archive.currentVault && !recoveryKey)}
          onClick={() => start.mutate()}>{t('backup.restore')}</Button>
      </DialogActions>
    </Dialog>
  )
}
