import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, MenuItem, Stack,
  Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import RestartAltIcon from '@mui/icons-material/RestartAlt'
import InstallDesktopIcon from '@mui/icons-material/InstallDesktop'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import { api, type AgentSummary, type Branch, type PackageSummary, type ResetJob, type ResetJobState, type ResetKitSettings, type SystemInfo, type WindowsImageView } from '../../api'
import { QueryError, fmtDate, useNotify } from '../../components/common'
import { atLeast, dataDrive, inSubnet } from './helpers'
import { ImageJoinDialog } from './ImageJoinDialog'
import { WindowsImageCard } from './WindowsImage'
import { RestoreAfterCheckbox } from '../backup/DeviceBackup'
import { useDeviceBackups } from '../backup/backupData'

const MIN_AGENT = '1.25.0'
const MIN_IMAGE_AGENT = '1.27.0'
const OPEN: ReadonlySet<ResetJobState> = new Set(['requested', 'checking', 'copying-files', 'preparing-disk', 'downloading-image', 'staging-kit', 'installing',
  'resetting', 'agent-back', 'joining'])
const BEFORE_RESET: ReadonlySet<ResetJobState> = new Set(['requested', 'checking', 'copying-files', 'preparing-disk', 'downloading-image', 'staging-kit'])

function stateColor(s: ResetJobState) {
  return s === 'completed' ? 'success' : s === 'failed' ? 'error' : s === 'cancelled' ? 'default' : 'warning'
}

/** Device page: the "Reset and join" button (SuperAdmin) and the status of the job while it runs. */
export function ResetJoinPanel({ s, disks, canReset, isServer }: { s: AgentSummary; disks: { name: string }[]; canReset: boolean; isServer: boolean }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const jobs = useQuery({
    queryKey: ['reset-jobs', s.id], queryFn: () => api.get<ResetJob[]>(`/api/reset-jobs?agentId=${s.id}`),
    refetchInterval: q => (q.state.data?.some(j => OPEN.has(j.state)) ? 10_000 : 60_000),
  })
  const [open, setOpen] = useState(false)
  const [imageOpen, setImageOpen] = useState(false)
  const image = useQuery({ queryKey: ['windows-image'], queryFn: () => api.get<WindowsImageView>('/api/join/reset-kit/image'), enabled: canReset && !isServer })
  const job = jobs.data?.[0]
  const showJob = job && (OPEN.has(job.state) || (job.doneUtc && Date.now() - new Date(job.doneUtc).getTime() < 7 * 86_400_000))
  const refresh = () => void qc.invalidateQueries({ queryKey: ['reset-jobs', s.id] })
  const cancel = useMutation({ mutationFn: (id: string) => api.post(`/api/reset-jobs/${id}/cancel`), onSuccess: refresh, onError: e => notify(e.message, 'error') })
  const retry = useMutation({
    mutationFn: () => api.post(`/api/agents/${s.id}/retry-join`),
    onSuccess: () => { notify(t('resetJoin.retried')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  if (isServer) return null
  const capable = atLeast(s.agentVersion, MIN_AGENT)
  const imageCapable = atLeast(s.agentVersion, MIN_IMAGE_AGENT)
  const imageReady = !!image.data?.edition && (image.data.files ?? []).length > 0
  // A reset refused at the check (Home edition, Windows RE off or broken): a fresh Windows from the server is the way out.
  const resetRefused = job?.state === 'failed' && (job.mode ?? 'reset') === 'reset' && job.steps.some(st => st.state === 'checking' && !st.ok)

  return (
    <Stack spacing={1}>
      {showJob && job && (
        <Card variant="outlined">
          <CardContent>
            <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1, flexWrap: 'wrap' }}>
              <Typography fontWeight={600}>{job.mode === 'image' ? t('image.status') : t('resetJoin.status')}</Typography>
              <Chip size="small" color={stateColor(job.state)} label={t(`resetJoin.state.${job.state}`)} />
              <Typography variant="caption" color="text.secondary" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>
                {t('resetJoin.to', { old: job.oldName, name: job.newName })}
              </Typography>
              <Box flexGrow={1} />
              {canReset && BEFORE_RESET.has(job.state) && <Button size="small" onClick={() => cancel.mutate(job.id)} disabled={cancel.isPending}>{t('resetJoin.cancel')}</Button>}
              {canReset && (job.state === 'agent-back' || job.state === 'joining') && job.newAgentId === s.id &&
                <Button size="small" variant="outlined" onClick={() => retry.mutate()} disabled={retry.isPending}>{t('resetJoin.retry')}</Button>}
            </Stack>
            {job.steps.map((st, i) => (
              <Typography key={i} variant="body2" color={st.ok ? 'text.primary' : 'error'}>
                {fmtDate(st.at, i18n.language)} · {t(`resetJoin.state.${st.state}`, { defaultValue: st.state })}
                {st.detail && <> — <Box component="span" dir="auto" sx={{ unicodeBidi: 'isolate' }}>{st.detail}</Box></>}
              </Typography>
            ))}
          </CardContent>
        </Card>
      )}
      {canReset && !(job && OPEN.has(job.state)) && (
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
          <Button size="small" variant="outlined" color="error" startIcon={<RestartAltIcon />} disabled={!capable} onClick={() => setOpen(true)}>
            {t('resetJoin.button')}
          </Button>
          <Typography variant="caption" color="text.secondary">{capable ? t('resetJoin.hint') : t('resetJoin.needAgent', { v: MIN_AGENT })}</Typography>
        </Box>
      )}
      {canReset && !(job && OPEN.has(job.state)) && (
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
          <Button size="small" variant="outlined" color="error" startIcon={<InstallDesktopIcon />} disabled={!imageCapable || !imageReady} onClick={() => setImageOpen(true)}>
            {t('image.button')}
          </Button>
          <Typography variant="caption" color="text.secondary">
            {!imageCapable ? t('resetJoin.needAgent', { v: MIN_IMAGE_AGENT }) : !imageReady ? t('image.noImage') : t('image.hint')}
          </Typography>
        </Box>
      )}
      {canReset && resetRefused && imageReady && <Alert severity="info">{t('image.tryInstead')}</Alert>}
      {imageOpen && image.data && <ImageJoinDialog s={s} disks={disks} image={image.data} onClose={() => setImageOpen(false)}
        onStarted={() => { setImageOpen(false); refresh(); notify(t('image.started')) }} />}
      {open && <ResetDialog s={s} disks={disks} onClose={() => setOpen(false)} onStarted={() => { setOpen(false); refresh(); notify(t('resetJoin.started')) }} />}
    </Stack>
  )
}

function ResetDialog({ s, disks, onClose, onStarted }: { s: AgentSummary; disks: { name: string }[]; onClose: () => void; onStarted: () => void }) {
  const { t } = useTranslation()
  const branches = useQuery({ queryKey: ['join-branches'], queryFn: () => api.get<Branch[]>('/api/join/branches') })
  const guess = useMemo(() => branches.data?.find(b => b.subnets.some(c => inSubnet(s.lastIp, c)))?.id ?? '', [branches.data, s.lastIp])
  const [branchId, setBranchId] = useState('')
  useEffect(() => { if (!branchId && guess) setBranchId(guess) }, [guess, branchId])
  const [noDrive, setNoDrive] = useState(false)
  const [typed, setTyped] = useState('')
  const drive = dataDrive(disks)
  const { own } = useDeviceBackups(s)
  const [restoreAfter, setRestoreAfter] = useState<boolean | null>(null)
  const restore = !!own && (restoreAfter ?? !drive) // on by default when no data drive keeps the files
  const member = !!s.domain && s.domain.toUpperCase() !== 'WORKGROUP'
  const start = useMutation({
    mutationFn: () => api.post<ResetJob>(`/api/agents/${s.id}/reset-and-join`, { branchId, confirmName: typed, noDataDriveOk: noDrive, restoreBackup: restore }),
    onSuccess: onStarted,
  })
  const ready = branchId && typed.trim().toUpperCase() === s.machineName.toUpperCase() && (drive || noDrive) && !start.isPending

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('resetJoin.title', { machine: s.machineName })}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {branches.isError && <QueryError error={branches.error} />}
          <TextField select label={t('resetJoin.branch')} value={branchId} onChange={e => setBranchId(e.target.value)} size="small">
            {(branches.data ?? []).map(b => <MenuItem key={b.id} value={b.id}>{b.name} ({b.prefix})</MenuItem>)}
          </TextField>
          <Box>
            <Typography fontWeight={600} gutterBottom>{t('resetJoin.what')}</Typography>
            <Typography variant="body2">1. {t('resetJoin.step1')}</Typography>
            <Typography variant="body2" color={drive ? 'text.primary' : 'error'}>2. {drive ? t('resetJoin.step2', { drive }) : t('resetJoin.step2none')}</Typography>
            <Typography variant="body2">3. {t('resetJoin.step3')}</Typography>
            <Typography variant="body2">4. {t('resetJoin.step4')} {member ? t('resetJoin.nameKeep', { name: s.machineName }) : t('resetJoin.nameNew')}</Typography>
          </Box>
          {/* Shown with a drive too: the agent may still refuse it (a USB disk, locked or too full), and then this is the way on. */}
          <FormControlLabel control={<Checkbox checked={noDrive} onChange={e => setNoDrive(e.target.checked)} />}
            label={drive ? t('resetJoin.noDriveIfNone', { drive }) : t('resetJoin.noDrive')} />
          <RestoreAfterCheckbox own={own} checked={restore} onChange={setRestoreAfter} />
          <TextField size="small" label={t('resetJoin.confirm', { machine: s.machineName })} value={typed} onChange={e => setTyped(e.target.value)}
            slotProps={{ htmlInput: { dir: 'ltr', autoComplete: 'off' } }} />
          {start.isError && <Alert severity="error">{start.error.message}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" color="error" disabled={!ready} onClick={() => start.mutate()}>{t('resetJoin.start')}</Button>
      </DialogActions>
    </Dialog>
  )
}

/** Join devices page: which catalog packages go into the kit, and the recent resets. */
export function ResetKitTab() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const kit = useQuery({ queryKey: ['reset-kit'], queryFn: () => api.get<ResetKitSettings>('/api/join/reset-kit') })
  const packages = useQuery({ queryKey: ['sc'], queryFn: () => api.get<PackageSummary[]>('/api/software') })
  const info = useQuery({ queryKey: ['system-info'], queryFn: () => api.get<SystemInfo>('/api/system/info') })
  const jobs = useQuery({ queryKey: ['reset-jobs'], queryFn: () => api.get<ResetJob[]>('/api/reset-jobs'), refetchInterval: 30_000 })
  const ready = (packages.data ?? []).map(p => p.package).filter(p => p.ready)
  const pick = (re: RegExp) => ready.find(p => re.test(p.name))?.id ?? ''
  const [any, setAny] = useState<string | null>(null)
  const [zt, setZt] = useState<string | null>(null)
  const anyValue = any ?? kit.data?.anyDeskPackageId ?? (kit.isSuccess ? pick(/anydesk/i) : '')
  const ztValue = zt ?? kit.data?.zeroTierPackageId ?? (kit.isSuccess ? pick(/zerotier/i) : '')
  const save = useMutation({
    mutationFn: () => api.put('/api/join/reset-kit', { anyDeskPackageId: anyValue || null, zeroTierPackageId: ztValue || null }),
    onSuccess: () => { notify(t('resetJoin.kit.saved')); void qc.invalidateQueries({ queryKey: ['reset-kit'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const select = (label: string, value: string, set: (v: string) => void) => (
    <TextField select size="small" label={label} value={value} onChange={e => set(e.target.value)} sx={{ minWidth: 260 }}>
      <MenuItem value="">{t('resetJoin.kit.none')}</MenuItem>
      {ready.map(p => <MenuItem key={p.id} value={p.id}><Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{p.name} {p.version}</Box></MenuItem>)}
    </TextField>
  )

  const flow = t('resetJoin.flow.steps', { returnObjects: true }) as unknown
  return (
    <Stack spacing={2}>
      <Card variant="outlined">
        <CardContent>
          <Typography fontWeight={600} gutterBottom>{t('resetJoin.flow.title')}</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('resetJoin.flow.intro')}</Typography>
          <Box component="ol" sx={{ m: 0, paddingInlineStart: 2.5 }}>
            {(Array.isArray(flow) ? (flow as string[]) : []).map(x => <Typography component="li" variant="body2" key={x} sx={{ mb: 0.5 }}>{x}</Typography>)}
          </Box>
        </CardContent>
      </Card>
      <Card variant="outlined">
        <CardContent>
          <Typography fontWeight={600} gutterBottom>{t('resetJoin.kit.title')}</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('resetJoin.kit.intro')}</Typography>
          {kit.isError && <QueryError error={kit.error} />}
          {packages.isError && <QueryError error={packages.error} />}
          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mb: 2, p: 1.5, borderRadius: 1, bgcolor: 'action.hover' }}>
            <CheckCircleIcon color="success" fontSize="small" />
            <Typography variant="body2" fontWeight={600}>{t('resetJoin.kit.agent', { version: (info.data?.version ?? '').split('.').slice(0, 3).join('.') })}</Typography>
            <Typography variant="body2" color="text.secondary">
              {t('resetJoin.kit.agentHelp')} <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate', fontFamily: 'Consolas, monospace' }}>{window.location.origin}</Box>
            </Typography>
          </Box>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }}>
            {select(t('resetJoin.kit.anydesk'), anyValue, setAny)}
            {select(t('resetJoin.kit.zerotier'), ztValue, setZt)}
            <Button variant="contained" onClick={() => save.mutate()} disabled={save.isPending}>{t('resetJoin.kit.save')}</Button>
          </Stack>
          <Alert severity="info" sx={{ mt: 2 }}>{t('resetJoin.kit.license')}</Alert>
        </CardContent>
      </Card>
      <WindowsImageCard />
      <Card variant="outlined">
        <CardContent>
          <Typography fontWeight={600} gutterBottom>{t('resetJoin.kit.jobs')}</Typography>
          {jobs.isError && <QueryError error={jobs.error} />}
          {(jobs.data ?? []).length === 0 ? <Typography color="text.secondary">{t('resetJoin.kit.empty')}</Typography> : (
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>{t('resetJoin.kit.pc')}</TableCell><TableCell>{t('resetJoin.kit.state')}</TableCell>
                <TableCell>{t('resetJoin.kit.when')}</TableCell><TableCell>{t('resetJoin.kit.who')}</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {(jobs.data ?? []).map(j => (
                  <TableRow key={j.id}>
                    <TableCell dir="ltr" sx={{ textAlign: 'start' }}>{t('resetJoin.to', { old: j.oldName, name: j.newName })}</TableCell>
                    <TableCell>
                      <Chip size="small" color={stateColor(j.state)} label={t(`resetJoin.state.${j.state}`)} />
                      {j.mode === 'image' && <Chip size="small" variant="outlined" label={t('image.chip')} sx={{ ml: 0.5 }} />}
                    </TableCell>
                    <TableCell>{fmtDate(j.requestedUtc, i18n.language)}</TableCell>
                    <TableCell dir="ltr" sx={{ textAlign: 'start' }}>{j.requestedBy}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </Stack>
  )
}
