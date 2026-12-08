import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, FormControlLabel, FormGroup, Grid, LinearProgress, Link, MenuItem,
  Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import LanguageIcon from '@mui/icons-material/Language'
import DownloadIcon from '@mui/icons-material/Download'
import FileOpenIcon from '@mui/icons-material/FileOpen'
import EditNoteIcon from '@mui/icons-material/EditNote'
import FolderSharedIcon from '@mui/icons-material/FolderShared'
import DnsIcon from '@mui/icons-material/Dns'
import SearchIcon from '@mui/icons-material/Search'
import SaveAltIcon from '@mui/icons-material/SaveAlt'
import CheckIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import type { ReactElement } from 'react'
import { api, activityKinds, type ActivityEvent, type ActivityKind, type ActivitySettings, type ActivityStatus } from '../api'
import { QueryError, fmtDate, useNotify } from '../components/common'

const kindIcon: Record<ActivityKind, ReactElement> = {
  web: <LanguageIcon fontSize="small" />, download: <DownloadIcon fontSize="small" />, 'file-open': <FileOpenIcon fontSize="small" />,
  'file-change': <EditNoteIcon fontSize="small" />, share: <FolderSharedIcon fontSize="small" />, dns: <DnsIcon fontSize="small" />,
}
const kindColor: Record<ActivityKind, 'primary' | 'secondary' | 'warning' | 'info' | 'success' | 'default'> = {
  web: 'primary', download: 'warning', 'file-open': 'info', 'file-change': 'secondary', share: 'success', dns: 'default',
}
const ranges = [{ k: '1h', h: 1 }, { k: '24h', h: 24 }, { k: '7d', h: 24 * 7 }, { k: '30d', h: 24 * 30 }]
const BOM = String.fromCharCode(0xfeff)

export function Activity() {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const status = useQuery({ queryKey: ['activity-status'], queryFn: () => api.get<ActivityStatus>('/api/activity/status') })
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.activity')}</Typography>
      {status.data && !status.data.settings.enabled && (
        <Alert severity="warning" action={<Button color="inherit" size="small" onClick={() => setTab(1)}>{t('act.goSettings')}</Button>}>
          {t('act.off')}
        </Alert>
      )}
      <Tabs value={tab} onChange={(_, v) => setTab(v)}>
        <Tab label={t('act.tab.events')} />
        <Tab label={t('act.tab.settings')} />
      </Tabs>
      {tab === 0 && <Events />}
      {tab === 1 && (status.isError ? <QueryError error={status.error} /> : status.data ? <Settings status={status.data} onSaved={() => void status.refetch()} /> : <LinearProgress />)}
    </Stack>
  )
}

function Events() {
  const { t, i18n } = useTranslation()
  const [params] = useSearchParams()
  const [form, setForm] = useState({ range: '24h', kind: '', user: params.get('user') ?? '', machine: params.get('machine') ?? '', q: '' })
  const [applied, setApplied] = useState(form)
  const hours = ranges.find(r => r.k === applied.range)?.h ?? 24

  const url = () => {
    const u = new URLSearchParams({ from: new Date(Date.now() - hours * 3600_000).toISOString(), limit: '1000' })
    if (applied.kind) u.set('kind', applied.kind)
    if (applied.user) u.set('user', applied.user)
    if (applied.machine) u.set('machine', applied.machine)
    if (applied.q) u.set('q', applied.q)
    return `/api/activity?${u}`
  }
  const events = useQuery({ queryKey: ['activity', applied], queryFn: () => api.get<ActivityEvent[]>(url()) })

  const exportCsv = () => {
    const rows = [['time', 'kind', 'user', 'device', 'target', 'detail', 'source', 'size', 'ip'],
      ...(events.data ?? []).map(e => [e.at, e.kind, e.user ?? '', e.machine ?? '', e.target, e.detail ?? '', e.source ?? '', e.size?.toString() ?? '', e.ip ?? ''])]
    const csv = rows.map(r => r.map(v => `"${v.replace(/"/g, '""')}"`).join(',')).join('\r\n')
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([BOM + csv], { type: 'text/csv;charset=utf-8' }))
    a.download = `activity-${new Date().toISOString().slice(0, 10)}.csv`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  return (
    <Stack spacing={2}>
      <Card><CardContent>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <TextField select size="small" label={t('act.range')} value={form.range} sx={{ minWidth: 140 }} onChange={e => setForm({ ...form, range: e.target.value })}>
            {ranges.map(r => <MenuItem key={r.k} value={r.k}>{t(`act.ranges.${r.k}`)}</MenuItem>)}
          </TextField>
          <TextField select size="small" label={t('act.kind')} value={form.kind} sx={{ minWidth: 170 }} onChange={e => setForm({ ...form, kind: e.target.value })}>
            <MenuItem value="">{t('act.allKinds')}</MenuItem>
            {activityKinds.map(k => <MenuItem key={k} value={k}>{t(`act.kinds.${k}`)}</MenuItem>)}
          </TextField>
          <TextField size="small" label={t('act.user')} value={form.user} onChange={e => setForm({ ...form, user: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField size="small" label={t('act.device')} value={form.machine} onChange={e => setForm({ ...form, machine: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField size="small" label={t('act.search')} value={form.q} sx={{ flex: 1 }} onChange={e => setForm({ ...form, q: e.target.value })}
            onKeyDown={e => { if (e.key === 'Enter') setApplied(form) }} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <Button variant="contained" startIcon={<SearchIcon />} onClick={() => setApplied(form)}>{t('act.find')}</Button>
          <Button variant="outlined" startIcon={<SaveAltIcon />} disabled={!events.data?.length} onClick={exportCsv}>CSV</Button>
        </Stack>
        <Typography variant="caption" color="text.secondary">{t('act.audited')}</Typography>
      </CardContent></Card>

      {events.isError && <QueryError error={events.error} />}
      {events.isFetching && <LinearProgress />}
      <Card>
        <TableContainer sx={{ maxHeight: '70vh' }}>
          <Table size="small" stickyHeader>
            <TableHead><TableRow>
              <TableCell>{t('act.time')}</TableCell><TableCell>{t('act.kind')}</TableCell><TableCell>{t('act.user')}</TableCell>
              <TableCell>{t('act.device')}</TableCell><TableCell>{t('act.what')}</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {(events.data ?? []).map((e, i) => (
                <TableRow key={i} hover>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(e.at, i18n.language)}</TableCell>
                  <TableCell><Chip size="small" variant="outlined" color={kindColor[e.kind]} icon={kindIcon[e.kind]} label={t(`act.kinds.${e.kind}`)} /></TableCell>
                  <TableCell dir="ltr" sx={{ whiteSpace: 'nowrap', textAlign: 'start' }}>{e.user ?? '—'}</TableCell>
                  <TableCell dir="ltr" sx={{ whiteSpace: 'nowrap' }}>{e.machine ?? e.ip ?? '—'}</TableCell>
                  <TableCell dir="ltr" sx={{ maxWidth: 640 }}><What e={e} /></TableCell>
                </TableRow>
              ))}
              {events.data?.length === 0 && <TableRow><TableCell colSpan={5} align="center">{t('act.empty')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      {events.data?.length === 1000 && <Alert severity="info">{t('act.limit')}</Alert>}
    </Stack>
  )
}

const fmtSize = (n?: number) => n === undefined ? '' : n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`
const ellipsis = { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const

function What({ e }: { e: ActivityEvent }) {
  const { t } = useTranslation()
  if (e.kind === 'web') return (
    <Box sx={ellipsis}>
      {e.detail && <Typography variant="body2" sx={ellipsis}>{e.detail}</Typography>}
      <Link href={e.target} target="_blank" rel="noreferrer noopener" variant="caption" sx={ellipsis}>{e.target}</Link>
      {e.source && <Typography variant="caption" color="text.secondary"> · {e.source}</Typography>}
    </Box>
  )
  if (e.kind === 'download') return (
    <Box sx={ellipsis}>
      <Tooltip title={e.target}><Typography variant="body2" sx={ellipsis}>{e.target.split('\\').pop()} <small>{fmtSize(e.size)}</small></Typography></Tooltip>
      {e.detail ? <Typography variant="caption" color="text.secondary" sx={ellipsis}>{t('act.from')} {e.detail}</Typography>
        : <Typography variant="caption" color="text.secondary">{e.target}</Typography>}
    </Box>
  )
  if (e.kind === 'dns') return <Typography variant="body2">{e.target} <small>({e.detail})</small></Typography>
  return (
    <Box sx={ellipsis}>
      <Tooltip title={e.target}><Typography variant="body2" sx={ellipsis}>{e.target}</Typography></Tooltip>
      {e.detail && <Typography variant="caption" color="text.secondary">{e.kind === 'share' || e.kind === 'file-change'
        ? (t(`act.actions.${e.detail.split(' ')[0]}`, { defaultValue: e.detail }) + (e.detail.includes(' from ') ? ` — ${e.detail.slice(e.detail.indexOf(' from ') + 6)}` : ''))
        : e.detail}</Typography>}
    </Box>
  )
}

function Settings({ status, onSaved }: { status: ActivityStatus; onSaved: () => void }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const [f, setF] = useState<ActivitySettings | null>(null)
  const v = f ?? status.settings
  const save = useMutation({
    mutationFn: () => api.put<ActivitySettings>('/api/activity/settings', v),
    onSuccess: () => { setF(null); onSaved(); notify(t('settings.saved')) }, onError: e => notify(e.message, 'error'),
  })
  const setup = useMutation({
    mutationFn: ({ source, enable }: { source: string; enable: boolean }) => api.post<{ output: string }>(`/api/activity/setup/${source}?enable=${enable}`),
    onSuccess: r => { onSaved(); notify(r.output || t('settings.saved')) }, onError: e => notify(e.message, 'error'),
  })
  const box = (k: keyof ActivitySettings, label: string, help: string) => (
    <FormControlLabel disabled={!v.enabled} control={<Checkbox checked={!!v[k]} onChange={e => setF({ ...v, [k]: e.target.checked })} />}
      label={<Box><Typography variant="body2">{label}</Typography><Typography variant="caption" color="text.secondary">{help}</Typography></Box>} />
  )
  const s = status.server
  const Row = ({ ok, label, detail, action }: { ok: boolean; label: string; detail?: string; action?: ReactElement }) => (
    <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between">
      <Stack direction="row" spacing={1} alignItems="center">
        {ok ? <CheckIcon color="success" /> : <ErrorIcon color="warning" />}
        <Box><Typography variant="body2">{label}</Typography>{detail && <Typography variant="caption" color="text.secondary" dir="ltr" component="div">{detail}</Typography>}</Box>
      </Stack>
      {action}
    </Stack>
  )

  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('act.notice')}</Alert>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 7 }}>
          <Card><CardContent><Stack spacing={1}>
            <FormControlLabel control={<Switch checked={v.enabled} onChange={e => setF({ ...v, enabled: e.target.checked })} />} label={<b>{t('act.enable')}</b>} />
            <Typography fontWeight={600} sx={{ pt: 1 }}>{t('act.agentSources')}</Typography>
            <FormGroup>
              {box('web', t('act.src.web'), t('act.src.webHelp'))}
              {box('downloads', t('act.src.downloads'), t('act.src.downloadsHelp'))}
              {box('recentFiles', t('act.src.recent'), t('act.src.recentHelp'))}
              {box('folderChanges', t('act.src.folders'), t('act.src.foldersHelp'))}
            </FormGroup>
            <Typography fontWeight={600} sx={{ pt: 1 }}>{t('act.serverSources')}</Typography>
            <FormGroup>
              {box('shareAccess', t('act.src.shares'), t('act.src.sharesHelp'))}
              {box('dns', t('act.src.dns'), t('act.src.dnsHelp'))}
            </FormGroup>
            <TextField size="small" type="number" label={t('act.retention')} value={v.retentionDays} sx={{ width: 220, mt: 1 }}
              onChange={e => setF({ ...v, retentionDays: Number(e.target.value) })} slotProps={{ htmlInput: { min: 1, max: 365 } }} />
            <Box><Button variant="contained" disabled={!f || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>
          </Stack></CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 5 }}>
          <Stack spacing={2}>
            <Card><CardContent><Stack spacing={1.5}>
              <Typography fontWeight={600}>{t('act.serverSetup')}</Typography>
              {s ? <>
                <Row ok={s.shareAuditEnabled} label={t('act.shareAudit')} detail={s.shareAuditError}
                  action={<Button size="small" disabled={setup.isPending} onClick={() => setup.mutate({ source: 'shares', enable: !s.shareAuditEnabled })}>
                    {s.shareAuditEnabled ? t('act.turnOff') : t('act.turnOn')}</Button>} />
                <Row ok={s.dnsLoggingEnabled} label={t('act.dnsLog')} detail={s.dnsInstalled ? s.dnsLogPath : t('act.noDns')}
                  action={<Button size="small" disabled={!s.dnsInstalled || setup.isPending} onClick={() => setup.mutate({ source: 'dns', enable: !s.dnsLoggingEnabled })}>
                    {s.dnsLoggingEnabled ? t('act.turnOff') : t('act.turnOn')}</Button>} />
                <Typography variant="caption" color="text.secondary">{t('act.serverSetupHelp')}</Typography>
              </> : <Typography variant="body2">—</Typography>}
              {status.monitorError && <Alert severity="warning" dir="ltr">{status.monitorError}</Alert>}
            </Stack></CardContent></Card>
            <Card><CardContent>
              <Typography fontWeight={600} gutterBottom>{t('act.storage')}</Typography>
              <Typography variant="body2">{t('act.usage', { days: status.usage.days, size: (status.usage.bytes / 1048576).toFixed(1) })}</Typography>
              {status.usage.oldest && <Typography variant="caption" color="text.secondary">{t('act.oldest')}: {fmtDate(status.usage.oldest, i18n.language)}</Typography>}
              {status.lastPoll && <Typography variant="caption" color="text.secondary" display="block">{t('act.lastPoll')}: {fmtDate(status.lastPoll, i18n.language)}</Typography>}
            </CardContent></Card>
          </Stack>
        </Grid>
      </Grid>
    </Stack>
  )
}
