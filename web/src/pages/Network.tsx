import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Grid,
  IconButton, LinearProgress, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/Delete'
import RefreshIcon from '@mui/icons-material/Refresh'
import {
  api, type DeviceView, type FirewallLog, type Me, type NetworkDevice, type SophosSettings, type SophosStatus,
} from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'
import { BranchPrinters } from './printers/BranchPrinters'

const kinds = ['switch', 'firewall', 'ups', 'nas', 'printer', 'other']

export function Network({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const security = can(me.roles, 'manageSecurity')
  const domain = can(me.roles, 'manageDomain')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.network')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab value={0} label={t('net.tab.devices')} />
        {security && <Tab value={1} label="Sophos" />}
        {domain && <Tab value={2} label={t('net.tab.printers')} />}
      </Tabs>
      {tab === 0 && <Devices canEdit={security} />}
      {tab === 1 && security && <Sophos canEdit={domain} />}
      {tab === 2 && domain && <BranchPrinters />}
    </Stack>
  )
}

// ---------------- SNMP devices ----------------

const empty: NetworkDevice = { id: '', name: '', host: '', kind: 'switch', community: '', version: 2, port: 161, enabled: true, tonerWarnPercent: 10 }

function Devices({ canEdit }: { canEdit: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['network'], queryFn: () => api.get<DeviceView[]>('/api/network'), refetchInterval: 60_000 })
  const [edit, setEdit] = useState<NetworkDevice | null>(null)
  const [del, setDel] = useState<NetworkDevice | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['network'] })
  const poll = useMutation({ mutationFn: (id: string) => api.post(`/api/network/devices/${id}/poll`), onSuccess: refresh, onError: e => notify(e.message, 'error') })
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/api/network/devices/${id}`),
    onSuccess: () => { setDel(null); refresh() }, onError: e => notify(e.message, 'error'),
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('net.help')}</Alert>
      {canEdit && <Box><Button variant="contained" onClick={() => setEdit(empty)}>{t('net.add')}</Button></Box>}
      {q.data.length === 0 && <Typography color="text.secondary">{t('net.none')}</Typography>}
      <Grid container spacing={2}>
        {q.data.map(v => {
          const s = v.state
          return (
            <Grid key={v.device.id} size={{ xs: 12, md: 6, lg: 4 }}>
              <Card variant="outlined" sx={{ height: '100%' }}><CardContent><Stack spacing={1}>
                <Stack direction="row" spacing={1} alignItems="center">
                  <Chip size="small" color={!s ? 'default' : !s.reachable ? 'error' : v.problems.length ? 'warning' : 'success'}
                    label={!s ? t('net.waiting') : !s.reachable ? t('net.down') : v.problems.length ? t('net.problems', { count: v.problems.length }) : t('net.ok')} />
                  <Typography fontWeight={700} sx={{ flexGrow: 1 }} noWrap>{v.device.name}</Typography>
                  <Chip size="small" variant="outlined" label={t(`net.kind.${v.device.kind}`)} />
                </Stack>
                <Typography variant="body2" color="text.secondary" dir="ltr">{v.device.host}{s?.sysName ? ` — ${s.sysName}` : ''}</Typography>
                {v.problems.map(p => <Alert key={p} severity="warning" sx={{ py: 0 }}>{p}</Alert>)}
                {s?.error && <Typography variant="caption" color="error">{s.error}</Typography>}
                {s?.batteryPercent != null && <Typography variant="body2">{t('net.battery')}: {s.batteryPercent}%{s.runtimeMinutes != null ? ` — ${t('net.runtime', { m: s.runtimeMinutes })}` : ''}{s.onBattery ? ` — ${t('net.onBattery')}` : ''}</Typography>}
                {s?.supplies?.map(x => (
                  <Box key={x.name}>
                    <Typography variant="caption">{x.name}: {x.percent ?? '?'}%</Typography>
                    <LinearProgress variant="determinate" value={x.percent ?? 0} color={(x.percent ?? 100) <= v.device.tonerWarnPercent ? 'error' : 'primary'} />
                  </Box>
                ))}
                {s?.pageCount != null && <Typography variant="body2">{t('net.pages')}: {s.pageCount.toLocaleString()}</Typography>}
                {s?.storage?.map(x => <Typography key={x.name} variant="body2">{x.name}: {x.usedGb.toFixed(0)}/{x.totalGb.toFixed(0)} GB ({x.percent.toFixed(0)}%)</Typography>)}
                {s?.temperatureC != null && <Typography variant="body2">{t('net.temp')}: {s.temperatureC}°C</Typography>}
                {!!s?.interfaces.length && (
                  <Typography variant="body2">{t('net.ports', { up: s.interfaces.filter(i => i.operUp).length, total: s.interfaces.length })}</Typography>
                )}
                {s?.interfaces.filter(i => i.operUp && ((i.inMbps ?? 0) + (i.outMbps ?? 0)) > 0.5).slice(0, 4).map(i => (
                  <Typography key={i.index} variant="caption" dir="ltr">{i.name}: ↓{(i.inMbps ?? 0).toFixed(1)} ↑{(i.outMbps ?? 0).toFixed(1)} Mbps</Typography>
                ))}
                <Typography variant="caption" color="text.secondary">{t('net.lastPoll')}: {fmtDate(s?.lastPollUtc, i18n.language)}</Typography>
                {canEdit && (
                  <Stack direction="row">
                    <Tooltip title={t('net.pollNow')}><IconButton size="small" disabled={poll.isPending} onClick={() => poll.mutate(v.device.id)}><RefreshIcon /></IconButton></Tooltip>
                    <IconButton size="small" onClick={() => setEdit(v.device)}><EditIcon /></IconButton>
                    <IconButton size="small" onClick={() => setDel(v.device)}><DeleteIcon /></IconButton>
                  </Stack>
                )}
              </Stack></CardContent></Card>
            </Grid>
          )
        })}
      </Grid>
      {edit && <DeviceDialog device={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      <ConfirmDialog open={!!del} title={t('net.deleteTitle', { name: del?.name })} text={t('net.deleteText')} danger busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}

function DeviceDialog({ device, onClose, onSaved }: { device: NetworkDevice; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [v, setV] = useState(device)
  const save = useMutation({
    mutationFn: () => v.id ? api.put(`/api/network/devices/${v.id}`, v) : api.post('/api/network/devices', v),
    onSuccess: () => { notify(t('settings.saved')); onSaved() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{v.id ? v.name : t('net.add')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField label={t('net.name')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} />
        <TextField label={t('net.host')} value={v.host} onChange={e => setV({ ...v, host: e.target.value })} inputProps={{ dir: 'ltr' }} />
        <TextField select label={t('net.type')} value={v.kind} onChange={e => setV({ ...v, kind: e.target.value })}>
          {kinds.map(k => <MenuItem key={k} value={k}>{t(`net.kind.${k}`)}</MenuItem>)}
        </TextField>
        <TextField label={t('net.community')} value={v.community ?? ''} onChange={e => setV({ ...v, community: e.target.value })} helperText={t('net.communityHelp')} inputProps={{ dir: 'ltr' }} />
        <Stack direction="row" spacing={2}>
          <TextField select label="SNMP" value={v.version} onChange={e => setV({ ...v, version: +e.target.value })} sx={{ minWidth: 120 }}>
            <MenuItem value={2}>v2c</MenuItem><MenuItem value={1}>v1</MenuItem>
          </TextField>
          <TextField type="number" label={t('net.port')} value={v.port} onChange={e => setV({ ...v, port: +e.target.value })} />
        </Stack>
        {v.kind === 'printer' && <TextField type="number" label={t('net.tonerWarn')} value={v.tonerWarnPercent} onChange={e => setV({ ...v, tonerWarnPercent: +e.target.value })} />}
        <TextField label={t('net.watch')} value={(v.watchInterfaces ?? []).join(', ')} helperText={t('net.watchHelp')}
          onChange={e => setV({ ...v, watchInterfaces: e.target.value.split(',').map(x => x.trim()).filter(Boolean) })} />
        <TextField label={t('net.branch')} value={v.branch ?? ''} onChange={e => setV({ ...v, branch: e.target.value })} />
        <FormControlLabel control={<Checkbox checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('net.enabled')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

// ---------------- Sophos ----------------

function Sophos({ canEdit }: { canEdit: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sophos'], queryFn: () => api.get<SophosStatus>('/api/sophos'), refetchInterval: 60_000 })
  const devices = useQuery({ queryKey: ['network'], queryFn: () => api.get<DeviceView[]>('/api/network') })
  const [search, setSearch] = useState('')
  const logs = useQuery({ queryKey: ['sophos-logs', search], queryFn: () => api.get<FirewallLog[]>(`/api/sophos/logs?q=${encodeURIComponent(search)}`), refetchInterval: 30_000 })
  const [v, setV] = useState<SophosSettings | null>(null)
  useEffect(() => { if (q.data) setV(q.data.settings) }, [q.data])
  const refresh = () => qc.invalidateQueries({ queryKey: ['sophos'] })
  const save = useMutation({ mutationFn: () => api.put('/api/sophos/settings', v), onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: e => notify(e.message, 'error') })
  const test = useMutation({ mutationFn: () => api.post<{ result: string }>('/api/sophos/test'), onSuccess: d => notify(d.result), onError: e => notify(e.message, 'error') })
  const sync = useMutation({ mutationFn: () => api.post('/api/sophos/sync'), onSuccess: () => { notify(t('net.sophos.synced')); refresh() }, onError: e => notify(e.message, 'error') })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending || !v) return <LinearProgress />
  const s = q.data
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('net.sophos.help')}</Alert>
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        <Chip color={s.connected ? 'success' : s.settings.enabled ? 'error' : 'default'} label={s.connected ? t('net.sophos.connected') : s.settings.enabled ? t('net.sophos.notConnected') : t('net.sophos.off')} />
        <Chip label={t('net.sophos.blocked', { count: s.blockedOnFirewall })} />
        {s.lastSyncUtc && <Chip variant="outlined" label={`${t('net.sophos.lastSync')}: ${fmtDate(s.lastSyncUtc, i18n.language)}`} />}
      </Stack>
      {s.error && <Alert severity="error">{s.error}</Alert>}
      {s.tunnels.length > 0 && (
        <Card variant="outlined"><CardContent>
          <Typography fontWeight={600} gutterBottom>{t('net.sophos.vpn')}</Typography>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            {s.tunnels.map(x => <Chip key={x.name} color={x.status === 'up' ? 'success' : 'error'} label={`${x.name}: ${x.status}`} />)}
          </Stack>
        </CardContent></Card>
      )}
      {s.links.length > 0 && (
        <Card variant="outlined"><CardContent>
          <Typography fontWeight={600} gutterBottom>{t('net.sophos.wan')}</Typography>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            {s.links.map(x => <Chip key={x.index} color={x.operUp ? 'success' : x.adminUp ? 'error' : 'default'} label={`${x.name} ↓${(x.inMbps ?? 0).toFixed(1)} ↑${(x.outMbps ?? 0).toFixed(1)}`} />)}
          </Stack>
        </CardContent></Card>
      )}
      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('net.sophos.settings')}</Typography>
        <FormControlLabel control={<Checkbox disabled={!canEdit} checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('net.sophos.enable')} />
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField label={t('net.sophos.host')} value={v.host ?? ''} onChange={e => setV({ ...v, host: e.target.value })} inputProps={{ dir: 'ltr' }} disabled={!canEdit} />
          <TextField type="number" label={t('net.port')} value={v.port} onChange={e => setV({ ...v, port: +e.target.value })} disabled={!canEdit} />
        </Stack>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField label={t('net.sophos.user')} value={v.user ?? ''} onChange={e => setV({ ...v, user: e.target.value })} disabled={!canEdit} />
          <TextField type="password" label={t('net.sophos.password')} value={v.password ?? ''} onChange={e => setV({ ...v, password: e.target.value })} disabled={!canEdit} />
        </Stack>
        <TextField label={t('net.sophos.thumb')} helperText={t('net.sophos.thumbHelp')} value={v.certThumbprint ?? ''} onChange={e => setV({ ...v, certThumbprint: e.target.value })} inputProps={{ dir: 'ltr' }} disabled={!canEdit} />
        <FormControlLabel control={<Checkbox disabled={!canEdit} checked={v.syncBlocklist} onChange={e => setV({ ...v, syncBlocklist: e.target.checked })} />} label={t('net.sophos.syncBlock')} />
        <Stack direction="row" spacing={2} alignItems="center">
          <FormControlLabel control={<Checkbox disabled={!canEdit} checked={v.receiveSyslog} onChange={e => setV({ ...v, receiveSyslog: e.target.checked })} />} label={t('net.sophos.syslog')} />
          <TextField type="number" size="small" label="UDP" value={v.syslogPort} onChange={e => setV({ ...v, syslogPort: +e.target.value })} disabled={!canEdit} />
        </Stack>
        <TextField select label={t('net.sophos.snmpDevice')} value={v.snmpDeviceId ?? ''} onChange={e => setV({ ...v, snmpDeviceId: e.target.value || undefined })} disabled={!canEdit}>
          <MenuItem value="">—</MenuItem>
          {(devices.data ?? []).filter(d => d.device.kind === 'firewall').map(d => <MenuItem key={d.device.id} value={d.device.id}>{d.device.name}</MenuItem>)}
        </TextField>
        <Stack direction="row" spacing={1}>
          {canEdit && <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>}
          <Button variant="outlined" disabled={test.isPending} onClick={() => test.mutate()}>{t('net.sophos.test')}</Button>
          <Button variant="outlined" disabled={sync.isPending || !s.settings.enabled} onClick={() => sync.mutate()}>{t('net.sophos.syncNow')}</Button>
        </Stack>
        {s.syncErrors.map(e => <Alert key={e} severity="warning">{e}</Alert>)}
      </Stack></CardContent></Card>
      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('net.sophos.logs', { count: s.logCount })}</Typography>
        <TextField size="small" label={t('common.search')} value={search} onChange={e => setSearch(e.target.value)} />
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('net.sophos.time')}</TableCell><TableCell>{t('net.sophos.type')}</TableCell><TableCell>{t('net.sophos.src')}</TableCell>
              <TableCell>{t('net.sophos.dst')}</TableCell><TableCell>{t('net.sophos.user')}</TableCell><TableCell>{t('net.sophos.message')}</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {(logs.data ?? []).slice(0, 200).map((l, i) => (
                <TableRow key={i}>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(l.at, i18n.language)}</TableCell>
                  <TableCell>{[l.type, l.component, l.subType].filter(Boolean).join(' / ')}</TableCell>
                  <TableCell dir="ltr">{l.srcIp}</TableCell><TableCell dir="ltr">{l.dstIp}</TableCell><TableCell>{l.user}</TableCell>
                  <TableCell sx={{ wordBreak: 'break-word' }}>{l.message}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {!logs.data?.length && <Typography color="text.secondary">{t('net.sophos.noLogs')}</Typography>}
      </Stack></CardContent></Card>
    </Stack>
  )
}

