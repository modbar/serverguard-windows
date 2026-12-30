import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import {
  Alert, Box, Button, Card, CardContent, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, Divider, FormControlLabel, Grid,
  InputAdornment, LinearProgress, MenuItem, Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs,
  TextField, Tooltip, Typography,
} from '@mui/material'
import SearchIcon from '@mui/icons-material/Search'
import KeyIcon from '@mui/icons-material/VpnKey'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import CircleIcon from '@mui/icons-material/Circle'
import TuneIcon from '@mui/icons-material/Tune'
import BlockIcon from '@mui/icons-material/Block'
import { Area, AreaChart, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from 'recharts'
import type { Me } from '../api'
import { api, formatBytes, type AgentDetail, type AgentSummary, type IsolationState, type DefenderStatus, type PerformancePolicy, type ProcessMetric, type CommandView, type Enrollment, type InstallCodeIssued } from '../api'
import { can } from '../perm'
import { ConfirmDialog, CopyField, fmtDate, useNotify } from '../components/common'
import { RemoteConnect } from './RemoteSupport'
import { ThreatGuide } from '../components/ThreatGuide'
import { ResetJoinPanel } from './resetJoin/ResetJoin'
import { DeviceBackupCard } from './backup/DeviceBackup'

const IN_FLIGHT = new Set(['waiting', 'received'])
const STATUS_COLOR = { waiting: 'default', received: 'info', done: 'success', failed: 'error', 'no-reply': 'warning' } as const

/** Where a command is: waiting → received by the agent → done / failed (or no reply). */
export function CommandChip({ c }: { c: CommandView }) {
  const { t, i18n } = useTranslation()
  const lines = [
    `${t('agents.st.waiting')}: ${fmtDate(c.createdUtc, i18n.language)}${c.createdBy ? ` · ${c.createdBy}` : ''}`,
    c.deliveredUtc && `${t('agents.st.received')}: ${fmtDate(c.deliveredUtc, i18n.language)}`,
    c.completedUtc && `${t(`agents.st.${c.status}`)}: ${fmtDate(c.completedUtc, i18n.language)}`,
    c.output,
  ].filter(Boolean)
  return (
    <Tooltip title={<Box sx={{ whiteSpace: 'pre-wrap' }}>{lines.join('\n')}</Box>}>
      <Chip size="small" color={STATUS_COLOR[c.status]} variant={IN_FLIGHT.has(c.status) ? 'outlined' : 'filled'}
        icon={IN_FLIGHT.has(c.status) ? <CircularProgress size={12} sx={{ ml: 0.5, mr: 0.5 }} /> : undefined}
        label={t(`agents.st.${c.status}`)} />
    </Tooltip>
  )
}

/** The first agent version that can remove threats and isolate the device. */
const THREAT_RESPONSE = '1.21.0'
/** Threat kinds whose steps say to cut the device off the network. */
const ISOLATE_KINDS = new Set(['ransomware', 'hacktool', 'stealer', 'backdoor', 'worm'])

function atLeast(version: string | null | undefined, min: string) {
  if (!version) return false
  const a = version.split(/[-+]/)[0].split('.').map(Number)
  const b = min.split('.').map(Number)
  for (let i = 0; i < 3; i++) {
    const x = a[i] || 0, y = b[i] || 0
    if (x !== y) return x > y
  }
  return true
}

const COMMANDS = ['gpupdate', 'defender-quick-scan', 'defender-full-scan', 'defender-update', 'defender-remove-threats', 'inventory', 'time-resync',
  'clean-disk', 'repair-printer', 'repair-network', 'repair-windows-update', 'repair-system', 'message', 'restart', 'shutdown'] as const

export function Agents({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const agents = useQuery({
    queryKey: ['agents'], queryFn: () => api.get<AgentSummary[]>('/api/agents'),
    refetchInterval: q => (q.state.data?.some(a => a.lastCommand && IN_FLIGHT.has(a.lastCommand.status)) ? 5_000 : 20_000),
  })
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [enroll, setEnroll] = useState(false)
  const [perfSettings, setPerfSettings] = useState(false)
  const admin = can(me.roles, 'manageDomain')

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (agents.data ?? []).filter(a => !q || [a.machineName, a.os, a.lastIp, ...a.loggedOnUsers].some(v => v?.toLowerCase().includes(q)))
  }, [agents.data, search])
  const pct = (v?: number) => (v === undefined || v === null ? '—' : `${v.toFixed(0)}%`)

  return (
    <Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)}
          slotProps={{ input: { startAdornment: <InputAdornment position="start"><SearchIcon /></InputAdornment> } }} />
        {agents.data && <Chip label={`${agents.data.filter(a => a.online).length} / ${agents.data.length} ${t('dash.online')}`} />}
        <Box sx={{ flexGrow: 1 }} />
        {can(me.roles, 'manageDirectory') && <Button startIcon={<TuneIcon />} onClick={() => setPerfSettings(true)}>{t('agents.perf.settings')}</Button>}
        {admin && <Button variant="contained" startIcon={<KeyIcon />} onClick={() => setEnroll(true)}>{t('agents.addDevices')}</Button>}
      </Stack>
      {agents.data?.length === 0 && <Alert severity="info">{t('agents.none')}</Alert>}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('devices.name')}</TableCell><TableCell>{t('agents.user')}</TableCell><TableCell>CPU</TableCell>
                <TableCell>RAM</TableCell><TableCell>{t('agents.disk')}</TableCell><TableCell>Defender</TableCell>
                <TableCell>{t('agents.lastUpdate')}</TableCell><TableCell>{t('agents.lastSeen')}</TableCell><TableCell>{t('agents.lastCommand')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(a => {
                const def = a.defender
                const defOk = def && def.realTimeProtection && def.activeThreats === 0 && def.signatureAgeDays <= 3
                return (
                  <TableRow key={a.id} hover sx={{ cursor: 'pointer' }} onClick={() => setOpen(a.id)}>
                    <TableCell>
                      <Stack direction="row" spacing={1} alignItems="center">
                        <CircleIcon sx={{ fontSize: 10 }} color={a.online ? 'success' : 'disabled'} />
                        <Box>
                          <Typography variant="body2" fontWeight={600} sx={{ direction: 'ltr' }}>{a.machineName}</Typography>
                          <Typography variant="caption" color="text.secondary">{a.os}</Typography>
                        </Box>
                        {a.isolation?.isolated && <Chip size="small" color="error" label={t('agents.tr.isolatedChip')} />}
                        {a.rebootPending && <Chip size="small" color="warning" variant="outlined" label={t('dash.reboot')} />}
                      </Stack>
                    </TableCell>
                    <TableCell sx={{ direction: 'ltr' }}>{a.loggedOnUsers.join(', ') || '—'}</TableCell>
                    <TableCell>{pct(a.cpuPercent)}</TableCell>
                    <TableCell>{pct(a.memoryPercent)}</TableCell>
                    <TableCell sx={{ color: (a.worstDiskPercent ?? 0) > 90 ? 'error.main' : undefined }}>{pct(a.worstDiskPercent)}</TableCell>
                    <TableCell>
                      {!def ? '—' : <Chip size="small" color={defOk ? 'success' : 'error'} variant={defOk ? 'outlined' : 'filled'}
                        label={def.activeThreats > 0 ? `${def.activeThreats} ${t('agents.threats')}` : !def.realTimeProtection ? t('agents.rtOff') : `${def.signatureAgeDays}d`} />}
                    </TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(a.lastUpdateInstalled, i18n.language)}</TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(a.lastSeenUtc, i18n.language)}</TableCell>
                    <TableCell>
                      {a.lastCommand ? (
                        <Stack direction="row" spacing={1} alignItems="center">
                          <Typography variant="body2" noWrap sx={{ maxWidth: 160 }}>{t(`agents.cmd.${a.lastCommand.type}`, { defaultValue: a.lastCommand.type })}</Typography>
                          <CommandChip c={a.lastCommand} />
                        </Stack>
                      ) : '—'}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      {perfSettings && <PerformanceSettingsDialog onClose={() => setPerfSettings(false)} />}
      {open && <AgentDialog id={open} manage={can(me.roles, 'manageDirectory')} domainAdmin={admin} activity={can(me.roles, 'viewActivity')} onClose={() => setOpen(null)} />}
      {enroll && <EnrollDialog onClose={() => setEnroll(false)} />}
    </Stack>
  )
}

function AgentDialog({ id, manage, domainAdmin, activity, onClose }: { id: string; manage: boolean; domainAdmin: boolean; activity: boolean; onClose: () => void }) {
  const navigate = useNavigate()
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const detail = useQuery({
    queryKey: ['agent', id], queryFn: () => api.get<AgentDetail>(`/api/agents/${id}`),
    // Every 3 s while a command is on its way, so the confirmation shows as soon as the agent sends it.
    refetchInterval: q => (q.state.data?.commands.some(c => IN_FLIGHT.has(c.status)) ? 3_000 : 15_000),
  })
  // Tell the admin when a command they are watching finishes.
  const seen = useRef<Map<string, string> | null>(null)
  useEffect(() => {
    const list = detail.data?.commands
    if (!list) return
    const before = seen.current
    seen.current = new Map(list.map(c => [c.id, c.status]))
    if (!before) return
    for (const c of list) {
      const was = before.get(c.id)
      if (was && IN_FLIGHT.has(was) && !IN_FLIGHT.has(c.status))
        notify(t(`agents.finished.${c.status}`, { cmd: t(`agents.cmd.${c.type}`, { defaultValue: c.type }), pc: detail.data?.summary.machineName }),
          c.status === 'done' ? 'success' : c.status === 'failed' ? 'error' : 'info')
    }
  }, [detail.data, notify, t])
  const [tab, setTab] = useState(0)
  const [cmd, setCmd] = useState<string>('gpupdate')
  const [message, setMessage] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [remove, setRemove] = useState(false)
  const [swSearch, setSwSearch] = useState('')

  const send = useMutation({
    mutationFn: () => api.post(`/api/agents/${id}/commands`, { type: cmd, argument: cmd === 'message' ? message : null }),
    onSuccess: () => { setConfirm(false); notify(t('agents.queued')); void qc.invalidateQueries({ queryKey: ['agent', id] }) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const [closeProg, setCloseProg] = useState<ProcessMetric | null>(null)
  const close = useMutation({
    mutationFn: (p: ProcessMetric) => api.post(`/api/agents/${id}/commands`, { type: 'close-program', argument: `${p.pid}:${p.name}` }),
    onSuccess: () => { setCloseProg(null); notify(t('agents.queued')); void qc.invalidateQueries({ queryKey: ['agent', id] }) },
    onError: e => { setCloseProg(null); notify(e.message, 'error') },
  })
  const del = useMutation({
    mutationFn: () => api.del(`/api/agents/${id}`),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['agents'] }); onClose() },
  })
  const d = detail.data
  const s = d?.summary

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ direction: 'ltr', textAlign: 'start' }}>{s?.machineName ?? '…'} <Typography component="span" color="text.secondary">{s?.os}</Typography></DialogTitle>
      <DialogContent>
        {!d ? <LinearProgress /> : (
          <>
            <Tabs value={tab} onChange={(_, v) => setTab(v)} sx={{ mb: 2 }}>
              <Tab label={t('agents.tabHealth')} /><Tab label={t('agents.tabSoftware', { n: d.software.length })} /><Tab label={t('agents.tabCommands')} />
            </Tabs>
            {tab === 0 && (
              <Stack spacing={2}>
                <Box sx={{ height: 180, direction: 'ltr' }}>
                  <ResponsiveContainer>
                    <AreaChart data={d.history.map(p => ({ ...p, time: new Date(p.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }))}>
                      <XAxis dataKey="time" fontSize={11} minTickGap={30} /><YAxis domain={[0, 100]} unit="%" width={40} fontSize={11} /><ChartTooltip />
                      <Area dataKey="cpu" name="CPU" stroke="#1565c0" fill="#1565c0" fillOpacity={0.2} isAnimationActive={false} />
                      <Area dataKey="memoryPercent" name="RAM" stroke="#00897b" fill="#00897b" fillOpacity={0.15} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </Box>
                <Grid container spacing={2}>
                  <Grid size={{ xs: 12, sm: 6 }}>
                    <Typography variant="caption" color="text.secondary">IP</Typography>
                    <Typography sx={{ direction: 'ltr' }}>{d.report?.ipAddresses.join(', ')}</Typography>
                    <Typography variant="caption" color="text.secondary">{t('agents.boot')}</Typography>
                    <Typography>{fmtDate(d.report?.bootTimeUtc, i18n.language)}</Typography>
                    <Typography variant="caption" color="text.secondary">Defender</Typography>
                    <Typography>{s?.defender ? `${s.defender.realTimeProtection ? '✓' : '✗'} RT · ${t('agents.sigAge', { n: s.defender.signatureAgeDays })} · ${s.defender.signatureVersion ?? ''}` : '—'}</Typography>
                  </Grid>
                  <Grid size={{ xs: 12, sm: 6 }}>
                    {d.report?.disks.map(x => {
                      const used = 1 - x.freeBytes / x.totalBytes
                      return (
                        <Box key={x.name} sx={{ mb: 1 }}>
                          <Typography variant="body2">{x.name} — {formatBytes(x.freeBytes)} {t('dashboard.free')}</Typography>
                          <LinearProgress variant="determinate" value={used * 100} color={used > 0.9 ? 'error' : 'primary'} sx={{ height: 6, borderRadius: 3 }} />
                        </Box>
                      )
                    })}
                  </Grid>
                </Grid>
                {s && <ThreatResponse s={s} manage={manage} />}
                {s && <QuietAlerts s={s} manage={manage} />}
                {s && <InstallCode s={s} />}
                {s && <ResetJoinPanel s={s} disks={d.report?.disks ?? []} canReset={domainAdmin} isServer={/server/i.test(s.os ?? '')} />}
                {s && domainAdmin && <DeviceBackupCard s={s} canRestore={domainAdmin} isServer={/server/i.test(s.os ?? '')} />}
                <PerformancePanel d={d} manage={manage} onClose={setCloseProg} />
              </Stack>
            )}
            {tab === 1 && (
              <Stack spacing={1}>
                <TextField size="small" placeholder={t('common.search')} value={swSearch} onChange={e => setSwSearch(e.target.value)} />
                <Typography variant="caption" color="text.secondary">{fmtDate(d.softwareUpdatedUtc, i18n.language)}</Typography>
                <TableContainer sx={{ maxHeight: 380 }}>
                  <Table size="small" stickyHeader>
                    <TableBody>
                      {d.software.filter(x => !swSearch || x.name.toLowerCase().includes(swSearch.toLowerCase())).map(x => (
                        <TableRow key={`${x.name}|${x.version}`}>
                          <TableCell sx={{ direction: 'ltr' }}>{x.name}</TableCell><TableCell sx={{ direction: 'ltr' }}>{x.version}</TableCell>
                          <TableCell sx={{ direction: 'ltr' }}>{x.publisher}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </Stack>
            )}
            {tab === 2 && (
              <Stack spacing={2}>
                {manage && (
                  <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
                    <TextField select size="small" value={cmd} onChange={e => setCmd(e.target.value)} sx={{ minWidth: 220 }}>
                      {COMMANDS.map(c => <MenuItem key={c} value={c}>{t(`agents.cmd.${c}`)}</MenuItem>)}
                    </TextField>
                    {cmd === 'message' && <TextField size="small" fullWidth placeholder={t('agents.messagePlaceholder')} value={message}
                      onChange={e => setMessage(e.target.value)} slotProps={{ htmlInput: { maxLength: 250 } }} />}
                    <Button variant="contained" disabled={cmd === 'message' && !message} onClick={() => setConfirm(true)}>{t('agents.send')}</Button>
                  </Stack>
                )}
                {manage && i18n.exists(`agents.cmdHelp.${cmd}`) && <Alert severity="info">{t(`agents.cmdHelp.${cmd}`)}</Alert>}
                <Typography variant="caption" color="text.secondary">{t('agents.commandsHelp')}</Typography>
                {manage && <RemoteConnect agentId={id} computer={d.summary.machineName} />}
                <Table size="small">
                  <TableBody>
                    {d.commands.map(c => (
                      <TableRow key={c.id}>
                        <TableCell>{t(`agents.cmd.${c.type}`, { defaultValue: c.type })}{c.argument && <Typography variant="caption" color="text.secondary" display="block">{c.argument}</Typography>}</TableCell>
                        <TableCell>{c.createdBy}</TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(c.createdUtc, i18n.language)}</TableCell>
                        <TableCell><CommandChip c={c} /></TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Stack>
            )}
          </>
        )}
      </DialogContent>
      <DialogActions>
        {manage && <Button color="error" startIcon={<DeleteIcon />} onClick={() => setRemove(true)}>{t('agents.remove')}</Button>}
        <Box sx={{ flexGrow: 1 }} />
        {activity && s && <Button onClick={() => navigate(`/activity?machine=${encodeURIComponent(s.machineName)}`)}>{t('nav.activity')}</Button>}
        <Button onClick={onClose}>{t('common.close')}</Button>
      </DialogActions>
      <ConfirmDialog open={confirm} danger={cmd === 'restart' || cmd === 'shutdown'} busy={send.isPending} title={t(`agents.cmd.${cmd}`)}
        text={t('agents.confirmCmd', { cmd: t(`agents.cmd.${cmd}`), pc: s?.machineName })} onConfirm={() => send.mutate()} onClose={() => setConfirm(false)} />
      <ConfirmDialog open={!!closeProg} danger busy={close.isPending} title={t('agents.perf.closeTitle', { name: closeProg?.name })}
        text={t('agents.perf.closeConfirm', { name: closeProg?.name, pc: s?.machineName })} onConfirm={() => closeProg && close.mutate(closeProg)} onClose={() => setCloseProg(null)} />
      <ConfirmDialog open={remove} danger busy={del.isPending} title={t('agents.remove')} text={t('agents.removeConfirm', { pc: s?.machineName })}
        onConfirm={() => del.mutate()} onClose={() => setRemove(false)} />
    </Dialog>
  )
}

/** Heaviest programs by CPU and memory (with Close), heavy-program and memory warnings, and what the agent did on its own. */
function PerformancePanel({ d, manage, onClose }: { d: AgentDetail; manage: boolean; onClose: (p: ProcessMetric) => void }) {
  const { t, i18n } = useTranslation()
  const r = d.report
  if (!r) return null
  const time = (v: string) => new Date(v).toLocaleTimeString(i18n.language, { hour: '2-digit', minute: '2-digit' })
  const list = (title: string, items: ProcessMetric[]) => (
    <Box>
      <Typography variant="caption" color="text.secondary">{title}</Typography>
      <Table size="small">
        <TableBody>
          {items.map(p => (
            <TableRow key={p.pid}>
              <TableCell sx={{ direction: 'ltr', textAlign: 'start', px: 0.5 }}>{p.name}</TableCell>
              <TableCell sx={{ px: 0.5, whiteSpace: 'nowrap' }}>{p.cpuPercent !== undefined && r.topCpu ? `${p.cpuPercent.toFixed(0)}%` : ''}</TableCell>
              <TableCell sx={{ px: 0.5, whiteSpace: 'nowrap' }}>{formatBytes(p.memoryBytes)}</TableCell>
              {manage && r.topCpu && <TableCell sx={{ px: 0.5 }} align="right"><Button size="small" color="error" onClick={() => onClose(p)}>{t('agents.perf.close')}</Button></TableCell>}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Box>
  )
  return (
    <Box>
      <Typography variant="subtitle2" gutterBottom>{t('agents.perf.title')}</Typography>
      <Stack spacing={1}>
        {r.heavy?.map(h => (
          <Alert key={h.pid} severity="warning">
            <Box component="span" sx={{ unicodeBidi: 'plaintext' }}>{t('agents.perf.heavy', { name: h.name, cpu: h.cpuPercent.toFixed(0), time: time(h.since) })}</Box>
            {h.lowered && <Chip size="small" color="info" variant="outlined" label={t('agents.perf.lowered')} sx={{ mx: 1 }} />}
          </Alert>
        ))}
        {r.memoryHighSince && <Alert severity="warning">{t('agents.perf.memoryHigh', { time: time(r.memoryHighSince) })}</Alert>}
        {!r.topCpu && <Alert severity="info">{t('agents.perf.oldAgent')}</Alert>}
        <Grid container spacing={2}>
          {r.topCpu && <Grid size={{ xs: 12, md: 6 }}>{list(t('agents.perf.topCpu'), r.topCpu)}</Grid>}
          <Grid size={{ xs: 12, md: r.topCpu ? 6 : 12 }}>{list(t('agents.perf.topMemory'), r.topProcesses)}</Grid>
        </Grid>
        {!!d.actions?.length && (
          <Box>
            <Typography variant="caption" color="text.secondary">{t('agents.perf.actions')}</Typography>
            {d.actions.slice(0, 10).map(a => (
              <Typography key={`${a.time}|${a.target}`} variant="body2">
                {fmtDate(a.time, i18n.language)} · {t(`agents.perf.kind.${a.kind}`, { defaultValue: a.kind })} · <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{a.target}</Box>
                {' — '}<Typography component="span" variant="caption" color="text.secondary" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{a.detail}</Typography>
              </Typography>
            ))}
          </Box>
        )}
      </Stack>
    </Box>
  )
}

/** What agents may do on their own about slow PCs. */
function PerformanceSettingsDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const q = useQuery({ queryKey: ['performance-settings'], queryFn: () => api.get<PerformancePolicy>('/api/agents/performance-settings') })
  const [v, setV] = useState<PerformancePolicy | null>(null)
  const [names, setNames] = useState<string | null>(null)
  const cur = v ?? q.data
  const save = useMutation({
    mutationFn: (p: PerformancePolicy) => api.put<PerformancePolicy>('/api/agents/performance-settings', p),
    onSuccess: () => { notify(t('agents.perf.saved')); onClose() },
    onError: e => notify(e.message, 'error'),
  })
  const set = (patch: Partial<PerformancePolicy>) => cur && setV({ ...cur, ...patch })
  const num = (key: 'cpuPercent' | 'minutes' | 'memoryPercent' | 'freePercent' | 'tempAgeDays', disabled = false) => (
    <TextField size="small" type="number" label={t(`agents.perf.${key}`)} value={cur?.[key] ?? ''} disabled={disabled}
      onChange={e => set({ [key]: Number(e.target.value) })} sx={{ width: 190 }} />
  )
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('agents.perf.settings')}</DialogTitle>
      <DialogContent>
        {!cur ? <LinearProgress /> : (
          <Stack spacing={2} sx={{ pt: 1 }}>
            <Typography variant="body2" color="text.secondary">{t('agents.perf.settingsHelp')}</Typography>
            <FormControlLabel control={<Switch checked={cur.lowerPriority} onChange={e => set({ lowerPriority: e.target.checked })} />} label={t('agents.perf.lowerPriority')} />
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{num('cpuPercent', !cur.lowerPriority)}{num('minutes')}{num('memoryPercent')}</Stack>
            <FormControlLabel control={<Switch checked={cur.cleanTemp} onChange={e => set({ cleanTemp: e.target.checked })} />} label={t('agents.perf.cleanTemp')} />
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{num('freePercent', !cur.cleanTemp)}{num('tempAgeDays')}</Stack>
            <TextField multiline minRows={2} label={t('agents.perf.neverTouch')} helperText={t('agents.perf.neverTouchHelp')}
              value={names ?? (cur.neverTouch ?? []).join('\n')} onChange={e => setNames(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          </Stack>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!cur || save.isPending}
          onClick={() => cur && save.mutate({ ...cur, neverTouch: names === null ? cur.neverTouch : names.split(/[\n,]/).map(x => x.trim()).filter(Boolean) })}>
          {t('common.save')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

type ResponseAction = 'remove' | 'scan' | 'isolate' | 'unisolate'

/** Isolation banner, the threats, and the buttons to remove them, scan, isolate or release: all run by the agent, from here. */
function ThreatResponse({ s, manage }: { s: AgentSummary; manage: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [ask, setAsk] = useState<ResponseAction | null>(null)
  const capable = atLeast(s.agentVersion, THREAT_RESPONSE)
  const threats = s.defender?.activeThreats ?? 0
  const iso = s.isolation?.isolated ? s.isolation : null
  const run = useMutation({
    mutationFn: (a: ResponseAction) =>
      a === 'isolate' ? api.post(`/api/agents/${s.id}/isolate`)
        : a === 'unisolate' ? api.post(`/api/agents/${s.id}/unisolate`)
          : api.post(`/api/agents/${s.id}/commands`, { type: a === 'remove' ? 'defender-remove-threats' : 'defender-full-scan', argument: null }),
    onSuccess: () => { setAsk(null); notify(t('agents.queued')); void qc.invalidateQueries({ queryKey: ['agent', s.id] }); void qc.invalidateQueries({ queryKey: ['agents'] }) },
    onError: e => { setAsk(null); notify(e.message, 'error') },
  })
  const isolateButton = manage && capable && !iso
    ? <Button size="small" color="error" variant="outlined" startIcon={<BlockIcon />} onClick={() => setAsk('isolate')}>{t('agents.tr.isolate')}</Button>
    : undefined
  return (
    <Stack spacing={1.5}>
      {iso && <IsolatedBanner iso={iso} onRelease={manage ? () => setAsk('unisolate') : undefined} />}
      {s.defender && threats > 0 && <ActiveThreats def={s.defender} isolate={isolateButton} />}
      {manage && (
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
          <Button size="small" variant={threats > 0 ? 'contained' : 'outlined'} color="error" disabled={!capable || threats === 0} onClick={() => setAsk('remove')}>
            {t('agents.tr.remove')}
          </Button>
          <Button size="small" variant="outlined" onClick={() => setAsk('scan')}>{t('agents.tr.scan')}</Button>
          {!iso && <Button size="small" variant="outlined" color="error" startIcon={<BlockIcon />} disabled={!capable} onClick={() => setAsk('isolate')}>{t('agents.tr.isolate')}</Button>}
          {!capable && <Typography variant="caption" color="warning.main">{t('agents.tr.updateAgent', { v: THREAT_RESPONSE })}</Typography>}
        </Box>
      )}
      <ConfirmDialog open={!!ask} danger={ask === 'isolate' || ask === 'remove'} busy={run.isPending}
        title={ask ? t(`agents.tr.${ask}`) : ''} text={ask ? t(`agents.tr.confirm.${ask}`, { pc: s.machineName }) : ''}
        onConfirm={() => ask && run.mutate(ask)} onClose={() => setAsk(null)} />
    </Stack>
  )
}

/**
 * Pause this device's alerts while working on it (stopping or reinstalling the agent): otherwise a stopped agent on a
 * device that is still on raises a critical alert, and so does a protection turned off.
 */
function QuietAlerts({ s, manage }: { s: AgentSummary; manage: boolean }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const set = useMutation({
    mutationFn: (minutes: number) => api.post(`/api/agents/${s.id}/quiet`, { minutes }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['agent', s.id] }); void qc.invalidateQueries({ queryKey: ['agents'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (s.quietUntilUtc)
    return (
      <Alert severity="info" action={manage && <Button color="inherit" size="small" disabled={set.isPending} onClick={() => set.mutate(0)}>{t('agents.quiet.resume')}</Button>}>
        {t('agents.quiet.until', { date: fmtDate(s.quietUntilUtc, i18n.language), by: s.quietBy ?? '—' })}
      </Alert>
    )
  if (!manage) return null
  return (
    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
      <Typography variant="body2" color="text.secondary">{t('agents.quiet.pause')}</Typography>
      {[60, 240, 480].map(m => (
        <Button key={m} size="small" variant="outlined" disabled={set.isPending} onClick={() => set.mutate(m)}>{t(`agents.quiet.h${m}`)}</Button>
      ))}
      <Typography variant="caption" color="text.secondary">{t('agents.quiet.hint')}</Typography>
    </Box>
  )
}

/** A one-time code a technician types in "Install with ServerGuard" on this PC (the server decides who may get one). */
function InstallCode({ s }: { s: AgentSummary }) {
  const { t } = useTranslation()
  const [code, setCode] = useState<InstallCodeIssued | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const notify = useNotify()
  const get = useMutation({
    mutationFn: () => api.post<InstallCodeIssued>(`/api/install-codes/${s.id}`),
    onSuccess: setCode,
    onError: e => notify(e.message, 'error'),
  })
  useEffect(() => {
    if (!code) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [code])
  const left = code ? Math.max(0, Math.floor((new Date(code.expiresUtc).getTime() - now) / 1000)) : 0
  const shown = code ? `${code.code.slice(0, 3)} ${code.code.slice(3)}` : ''
  return (
    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
      <Button size="small" variant="outlined" startIcon={<KeyIcon />} disabled={get.isPending} onClick={() => get.mutate()}>{t('instCode.get')}</Button>
      <Typography variant="caption" color="text.secondary">{t('instCode.hint')}</Typography>
      {code && (
        <Dialog open onClose={() => setCode(null)} maxWidth="xs" fullWidth>
          <DialogTitle>{t('instCode.title', { machine: code.machine })}</DialogTitle>
          <DialogContent>
            <Typography sx={{ fontFamily: 'monospace', fontSize: 40, textAlign: 'center', direction: 'ltr', letterSpacing: 4 }}>{left > 0 ? shown : '—'}</Typography>
            <Typography align="center" color={left > 0 ? 'text.secondary' : 'error'}>
              {left > 0 ? t('instCode.left', { m: Math.floor(left / 60), s: String(left % 60).padStart(2, '0') }) : t('instCode.expired')}
            </Typography>
            <Alert severity="info" sx={{ mt: 2 }}>{t('instCode.only', { machine: code.machine })}</Alert>
          </DialogContent>
          <DialogActions><Button onClick={() => setCode(null)}>{t('common.close')}</Button></DialogActions>
        </Dialog>
      )}
    </Box>
  )
}

function IsolatedBanner({ iso, onRelease }: { iso: IsolationState; onRelease?: () => void }) {
  const { t, i18n } = useTranslation()
  return (
    <Alert severity="error" action={onRelease && <Button color="inherit" size="small" onClick={onRelease}>{t('agents.tr.unisolate')}</Button>}>
      <Box fontWeight={600}>{t('agents.tr.isolatedTitle')}</Box>
      <Box>{t('agents.tr.isolatedSince', { date: fmtDate(iso.since ?? undefined, i18n.language), by: iso.by ?? '—' })}</Box>
      {iso.allowed.length > 0 && <Box>{t('agents.tr.reachable')}: <span dir="ltr">{iso.allowed.join(', ')}</span></Box>}
    </Alert>
  )
}

/** The threats Defender found on the device and has not removed, each with its kind and what to do. */
function ActiveThreats({ def, isolate }: { def: DefenderStatus; isolate?: ReactNode }) {
  const { t, i18n } = useTranslation()
  return (
    <Box>
      <Typography variant="subtitle2" color="error.main" gutterBottom>{t('agents.activeThreats', { n: def.activeThreats })}</Typography>
      {!def.threats?.length ? <Alert severity="warning">{t('agents.threatsOldAgent')}</Alert> : (
        <Stack spacing={1.5} divider={<Divider flexItem />}>
          {def.threats.map(x => (
            <Box key={`${x.name}|${x.resource ?? ''}`}>
              <Typography variant="body2" fontWeight={600} sx={{ direction: 'ltr', textAlign: 'start', wordBreak: 'break-all' }}>{x.name}</Typography>
              <Typography variant="caption" color="text.secondary" component="div">
                {[x.severity && t('agents.threatSeverity', { s: t(`agents.sev.${x.severity}`, { defaultValue: x.severity }) }), x.detected && fmtDate(x.detected, i18n.language)].filter(Boolean).join(' · ')}
              </Typography>
              {x.resource && <Typography variant="caption" color="text.secondary" component="div" sx={{ direction: 'ltr', textAlign: 'start', wordBreak: 'break-all' }}>{x.resource}</Typography>}
              <Box sx={{ mt: 0.5 }}><ThreatGuide group="defender" type={x.category} active actions={ISOLATE_KINDS.has(x.category) ? isolate : undefined} /></Box>
            </Box>
          ))}
        </Stack>
      )}
    </Box>
  )
}

function EnrollDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const e = useQuery({ queryKey: ['enrollment'], queryFn: () => api.get<Enrollment>('/api/agents/enrollment') })
  const rotate = useMutation({ mutationFn: () => api.post('/api/agents/enrollment/rotate'), onSuccess: () => void qc.invalidateQueries({ queryKey: ['enrollment'] }) })
  const gpo = e.data && `$dir = "$env:TEMP\\sg"; New-Item -ItemType Directory -Force $dir | Out-Null
${e.data.thumbprint ? `[Net.ServicePointManager]::ServerCertificateValidationCallback = { param($s, $c) $c.GetCertHashString() -eq '${e.data.thumbprint}' }
` : ''}(New-Object Net.WebClient).DownloadFile("${e.data.download}", "$dir\\ServerGuard.Agent.exe")
& "$dir\\ServerGuard.Agent.exe" install --server ${e.data.server} --key ${e.data.key}${e.data.thumbprint ? ` --thumbprint ${e.data.thumbprint}` : ''}`
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{t('agents.addDevices')}</DialogTitle>
      <DialogContent>
        {e.isError && <Alert severity="error">{e.error.message}</Alert>}
        {e.data && (
          <Stack spacing={2} sx={{ mt: 1 }}>
            <Alert severity="info">{t('agents.enrollHelp')}</Alert>
            <Typography variant="subtitle2">1. {t('agents.step1')}</Typography>
            <CopyField value={e.data.download} />
            <Typography variant="subtitle2">2. {t('agents.step2')}</Typography>
            <CopyField value={e.data.command} />
            <Typography variant="subtitle2">{t('agents.gpoTitle')}</Typography>
            <Typography variant="body2" color="text.secondary">{t('agents.gpoHelp')}</Typography>
            <Box component="pre" sx={{ m: 0, p: 1.5, bgcolor: 'action.hover', borderRadius: 1, fontSize: 12, direction: 'ltr', textAlign: 'left', whiteSpace: 'pre-wrap' }}>{gpo}</Box>
            <Card variant="outlined"><CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="body2">{t('agents.key')}: <b style={{ direction: 'ltr' }}>{e.data.key}</b></Typography>
                <Button size="small" onClick={() => rotate.mutate()}>{t('agents.rotate')}</Button>
              </Stack>
              <Typography variant="caption" color="text.secondary">{t('agents.rotateHelp')}</Typography>
            </CardContent></Card>
          </Stack>
        )}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

