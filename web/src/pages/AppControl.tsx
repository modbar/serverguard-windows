import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Grid, IconButton,
  LinearProgress, MenuItem, Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, ToggleButton,
  ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import {
  api, type AppControlEventGroup, type AppControlMode, type AppControlOverview, type AppControlRuleKind, type AppControlRuleRequest, type AppControlSettings,
} from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

const modeColor: Record<AppControlMode, 'default' | 'info' | 'warning'> = { off: 'default', audit: 'info', enforce: 'warning' }
const fileName = (p: string) => p.split(/[\\/]/).pop() ?? p

export function AppControl() {
  const { t } = useTranslation()
  const ov = useQuery({ queryKey: ['appcontrol'], queryFn: () => api.get<AppControlOverview>('/api/appcontrol'), refetchInterval: 60_000 })
  const [tab, setTab] = useState(0)
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const tiles: [string, number, string][] = [
    ['ac.tile.inScope', d.inScope, 'text.primary'], ['ac.tile.audit', d.audit, 'info.main'], ['ac.tile.enforce', d.enforce, 'warning.main'],
    ['ac.tile.pending', d.pending, 'text.secondary'], ['ac.tile.errors', d.errors, 'error.main'], ['ac.tile.events', d.eventGroups, 'text.primary'],
  ]
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.appControl')}</Typography>
      <Alert severity="info">{t('ac.help')}</Alert>
      {!d.templateFound && <Alert severity="warning">{t('ac.noTemplate')}</Alert>}
      {d.buildError && <Alert severity="error" dir="ltr">{d.buildError}</Alert>}
      <Settings d={d} />
      <Grid container spacing={2}>
        {tiles.map(([k, v, c]) => (
          <Grid key={k} size={{ xs: 6, md: 2 }}>
            <Card><CardContent>
              <Typography variant="caption" color="text.secondary">{t(k)}</Typography>
              <Typography variant="h4" fontWeight={700} color={c}>{v}</Typography>
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
      <Tabs value={tab} onChange={(_, v: number) => setTab(v)}>
        <Tab label={t('ac.tabs.events')} /><Tab label={t('ac.tabs.rules', { count: d.rules.length })} /><Tab label={t('ac.tabs.devices')} />
      </Tabs>
      {tab === 0 && <Events />}
      {tab === 1 && <Rules d={d} />}
      {tab === 2 && <Devices d={d} />}
    </Stack>
  )
}

function Settings({ d }: { d: AppControlOverview }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [s, setS] = useState<AppControlSettings>(d.settings)
  const [confirmEnforce, setConfirmEnforce] = useState(false)
  useEffect(() => setS(d.settings), [d.settings])
  const machines = useMemo(() => d.devices.map(x => x.machine), [d.devices])
  const save = useMutation({
    mutationFn: () => api.put<AppControlSettings>('/api/appcontrol/settings', s),
    onSuccess: () => { setConfirmEnforce(false); notify(t('ac.saved')); void qc.invalidateQueries({ queryKey: ['appcontrol'] }) },
    onError: e => { setConfirmEnforce(false); notify(e.message, 'error') },
  })
  const build = useMutation({
    mutationFn: () => api.post('/api/appcontrol/build'),
    onSuccess: () => { notify(t('ac.built')); void qc.invalidateQueries({ queryKey: ['appcontrol'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const dirty = JSON.stringify(s) !== JSON.stringify(d.settings)
  const onSave = () => s.mode === 'enforce' && d.settings.mode !== 'enforce' ? setConfirmEnforce(true) : save.mutate()
  return (
    <Card><CardContent><Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
        <Typography fontWeight={600}>{t('ac.mode')}</Typography>
        <ToggleButtonGroup exclusive size="small" value={s.mode} onChange={(_, v: AppControlMode | null) => v && setS({ ...s, mode: v })}>
          <ToggleButton value="off">{t('ac.modes.off')}</ToggleButton>
          <ToggleButton value="audit">{t('ac.modes.audit')}</ToggleButton>
          <ToggleButton value="enforce" disabled={d.settings.mode === 'off'}>{t('ac.modes.enforce')}</ToggleButton>
        </ToggleButtonGroup>
        <Typography variant="body2" color="text.secondary" flex={1}>{t(`ac.modeHelp.${s.mode}`)}</Typography>
      </Stack>
      {s.mode === 'enforce' && (
        <Autocomplete multiple freeSolo size="small" options={machines} value={s.enforceOnly ?? []}
          onChange={(_, v) => setS({ ...s, enforceOnly: v })}
          renderInput={p => <TextField {...p} label={t('ac.pilot')} helperText={t('ac.pilotHelp')} />} />
      )}
      {s.mode !== 'off' && (
        <Autocomplete multiple freeSolo size="small" options={machines} value={s.excluded ?? []}
          onChange={(_, v) => setS({ ...s, excluded: v })}
          renderInput={p => <TextField {...p} label={t('ac.excluded')} />} />
      )}
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} flexWrap="wrap">
        <FormControlLabel control={<Switch checked={s.allowProgramFiles} onChange={e => setS({ ...s, allowProgramFiles: e.target.checked })} />} label={t('ac.programFiles')} />
        <FormControlLabel control={<Switch checked={s.useIsg} onChange={e => setS({ ...s, useIsg: e.target.checked })} />} label={t('ac.isg')} />
        <FormControlLabel control={<Switch checked={s.includeServers} onChange={e => setS({ ...s, includeServers: e.target.checked })} />} label={t('ac.servers')} />
      </Stack>
      {s.includeServers && <Alert severity="warning">{t('ac.serversWarn')}</Alert>}
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <Typography variant="body2" color="text.secondary" flex={1}>
          {d.policy ? t('ac.policyInfo', { version: d.policy.version, date: fmtDate(d.policy.builtUtc, i18n.language), by: d.policy.builtBy, count: d.policy.rules }) : t('ac.noPolicy')}
        </Typography>
        <Button disabled={build.isPending || !d.templateFound} onClick={() => build.mutate()}>{t('ac.buildNow')}</Button>
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={onSave}>{t('common.save')}</Button>
      </Stack>
      {(save.isPending || build.isPending) && <LinearProgress />}
    </Stack></CardContent>
      <ConfirmDialog open={confirmEnforce} danger title={t('ac.enforceTitle')} busy={save.isPending}
        text={t((s.enforceOnly ?? []).length > 0 ? 'ac.enforcePilotText' : 'ac.enforceText', { count: (s.enforceOnly ?? []).length })}
        onConfirm={() => save.mutate()} onClose={() => setConfirmEnforce(false)} />
    </Card>
  )
}

function Events() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [q, setQ] = useState('')
  const [blocked, setBlocked] = useState(false)
  const [clear, setClear] = useState(false)
  const ev = useQuery({
    queryKey: ['appcontrol-events', q, blocked],
    queryFn: () => api.get<AppControlEventGroup[]>(`/api/appcontrol/events?q=${encodeURIComponent(q)}&blocked=${blocked}`),
    refetchInterval: 60_000,
  })
  const allow = useMutation({
    mutationFn: (a: { key: string; kind: AppControlRuleKind }) => api.post('/api/appcontrol/rules/from-event', a),
    onSuccess: () => { notify(t('ac.allowed')); void qc.invalidateQueries({ queryKey: ['appcontrol'] }); void qc.invalidateQueries({ queryKey: ['appcontrol-events'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const wipe = useMutation({
    mutationFn: () => api.del('/api/appcontrol/events'),
    onSuccess: () => { setClear(false); void qc.invalidateQueries({ queryKey: ['appcontrol-events'] }); void qc.invalidateQueries({ queryKey: ['appcontrol'] }) },
    onError: e => { setClear(false); notify(e.message, 'error') },
  })
  const rows = ev.data ?? []
  return (
    <Stack spacing={1}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <TextField size="small" label={t('ac.search')} value={q} onChange={e => setQ(e.target.value)} sx={{ minWidth: 280 }} />
        <FormControlLabel control={<Switch checked={blocked} onChange={e => setBlocked(e.target.checked)} />} label={t('ac.blockedOnly')} />
        <Box flexGrow={1} />
        <Button color="inherit" disabled={rows.length === 0} onClick={() => setClear(true)}>{t('ac.clearEvents')}</Button>
      </Stack>
      <Alert severity="info" variant="outlined">{t('ac.eventsHelp')}</Alert>
      {ev.isError ? <QueryError error={ev.error} /> : !ev.data ? <LinearProgress /> : rows.length === 0 ? <Alert severity="success">{t('ac.noEvents')}</Alert> : (
        <TableContainer component={Card}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('ac.program')}</TableCell><TableCell>{t('ac.publisher')}</TableCell><TableCell>{t('ac.where')}</TableCell>
              <TableCell>{t('ac.times')}</TableCell><TableCell>{t('ac.lastSeen')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {rows.map(r => {
                const signed = !!r.publisher && !!r.issuerTbs
                return (
                  <TableRow key={r.key} hover>
                    <TableCell>
                      <Typography variant="body2" fontWeight={600} dir="ltr">{fileName(r.filePath)}</Typography>
                      <Typography variant="caption" color="text.secondary" dir="ltr" sx={{ wordBreak: 'break-all' }}>{r.filePath}</Typography>
                    </TableCell>
                    <TableCell>{r.publisher ? <span dir="ltr">{r.publisher}</span> : <Chip size="small" variant="outlined" label={t('ac.unsigned')} />}</TableCell>
                    <TableCell>
                      <Tooltip title={<span dir="ltr">{r.machines.join(', ')}{r.users.length > 0 && ` — ${r.users.join(', ')}`}</span>}>
                        <span>{t('ac.machinesN', { count: r.machines.length })} · {t('ac.usersN', { count: r.users.length })}</span>
                      </Tooltip>
                    </TableCell>
                    <TableCell>
                      {r.count}
                      {r.blocked > 0 && <Chip size="small" color="warning" sx={{ ml: 1 }} label={t('ac.blockedN', { count: r.blocked })} />}
                    </TableCell>
                    <TableCell>{fmtDate(r.lastSeen, i18n.language)}</TableCell>
                    <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                      {r.allowed ? <Chip size="small" color="success" label={t('ac.allowedChip')} /> : <>
                        {signed && <Button size="small" disabled={allow.isPending} onClick={() => allow.mutate({ key: r.key, kind: 'publisher' })}>{t('ac.allowPublisher')}</Button>}
                        {r.sha256 && <Button size="small" disabled={allow.isPending} onClick={() => allow.mutate({ key: r.key, kind: 'hash' })}>{t('ac.allowFile')}</Button>}
                      </>}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      <ConfirmDialog open={clear} title={t('ac.clearEvents')} text={t('ac.clearText')} busy={wipe.isPending} onConfirm={() => wipe.mutate()} onClose={() => setClear(false)} />
    </Stack>
  )
}

const emptyRule: AppControlRuleRequest = { kind: 'path', name: '' }

function Rules({ d }: { d: AppControlOverview }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [edit, setEdit] = useState<AppControlRuleRequest | null>(null)
  const [del, setDel] = useState<{ id: string; name: string } | null>(null)
  const done = () => void qc.invalidateQueries({ queryKey: ['appcontrol'] })
  const add = useMutation({
    mutationFn: (r: AppControlRuleRequest) => api.post('/api/appcontrol/rules', r),
    onSuccess: () => { setEdit(null); notify(t('ac.ruleAdded')); done() }, onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/api/appcontrol/rules/${id}`),
    onSuccess: () => { setDel(null); done() }, onError: e => { setDel(null); notify(e.message, 'error') },
  })
  const detail = (r: AppControlOverview['rules'][number]) => r.kind === 'publisher' ? `${r.publisher} (${r.issuer ?? ''})` : r.kind === 'hash' ? r.sha256 ?? r.sha1 : r.path
  return (
    <Stack spacing={1}>
      <Stack direction="row" spacing={1}>
        <Typography variant="body2" color="text.secondary" flex={1}>{t('ac.rulesHelp')}</Typography>
        <Button variant="contained" onClick={() => setEdit(emptyRule)}>{t('ac.addRule')}</Button>
      </Stack>
      {d.rules.length === 0 ? <Alert severity="info">{t('ac.noRules')}</Alert> : (
        <TableContainer component={Card}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('ac.name')}</TableCell><TableCell>{t('ac.kind')}</TableCell><TableCell>{t('ac.value')}</TableCell><TableCell>{t('ac.addedBy')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {d.rules.map(r => (
                <TableRow key={r.id} hover>
                  <TableCell>{r.name}{r.note && <Typography variant="caption" color="text.secondary" display="block" dir="ltr">{r.note}</Typography>}</TableCell>
                  <TableCell><Chip size="small" variant="outlined" label={t(`ac.kinds.${r.kind}`)} /></TableCell>
                  <TableCell><Typography variant="caption" dir="ltr" sx={{ wordBreak: 'break-all' }}>{detail(r)}</Typography></TableCell>
                  <TableCell><Typography variant="caption">{r.addedBy} · {fmtDate(r.addedUtc, i18n.language)}</Typography></TableCell>
                  <TableCell align="right"><IconButton size="small" onClick={() => setDel({ id: r.id, name: r.name })}><DeleteIcon fontSize="small" /></IconButton></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {edit && <RuleDialog value={edit} busy={add.isPending} onSave={r => add.mutate(r)} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} danger title={t('ac.deleteRule')} text={t('ac.deleteRuleText', { name: del?.name ?? '' })} busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}

function RuleDialog({ value, busy, onSave, onClose }: { value: AppControlRuleRequest; busy: boolean; onSave: (r: AppControlRuleRequest) => void; onClose: () => void }) {
  const { t } = useTranslation()
  const [r, setR] = useState(value)
  const f = (k: keyof AppControlRuleRequest) => ({
    value: r[k] ?? '', onChange: (e: React.ChangeEvent<HTMLInputElement>) => setR({ ...r, [k]: e.target.value }), slotProps: { htmlInput: { dir: 'ltr' } },
  })
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{t('ac.addRule')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField select label={t('ac.kind')} value={r.kind} onChange={e => setR({ ...r, kind: e.target.value as AppControlRuleKind })}
          helperText={t(`ac.kindHelp.${r.kind}`)}>
          {(['path', 'hash', 'publisher'] as const).map(k => <MenuItem key={k} value={k}>{t(`ac.kinds.${k}`)}</MenuItem>)}
        </TextField>
        <TextField label={t('ac.name')} value={r.name} onChange={e => setR({ ...r, name: e.target.value })} />
        {r.kind === 'path' && <TextField label={t('ac.path')} placeholder="%OSDRIVE%\Apps\Accounting\*" helperText={t('ac.pathHelp')} {...f('path')} />}
        {r.kind === 'hash' && <TextField label="SHA-256" {...f('sha256')} />}
        {r.kind === 'publisher' && <>
          <TextField label={t('ac.publisher')} placeholder="O=Contoso Ltd, ..." {...f('publisher')} />
          <TextField label={t('ac.issuer')} {...f('issuer')} />
          <TextField label={t('ac.issuerTbs')} helperText={t('ac.issuerTbsHelp')} {...f('issuerTbs')} />
        </>}
        <TextField label={t('ac.note')} value={r.note ?? ''} onChange={e => setR({ ...r, note: e.target.value })} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={busy || !r.name.trim()} onClick={() => onSave(r)}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function Devices({ d }: { d: AppControlOverview }) {
  const { t, i18n } = useTranslation()
  if (d.devices.length === 0) return <Alert severity="info">{t('ac.noDevices')}</Alert>
  return (
    <TableContainer component={Card}>
      <Table size="small">
        <TableHead><TableRow>
          <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('ac.wanted')}</TableCell><TableCell>{t('ac.applied')}</TableCell><TableCell>{t('ac.state')}</TableCell>
        </TableRow></TableHead>
        <TableBody>
          {d.devices.map(r => (
            <TableRow key={r.agentId} hover>
              <TableCell>
                <Stack direction="row" spacing={1} alignItems="center">
                  <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: r.online ? 'success.main' : 'text.disabled' }} />
                  <span>{r.machine}</span>
                  {r.isServer && <Chip size="small" variant="outlined" label={t('bl.server')} />}
                </Stack>
                <Typography variant="caption" color="text.secondary">{r.os} {r.reportedUtc && `· ${fmtDate(r.reportedUtc, i18n.language)}`}</Typography>
              </TableCell>
              <TableCell><Chip size="small" color={modeColor[r.wanted]} label={t(`ac.modes.${r.wanted}`)} /></TableCell>
              <TableCell>{r.applied ? <Chip size="small" variant="outlined" color={modeColor[r.applied]} label={t(`ac.modes.${r.applied}`)} /> : '—'}</TableCell>
              <TableCell>
                {r.supported === false ? <Chip size="small" label={t('ac.unsupported')} />
                  : r.error ? <Typography variant="caption" color="error" dir="ltr">{r.error}</Typography>
                  : r.rebootNeeded ? <Chip size="small" color="warning" label={t('ac.reboot')} />
                  : r.upToDate ? <Chip size="small" color="success" variant="outlined" label={t('ac.upToDate')} />
                  : <Chip size="small" label={t('ac.waiting')} />}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </TableContainer>
  )
}
