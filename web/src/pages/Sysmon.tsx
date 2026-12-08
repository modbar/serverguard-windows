import { useEffect, useMemo, useRef, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, FormControlLabel, Grid, LinearProgress, Link, Radio, RadioGroup, Stack, Switch,
  Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import { ApiError, api, SYSMON_RULES, type SysmonBinary, type SysmonDeviceRow, type SysmonOverview, type SysmonSettings } from '../api'
import { ConfirmDialog, CopyField, QueryError, fmtDate, useNotify } from '../components/common'

const sevColor = { critical: 'error', high: 'warning', medium: 'info' } as const

export function Sysmon() {
  const { t } = useTranslation()
  const ov = useQuery({ queryKey: ['sysmon'], queryFn: () => api.get<SysmonOverview>('/api/sysmon'), refetchInterval: 30000 })
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const tiles: [string, number, string][] = [
    ['tel.tile.scope', d.inScope, 'text.primary'],
    ['tel.tile.installed', d.installed, 'text.primary'],
    ['tel.tile.running', d.running, d.running < d.installed ? 'warning.main' : 'success.main'],
    ['tel.tile.outdated', d.outdated, d.outdated > 0 ? 'warning.main' : 'text.secondary'],
    ['tel.tile.errors', d.errors, d.errors > 0 ? 'error.main' : 'text.secondary'],
    ['tel.tile.wazuh', d.wazuhForwarding, 'text.primary'],
  ]
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.sysmon')}</Typography>
      <Alert severity="info">{t('tel.help')}</Alert>
      <Grid container spacing={2}>
        {tiles.map(([k, v, c]) => (
          <Grid key={k} size={{ xs: 6, md: 2 }}>
            <Card><CardContent>
              <Typography variant="caption" color="text.secondary">{t(k)}</Typography>
              <Typography variant="h4" fontWeight={700} color={c}>{v}</Typography>
              {k === 'tel.tile.wazuh' && <Typography variant="caption" color="text.secondary">{t('tel.wazuhOf', { n: d.wazuhInstalled })}</Typography>}
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
      <Binary b={d.binary} />
      <Settings d={d} />
      <Detections d={d} />
      <Wazuh d={d} />
      <Devices rows={d.devices} />
    </Stack>
  )
}

/** Raw-body PUT (fetch has no upload progress, and the file is small). */
async function uploadFile(file: File): Promise<SysmonBinary> {
  const res = await fetch(`/api/sysmon/binary?fileName=${encodeURIComponent(file.name)}`, {
    method: 'PUT', credentials: 'include', headers: { 'Content-Type': 'application/octet-stream' }, body: file,
  })
  if (!res.ok) {
    let msg = res.statusText
    try { msg = (await res.json()).error ?? msg } catch { /* not json */ }
    throw new ApiError(res.status, msg)
  }
  return res.json() as Promise<SysmonBinary>
}

function Binary({ b }: { b?: SysmonBinary | null }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const done = (x: SysmonBinary) => { notify(t('tel.bin.stored', { version: x.version })); void qc.invalidateQueries({ queryKey: ['sysmon'] }) }
  const upload = useMutation({ mutationFn: uploadFile, onSuccess: done, onError: e => notify(e.message, 'error') })
  const download = useMutation({ mutationFn: () => api.post<SysmonBinary>('/api/sysmon/binary/download'), onSuccess: done, onError: e => notify(e.message, 'error') })
  const busy = upload.isPending || download.isPending
  return (
    <Card><CardContent><Stack spacing={1}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <Typography fontWeight={600} flex={1}>{t('tel.bin.title')}</Typography>
        <Button disabled={busy} onClick={() => download.mutate()}>{t('tel.bin.download')}</Button>
        <Button variant="outlined" disabled={busy} onClick={() => input.current?.click()}>{t('tel.bin.upload')}</Button>
        <input ref={input} type="file" hidden accept=".exe,.zip" onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; if (f) upload.mutate(f) }} />
      </Stack>
      {busy && <LinearProgress />}
      {b ? (
        <Typography variant="body2">
          <b dir="ltr">Sysmon64.exe {b.version}</b> — {t('tel.bin.signed', { signer: b.signer.split(',')[0].replace('CN=', '') })} · {t('tel.bin.added', { date: fmtDate(b.addedUtc, i18n.language), by: b.addedBy })}
          <Typography component="span" variant="caption" color="text.secondary" dir="ltr" display="block">SHA-256 {b.sha256}</Typography>
        </Typography>
      ) : <Alert severity="warning">{t('tel.bin.none')}</Alert>}
      <Typography variant="caption" color="text.secondary">{t('tel.bin.help')}</Typography>
    </Stack></CardContent></Card>
  )
}

function Settings({ d }: { d: SysmonOverview }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [s, setS] = useState<SysmonSettings>(d.settings)
  const [confirm, setConfirm] = useState(false)
  useEffect(() => setS(d.settings), [d.settings])
  const machines = useMemo(() => d.devices.map(x => x.machine), [d.devices])
  const save = useMutation({
    mutationFn: () => api.put<SysmonSettings>('/api/sysmon/settings', s),
    onSuccess: () => { setConfirm(false); notify(t('tel.saved')); void qc.invalidateQueries({ queryKey: ['sysmon'] }) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const dirty = JSON.stringify(s) !== JSON.stringify(d.settings)
  const risky = (s.enabled && !d.settings.enabled) || (s.takeOver && !d.settings.takeOver)
  const custom = s.customConfig != null
  const list = (key: 'only' | 'excluded', label: string, help?: string) => (
    <Autocomplete multiple freeSolo size="small" options={machines} value={s[key] ?? []} onChange={(_, v) => setS({ ...s, [key]: v })}
      renderInput={p => <TextField {...p} label={label} helperText={help} />} />
  )
  const sw = (key: 'enabled' | 'includeServers' | 'takeOver' | 'forwardToWazuh' | 'detect', label: string) => (
    <FormControlLabel control={<Switch checked={s[key]} onChange={e => setS({ ...s, [key]: e.target.checked })} />} label={label} />
  )
  const muted = s.mutedRules ?? []
  return (
    <Card><CardContent><Stack spacing={2}>
      <Typography fontWeight={600}>{t('tel.settings')}</Typography>
      {sw('enabled', t('tel.enabled'))}
      {!d.binary && s.enabled && <Alert severity="warning">{t('tel.bin.none')}</Alert>}
      {list('only', t('tel.pilot'), t('tel.pilotHelp'))}
      {list('excluded', t('ac.excluded'), t('tel.excludedHelp'))}
      {sw('includeServers', t('tel.servers'))}
      {sw('takeOver', t('tel.takeOver'))}
      {sw('detect', t('tel.detect'))}
      {sw('forwardToWazuh', t('tel.forward'))}

      <Box>
        <Typography variant="body2" fontWeight={600}>{t('tel.config')}</Typography>
        <RadioGroup row value={custom ? 'custom' : 'baseline'} onChange={e => setS({ ...s, customConfig: e.target.value === 'custom' ? (d.settings.customConfig ?? '') : null })}>
          <FormControlLabel value="baseline" control={<Radio size="small" />} label={t('tel.baseline')} />
          <FormControlLabel value="custom" control={<Radio size="small" />} label={t('tel.custom')} />
        </RadioGroup>
        <Typography variant="caption" color="text.secondary">
          {t('tel.configHelp')} <Link href="/api/sysmon/baseline" target="_blank" rel="noopener">{t('tel.viewBaseline')}</Link>
        </Typography>
      </Box>
      {custom && <TextField multiline minRows={6} maxRows={20} size="small" value={s.customConfig ?? ''} placeholder={'<Sysmon schemaversion="4.90">…'}
        onChange={e => setS({ ...s, customConfig: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr', style: { fontFamily: 'monospace', fontSize: 12 } } }} />}
      {d.configMissing.length > 0 && <Alert severity="warning">{t('tel.configMissing', { list: d.configMissing.join(', ') })}</Alert>}

      <TextField size="small" label={t('tel.wazuhManager')} helperText={t('tel.wazuhManagerHelp')} value={s.wazuhManager ?? ''}
        onChange={e => setS({ ...s, wazuhManager: e.target.value || null })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
      <Autocomplete multiple freeSolo size="small" options={[]} value={s.allowLsass ?? []} onChange={(_, v) => setS({ ...s, allowLsass: v })}
        renderInput={p => <TextField {...p} label={t('tel.allowLsass')} helperText={t('tel.allowLsassHelp')} />} />
      <Box>
        <Typography variant="body2" fontWeight={600}>{t('tel.muted')}</Typography>
        <Typography variant="caption" color="text.secondary" display="block" mb={0.5}>{t('tel.mutedHelp')}</Typography>
        <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
          {SYSMON_RULES.map(r => {
            const off = muted.includes(r)
            return <Chip key={r} size="small" label={t(`tel.rule.${r}.label`)} color={off ? 'default' : 'primary'} variant={off ? 'outlined' : 'filled'}
              sx={off ? { textDecoration: 'line-through' } : undefined}
              onClick={() => setS({ ...s, mutedRules: off ? muted.filter(x => x !== r) : [...muted, r] })} />
          })}
        </Stack>
      </Box>
      <Stack direction="row" spacing={1} justifyContent="flex-end">
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => risky ? setConfirm(true) : save.mutate()}>{t('common.save')}</Button>
      </Stack>
      {save.isPending && <LinearProgress />}
    </Stack></CardContent>
      <ConfirmDialog open={confirm} title={t('tel.confirmTitle')} busy={save.isPending} text={t('tel.confirmText')}
        onConfirm={() => save.mutate()} onClose={() => setConfirm(false)} />
    </Card>
  )
}

function Detections({ d }: { d: SysmonOverview }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [clear, setClear] = useState(false)
  const [rule, setRule] = useState<string | null>(null)
  const del = useMutation({
    mutationFn: () => api.del('/api/sysmon/hits'),
    onSuccess: () => { setClear(false); void qc.invalidateQueries({ queryKey: ['sysmon'] }) },
    onError: e => { setClear(false); notify(e.message, 'error') },
  })
  const hits = rule ? d.hits.filter(h => h.hit.rule === rule) : d.hits
  return (
    <Card><CardContent><Stack spacing={1}>
      <Stack direction="row" alignItems="center" spacing={1}>
        <Typography fontWeight={600} flex={1}>{t('tel.hits', { count: d.hits.length })}</Typography>
        {d.hits.length > 0 && <Button color="error" onClick={() => setClear(true)}>{t('ac.clearEvents')}</Button>}
      </Stack>
      {d.hits.length === 0 && <Typography variant="body2" color="text.secondary">{t('tel.noHits')}</Typography>}
      {d.rules.length > 0 && (
        <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
          {d.rules.map(r => (
            <Tooltip key={r.rule} title={t(`tel.rule.${r.rule}.help`, { defaultValue: r.rule })}>
              <Chip size="small" color={sevColor[r.severity]} variant={rule === r.rule ? 'filled' : 'outlined'} onClick={() => setRule(rule === r.rule ? null : r.rule)}
                label={`${t(`tel.rule.${r.rule}.label`, { defaultValue: r.rule })}: ${r.count} · ${t('tel.onPcs', { n: r.machines })}`} />
            </Tooltip>
          ))}
        </Stack>
      )}
      {hits.length > 0 && (
        <TableContainer sx={{ maxHeight: 480 }}><Table size="small" stickyHeader>
          <TableHead><TableRow>
            <TableCell>{t('tel.col.time')}</TableCell><TableCell>{t('tel.col.pc')}</TableCell><TableCell>{t('tel.col.rule')}</TableCell>
            <TableCell>{t('tel.col.what')}</TableCell><TableCell>{t('tel.col.user')}</TableCell>
          </TableRow></TableHead>
          <TableBody>{hits.map((h, i) => (
            <TableRow key={i}>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(h.hit.at, i18n.language)}</TableCell>
              <TableCell dir="ltr">{h.machine}</TableCell>
              <TableCell><Chip size="small" color={sevColor[h.hit.severity]} label={t(`tel.rule.${h.hit.rule}.label`, { defaultValue: h.hit.rule })} /></TableCell>
              <TableCell sx={{ maxWidth: 520 }}>
                <Typography variant="body2" dir="ltr" sx={{ fontFamily: 'monospace', fontSize: 12, wordBreak: 'break-all' }}>{h.hit.detail ?? h.hit.image}</Typography>
                {h.hit.parent && <Typography variant="caption" color="text.secondary" dir="ltr" display="block">{t('tel.parent')}: {h.hit.parent}</Typography>}
              </TableCell>
              <TableCell dir="ltr">{h.hit.user ?? ''}</TableCell>
            </TableRow>
          ))}</TableBody>
        </Table></TableContainer>
      )}
    </Stack></CardContent>
      <ConfirmDialog open={clear} title={t('ac.clearEvents')} text={t('tel.clearText')} busy={del.isPending} onConfirm={() => del.mutate()} onClose={() => setClear(false)} />
    </Card>
  )
}

function Wazuh({ d }: { d: SysmonOverview }) {
  const { t } = useTranslation()
  const host = d.settings.wazuhManager
  const args = `WAZUH_MANAGER="${host ?? 'WAZUH-SERVER'}" WAZUH_AGENT_GROUP="default"`
  const missing = d.devices.filter(x => x.report && !x.report.wazuhInstalled).length
  return (
    <Card><CardContent><Stack spacing={1}>
      <Typography fontWeight={600}>{t('tel.wazuh.title')}</Typography>
      <Typography variant="body2">{t('tel.wazuh.help')}</Typography>
      <Typography variant="body2" fontWeight={600}>1. {t('tel.wazuh.step1')}</Typography>
      <Typography variant="body2" color="text.secondary">{t('tel.wazuh.step1Help')}</Typography>
      <Box dir="ltr"><CopyField value={args} /></Box>
      {!host && <Typography variant="caption" color="warning.main">{t('tel.wazuh.noHost')}</Typography>}
      <Link component={RouterLink} to="/software" variant="body2">{t('tel.wazuh.toSoftware')}</Link>
      <Typography variant="body2" fontWeight={600}>2. {t('tel.wazuh.step2')}</Typography>
      <Typography variant="body2" color="text.secondary">{t('tel.wazuh.step2Help')}</Typography>
      <Typography variant="body2" fontWeight={600}>3. {t('tel.wazuh.step3')}</Typography>
      <Typography variant="body2" color="text.secondary">{t('tel.wazuh.step3Help')} <Link component={RouterLink} to="/settings">{t('tel.wazuh.toSettings')}</Link></Typography>
      {missing > 0 && <Alert severity="info">{t('tel.wazuh.missing', { n: missing })}</Alert>}
    </Stack></CardContent></Card>
  )
}

function Devices({ rows }: { rows: SysmonDeviceRow[] }) {
  const { t, i18n } = useTranslation()
  const yes = (b?: boolean) => b ? '✓' : '—'
  return (
    <Card><CardContent>
      <Typography fontWeight={600} gutterBottom>{t('tel.devices', { count: rows.length })}</Typography>
      <TableContainer><Table size="small">
        <TableHead><TableRow>
          <TableCell>{t('tel.col.pc')}</TableCell><TableCell>{t('tel.col.wanted')}</TableCell><TableCell>{t('tel.col.sysmon')}</TableCell>
          <TableCell>{t('tel.col.state')}</TableCell><TableCell>Wazuh</TableCell><TableCell>{t('tel.col.hits')}</TableCell><TableCell>{t('tel.col.reported')}</TableCell>
        </TableRow></TableHead>
        <TableBody>{rows.map(r => {
          const rep = r.report
          return (
            <TableRow key={r.agentId}>
              <TableCell>
                <Typography variant="body2" dir="ltr">{r.machine}</Typography>
                <Typography variant="caption" color={r.online ? 'success.main' : 'text.secondary'}>{r.online ? t('tel.online') : t('tel.offline')}</Typography>
              </TableCell>
              <TableCell>{yes(r.wanted)}</TableCell>
              <TableCell dir="ltr">{rep?.installed ? `${rep.version ?? '?'}${rep.running ? '' : ` (${t('tel.stopped')})`}` : '—'}</TableCell>
              <TableCell>
                {rep?.error ? <Typography variant="caption" color="error.main">{rep.error}</Typography>
                  : !rep ? <Typography variant="caption" color="text.secondary">{t('tel.noReport')}</Typography>
                  : <Chip size="small" color={r.upToDate ? 'success' : 'warning'} label={r.upToDate ? t('tel.upToDate') : t('tel.pending')} />}
              </TableCell>
              <TableCell>{rep ? `${yes(rep.wazuhInstalled)}${rep.wazuhInstalled ? ` · ${rep.wazuhForwarding ? t('tel.forwarding') : t('tel.notForwarding')}` : ''}` : '—'}</TableCell>
              <TableCell>{r.hits || ''}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{r.reportedUtc ? fmtDate(r.reportedUtc, i18n.language) : '—'}</TableCell>
            </TableRow>
          )
        })}</TableBody>
      </Table></TableContainer>
    </CardContent></Card>
  )
}
