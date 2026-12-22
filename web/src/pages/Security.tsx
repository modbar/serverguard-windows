import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, FormControlLabel, Grid, IconButton, LinearProgress, MenuItem,
  Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, Typography,
} from '@mui/material'
import ShieldIcon from '@mui/icons-material/Shield'
import BlockIcon from '@mui/icons-material/Block'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import CheckIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Error'
import type { Me } from '../api'
import {
  api, type BlockedIp, type DefenderOverview, type Detection, type FimStatus, type FirewallProfile, type Operation,
  type SecurityOverview, type SecuritySettings, type ThreatInfo,
} from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'
import { OperationDialog } from '../components/OperationDialog'
import { ThreatGuide } from '../components/ThreatGuide'

const sevColor = (s: string) => (s === 'critical' ? 'error' : s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'info')

export function Security({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const manage = me.roles.some(r => r === 'SuperAdmin' || r === 'SecurityOperator')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.security')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        {['overview', 'detections', 'defender', 'firewall', 'ransomware', 'integrity', 'settings'].map(k => <Tab key={k} label={t(`sec.tab.${k}`)} />)}
      </Tabs>
      {tab === 0 && <Overview />}
      {tab === 1 && <Detections />}
      {tab === 2 && <Defender manage={manage} />}
      {tab === 3 && <Firewall manage={manage} />}
      {tab === 4 && <Ransomware manage={manage} />}
      {tab === 5 && <Integrity manage={manage} />}
      {tab === 6 && <Settings manage={manage} />}
    </Stack>
  )
}

function Check({ ok, label, detail }: { ok: boolean; label: string; detail?: string }) {
  return (
    <Stack direction="row" spacing={1} alignItems="center">
      {ok ? <CheckIcon color="success" /> : <ErrorIcon color="error" />}
      <Box><Typography variant="body2">{label}</Typography>{detail && <Typography variant="caption" color="text.secondary">{detail}</Typography>}</Box>
    </Stack>
  )
}

function Overview() {
  const { t, i18n } = useTranslation()
  const o = useQuery({ queryKey: ['sec-overview'], queryFn: () => api.get<SecurityOverview>('/api/security/overview'), refetchInterval: 30_000 })
  if (o.isError) return <QueryError error={o.error} />
  if (!o.data) return <LinearProgress />
  const d = o.data
  return (
    <Stack spacing={2}>
      <Alert severity="info" icon={<ShieldIcon />}>{t('sec.layers')}</Alert>
      {!d.eventLog.available && <Alert severity="warning">{t('sec.eventLogUnavailable')} <small style={{ direction: 'ltr' }}>{d.eventLog.error}</small></Alert>}
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Typography fontWeight={600} gutterBottom>{t('sec.status')}</Typography>
            <Stack spacing={1}>
              <Check ok={d.eventLog.available} label={t('sec.chkEvents')} detail={fmtDate(d.eventLog.lastPoll, i18n.language)} />
              <Check ok={d.firewall.length > 0 && d.firewall.every(p => p.enabled)} label={t('sec.chkFirewall')}
                detail={d.firewall.map(p => `${p.name}: ${p.enabled ? 'on' : 'OFF'}`).join(' · ')} />
              <Check ok={d.canaries > 0} label={t('sec.chkCanaries')} detail={`${d.canaries}`} />
              <Check ok={!!d.integrity?.baselineUtc && d.integrity.changes === 0} label={t('sec.chkIntegrity')}
                detail={d.integrity ? `${d.integrity.files} ${t('sec.files')} · ${d.integrity.changes} ${t('sec.changes')}` : undefined} />
            </Stack>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Typography fontWeight={600} gutterBottom>{t('sec.last24h')}</Typography>
            <Typography variant="h4" color={d.critical24h > 0 ? 'error.main' : 'success.main'}>{d.critical24h}</Typography>
            <Typography variant="caption" color="text.secondary">{t('sec.highCritical')}</Typography>
            <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ mt: 1 }}>
              {Object.entries(d.last24h).map(([k, v]) => <Chip key={k} size="small" label={`${t(`sec.kind.${k}`, { defaultValue: k })}: ${v}`} />)}
              <Chip size="small" icon={<BlockIcon />} label={`${t('sec.blockedIps')}: ${d.blockedIps}`} />
            </Stack>
          </CardContent></Card>
        </Grid>
      </Grid>
      {d.ransomBlocks.length > 0 && (
        <Alert severity="error">{t('sec.ransomBlocked', { users: d.ransomBlocks.map(b => b.user).join(', ') })}</Alert>
      )}
    </Stack>
  )
}

function Detections() {
  const { t, i18n } = useTranslation()
  const list = useQuery({ queryKey: ['detections'], queryFn: () => api.get<Detection[]>('/api/security/detections?take=500'), refetchInterval: 30_000 })
  const [sev, setSev] = useState('all')
  const rows = (list.data ?? []).filter(d => sev === 'all' || d.severity === sev)
  return (
    <Stack spacing={2}>
      <TextField select size="small" value={sev} onChange={e => setSev(e.target.value)} sx={{ width: 200 }}>
        {['all', 'critical', 'high', 'medium', 'low'].map(s => <MenuItem key={s} value={s}>{t(`sec.sev.${s}`)}</MenuItem>)}
      </TextField>
      {list.isError && <QueryError error={list.error} />}
      <Card>
        <TableContainer sx={{ maxHeight: 600 }}>
          <Table size="small" stickyHeader>
            <TableHead><TableRow>
              <TableCell>{t('audit.time')}</TableCell><TableCell>{t('sec.severity')}</TableCell><TableCell>{t('sec.what')}</TableCell><TableCell>{t('sec.source')}</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {rows.map(d => (
                <TableRow key={d.id} hover>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(d.time, i18n.language)}</TableCell>
                  <TableCell><Chip size="small" color={sevColor(d.severity)} label={t(`sec.sev.${d.severity}`)} /></TableCell>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>{d.title}</Typography><Typography variant="caption" color="text.secondary">{d.detail}</Typography>
                    <ThreatGuide group="detection" type={d.kind} active={d.severity === 'critical'} />
                  </TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{d.sourceIp ?? d.user}</TableCell>
                </TableRow>
              ))}
              {list.data && rows.length === 0 && <TableRow><TableCell colSpan={4} align="center">{t('sec.noDetections')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Stack>
  )
}

function Defender({ manage }: { manage: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const d = useQuery({ queryKey: ['defender'], queryFn: () => api.get<{ status: DefenderOverview; threats: ThreatInfo[]; recommendedAsr: Record<string, string> }>('/api/security/defender') })
  const [op, setOp] = useState<{ id: string; title: string } | null>(null)
  const [asrBlock, setAsrBlock] = useState(false)
  const [cfa, setCfa] = useState('AuditMode')
  const start = useMutation({
    mutationFn: (x: { url: string; title: string }) => api.post<Operation>(x.url).then(o => ({ o, title: x.title })),
    onSuccess: r => setOp({ id: r.o.id, title: r.title }),
    onError: e => notify(e.message, 'error'),
  })
  const harden = useMutation({
    mutationFn: () => api.post('/api/security/defender/harden', { asrBlock, controlledFolderAccess: cfa }),
    onSuccess: () => { notify(t('sec.hardened')); void qc.invalidateQueries({ queryKey: ['defender'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (d.isError) return <QueryError error={d.error} />
  if (!d.data) return <LinearProgress />
  const s = d.data.status
  if (!s.available) return <Alert severity="warning">{t('sec.noDefender')} {s.error}</Alert>
  return (
    <Stack spacing={2}>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Typography fontWeight={600} gutterBottom>{t('sec.thisServer')}</Typography>
            <Stack spacing={1}>
              <Check ok={s.realTimeProtection} label={t('sec.rt')} />
              <Check ok={s.behaviorMonitor} label={t('sec.behavior')} />
              <Check ok={s.signatureAgeDays <= 2} label={t('sec.signatures')} detail={`${s.signatureVersion} · ${t('agents.sigAge', { n: s.signatureAgeDays })}`} />
              <Check ok={s.tamperProtected} label={t('sec.tamper')} />
              <Check ok={s.cloudProtection === 'Advanced'} label={t('sec.cloudProt')} detail={s.cloudProtection} />
              <Check ok={s.pua === 'Enabled'} label="PUA" detail={s.pua} />
              <Check ok={s.networkProtection === 'Enabled'} label={t('sec.netProt')} detail={s.networkProtection} />
              <Check ok={s.asrRulesEnabled >= 10} label={t('sec.asr')} detail={`${s.asrRulesEnabled} / ${Object.keys(d.data.recommendedAsr).length}`} />
              <Typography variant="caption" color="text.secondary">{t('sec.lastScan')}: {fmtDate(s.quickScanEnd, i18n.language)}</Typography>
            </Stack>
            {manage && (
              <Stack direction="row" spacing={1} sx={{ mt: 2 }} flexWrap="wrap" useFlexGap>
                <Button variant="outlined" onClick={() => start.mutate({ url: '/api/security/defender/scan', title: t('sec.quickScan') })}>{t('sec.quickScan')}</Button>
                <Button variant="outlined" onClick={() => start.mutate({ url: '/api/security/defender/scan?full=true', title: t('sec.fullScan') })}>{t('sec.fullScan')}</Button>
                <Button variant="outlined" onClick={() => start.mutate({ url: '/api/security/defender/update', title: t('sec.update') })}>{t('sec.update')}</Button>
              </Stack>
            )}
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Typography fontWeight={600} gutterBottom>{t('sec.hardenTitle')}</Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('sec.hardenHelp')}</Typography>
            <FormControlLabel control={<Switch checked={asrBlock} onChange={e => setAsrBlock(e.target.checked)} />} label={t('sec.asrBlock')} />
            <TextField select fullWidth size="small" label={t('sec.cfa')} value={cfa} onChange={e => setCfa(e.target.value)} sx={{ my: 2 }}>
              <MenuItem value="AuditMode">{t('sec.cfaAudit')}</MenuItem><MenuItem value="Enabled">{t('sec.cfaOn')}</MenuItem><MenuItem value="Disabled">{t('sec.cfaOff')}</MenuItem>
            </TextField>
            {manage && <Button variant="contained" disabled={harden.isPending} onClick={() => harden.mutate()}>{t('sec.applyHardening')}</Button>}
          </CardContent></Card>
        </Grid>
      </Grid>
      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('sec.threats')} ({d.data.threats.length})</Typography>
        <Box sx={{ overflowX: 'auto' }}><Table size="small"><TableBody>
          {d.data.threats.map(x => (
            <TableRow key={`${x.threatId}-${x.detected}`}>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(x.detected, i18n.language)}</TableCell>
              <TableCell><Box sx={{ direction: 'ltr', textAlign: 'start' }}>{x.name}</Box><ThreatGuide group="defender" type={x.category} active={!x.resolved} /></TableCell>
              <TableCell>{x.severity}</TableCell>
              <TableCell sx={{ direction: 'ltr', fontSize: 12, wordBreak: 'break-all', minWidth: 220 }}>{x.resources.slice(0, 2).join(', ')}</TableCell>
              <TableCell><Chip size="small" color={x.resolved ? 'success' : 'error'} label={x.resolved ? t('sec.resolved') : t('sec.active')} /></TableCell>
            </TableRow>
          ))}
          {d.data.threats.length === 0 && <TableRow><TableCell>{t('sec.noThreats')}</TableCell></TableRow>}
        </TableBody></Table></Box>
      </CardContent></Card>
      <OperationDialog id={op?.id ?? null} title={op?.title ?? ''} onClose={() => { setOp(null); void d.refetch() }} />
    </Stack>
  )
}

function Firewall({ manage }: { manage: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const fw = useQuery({ queryKey: ['firewall'], queryFn: () => api.get<{ profiles: FirewallProfile[]; blocked: BlockedIp[] }>('/api/security/firewall') })
  const [f, setF] = useState({ ip: '', reason: '', hours: 0 })
  const [unblock, setUnblock] = useState<string | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['firewall'] })
  const enable = useMutation({ mutationFn: () => api.post('/api/security/firewall/enable'), onSuccess: () => { notify(t('sec.fwEnabled')); refresh() }, onError: e => notify(e.message, 'error') })
  const block = useMutation({
    mutationFn: () => api.post('/api/security/firewall/block', { ip: f.ip, reason: f.reason || null, hours: f.hours || null }),
    onSuccess: () => { notify(t('sec.blocked')); setF({ ip: '', reason: '', hours: 0 }); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({ mutationFn: (ip: string) => api.del(`/api/security/firewall/block?ip=${encodeURIComponent(ip)}`), onSuccess: () => { setUnblock(null); refresh() } })
  if (fw.isError) return <QueryError error={fw.error} />
  if (!fw.data) return <LinearProgress />
  return (
    <Stack spacing={2}>
      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('sec.profiles')}</Typography>
        <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap>
          {fw.data.profiles.map(p => <Check key={p.name} ok={p.enabled} label={p.name} detail={`in: ${p.defaultInbound ?? '?'} · log: ${p.logBlocked ? 'on' : 'off'}`} />)}
        </Stack>
        {manage && fw.data.profiles.some(p => !p.enabled) && <Button sx={{ mt: 2 }} variant="contained" onClick={() => enable.mutate()}>{t('sec.enableFw')}</Button>}
      </CardContent></Card>
      <Card><CardContent>
        <Typography fontWeight={600}>{t('sec.blocklist')}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('sec.blocklistHelp')}</Typography>
        {manage && (
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} sx={{ mb: 2 }}>
            <TextField size="small" label="IP / CIDR" value={f.ip} onChange={e => setF({ ...f, ip: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            <TextField size="small" label={t('sec.reason')} value={f.reason} onChange={e => setF({ ...f, reason: e.target.value })} />
            <TextField size="small" type="number" label={t('sec.hours')} value={f.hours} onChange={e => setF({ ...f, hours: Number(e.target.value) })} sx={{ width: 140 }} />
            <Button variant="contained" color="error" startIcon={<BlockIcon />} disabled={!f.ip || block.isPending} onClick={() => block.mutate()}>{t('sec.block')}</Button>
          </Stack>
        )}
        <Table size="small"><TableBody>
          {fw.data.blocked.map(b => (
            <TableRow key={b.ip}>
              <TableCell sx={{ direction: 'ltr', fontWeight: 600 }}>{b.ip}</TableCell>
              <TableCell>{b.reason}</TableCell>
              <TableCell><Chip size="small" label={b.source === 'auto' ? t('sec.auto') : b.by} /></TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{b.expiresUtc ? `${t('sec.until')} ${fmtDate(b.expiresUtc, i18n.language)}` : t('sec.permanent')}</TableCell>
              <TableCell align="right">{manage && <IconButton size="small" onClick={() => setUnblock(b.ip)}><DeleteIcon /></IconButton>}</TableCell>
            </TableRow>
          ))}
          {fw.data.blocked.length === 0 && <TableRow><TableCell>{t('sec.noBlocks')}</TableCell></TableRow>}
        </TableBody></Table>
      </CardContent></Card>
      <ConfirmDialog open={!!unblock} title={t('sec.unblock')} text={unblock ?? ''} busy={del.isPending} onConfirm={() => unblock && del.mutate(unblock)} onClose={() => setUnblock(null)} />
    </Stack>
  )
}

function Ransomware({ manage }: { manage: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const canaries = useQuery({ queryKey: ['canaries'], queryFn: () => api.get<{ share: string; path: string; createdUtc: string }[]>('/api/security/canaries') })
  const overview = useQuery({ queryKey: ['sec-overview'], queryFn: () => api.get<SecurityOverview>('/api/security/overview') })
  const deploy = useMutation({ mutationFn: () => api.post<number>('/api/security/canaries/deploy'), onSuccess: n => { notify(t('sec.deployed', { n })); void qc.invalidateQueries({ queryKey: ['canaries'] }) }, onError: e => notify(e.message, 'error') })
  const remove = useMutation({ mutationFn: () => api.post('/api/security/canaries/remove'), onSuccess: () => void qc.invalidateQueries({ queryKey: ['canaries'] }) })
  const unblock = useMutation({
    mutationFn: (user: string) => api.post('/api/security/ransomware/unblock', { user }),
    onSuccess: () => { notify(t('sec.unblocked')); void qc.invalidateQueries({ queryKey: ['sec-overview'] }) }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sec.ransomHelp')}</Alert>
      {overview.data?.ransomBlocks.map(b => (
        <Alert key={b.user} severity="error" action={manage && <Button color="inherit" onClick={() => unblock.mutate(b.user)}>{t('sec.unblockUser')}</Button>}>
          <b style={{ direction: 'ltr' }}>{b.user}</b> — {b.reason} ({fmtDate(b.at, i18n.language)}){b.accountDisabled && ` · ${t('sec.accountDisabled')}`}
        </Alert>
      ))}
      <Card><CardContent>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Typography fontWeight={600}>{t('sec.canaries')} ({canaries.data?.length ?? 0})</Typography>
          {manage && <Stack direction="row" spacing={1}>
            <Button variant="contained" onClick={() => deploy.mutate()} disabled={deploy.isPending}>{t('sec.deploy')}</Button>
            {!!canaries.data?.length && <Button onClick={() => remove.mutate()}>{t('sec.removeCanaries')}</Button>}
          </Stack>}
        </Stack>
        {canaries.isError && <QueryError error={canaries.error} />}
        <Table size="small"><TableBody>
          {canaries.data?.map(c => <TableRow key={c.path}><TableCell>{c.share}</TableCell><TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{c.path}</TableCell></TableRow>)}
        </TableBody></Table>
        <Typography variant="caption" color="text.secondary">{t('sec.fsrmHint')}</Typography>
      </CardContent></Card>
    </Stack>
  )
}

function Integrity({ manage }: { manage: boolean }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const fim = useQuery({ queryKey: ['fim'], queryFn: () => api.get<FimStatus>('/api/security/integrity') })
  const accept = useMutation({ mutationFn: () => api.post('/api/security/integrity/accept'), onSuccess: () => void qc.invalidateQueries({ queryKey: ['fim'] }) })
  if (!fim.data) return <LinearProgress />
  return (
    <Card><CardContent>
      <Typography fontWeight={600}>{t('sec.fimTitle')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('sec.fimHelp')}</Typography>
      <Typography variant="caption">{t('sec.baseline')}: {fmtDate(fim.data.baselineUtc, i18n.language)} · {fim.data.files} {t('sec.files')} · {t('sec.lastCheck')}: {fmtDate(fim.data.lastCheckUtc, i18n.language)}</Typography>
      <Box component="ul" sx={{ direction: 'ltr', fontSize: 12 }}>{fim.data.paths.map(p => <li key={p}>{p}</li>)}</Box>
      {fim.data.changes.length > 0 && (
        <>
          <Alert severity="warning" sx={{ my: 1 }}>{t('sec.fimChanges', { n: fim.data.changes.length })}</Alert>
          <Table size="small"><TableBody>
            {fim.data.changes.map((c, i) => <TableRow key={i}><TableCell>{c.change}</TableCell><TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{c.path}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(c.detectedUtc, i18n.language)}</TableCell></TableRow>)}
          </TableBody></Table>
        </>
      )}
      {manage && <Button sx={{ mt: 2 }} variant="outlined" onClick={() => accept.mutate()}>{fim.data.baselineUtc ? t('sec.acceptChanges') : t('sec.createBaseline')}</Button>}
    </CardContent></Card>
  )
}

function Settings({ manage }: { manage: boolean }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const q = useQuery({ queryKey: ['sec-settings'], queryFn: () => api.get<SecuritySettings>('/api/security/settings') })
  const [f, setF] = useState<SecuritySettings | null>(null)
  const v = f ?? q.data
  const save = useMutation({ mutationFn: () => api.put('/api/security/settings', v), onSuccess: () => { setF(null); notify(t('common.save')); void q.refetch() }, onError: e => notify(e.message, 'error') })
  if (!v) return <LinearProgress />
  const num = (k: keyof SecuritySettings) => (
    <Grid size={{ xs: 12, sm: 6, md: 4 }}>
      <TextField fullWidth type="number" size="small" label={t(`sec.set.${k}`)} value={v[k] as number} disabled={!manage}
        onChange={e => setF({ ...v, [k]: Number(e.target.value) })} />
    </Grid>
  )
  const sw = (k: keyof SecuritySettings) => (
    <FormControlLabel control={<Switch checked={v[k] as boolean} disabled={!manage} onChange={e => setF({ ...v, [k]: e.target.checked })} />} label={t(`sec.set.${k}`)} />
  )
  return (
    <Card><CardContent>
      <Stack spacing={2}>
        <Typography fontWeight={600}>{t('sec.detectionSettings')}</Typography>
        {sw('autoBlock')}
        <Grid container spacing={2}>
          {num('blockHours')}{num('bruteForceThreshold')}{num('bruteForceWindowMinutes')}{num('sprayDistinctUsers')}{num('sprayWindowMinutes')}{num('kerberoastServices')}
        </Grid>
        <Autocomplete multiple freeSolo options={[] as string[]} value={v.whitelist} disabled={!manage} onChange={(_, x) => setF({ ...v, whitelist: x })}
          renderInput={p => <TextField {...p} label={t('sec.set.whitelist')} helperText={t('sec.whitelistHelp')} />} />
        <Typography fontWeight={600}>{t('sec.ransomResponse')}</Typography>
        {sw('ransomwareBlockSmb')}{sw('ransomwareDisableAccount')}{sw('respondToFileScreen')}
        <Autocomplete multiple freeSolo options={[] as string[]} value={v.integrityPaths} disabled={!manage} onChange={(_, x) => setF({ ...v, integrityPaths: x })}
          renderInput={p => <TextField {...p} label={t('sec.set.integrityPaths')} />} />
        {manage && <Box><Button variant="contained" disabled={!f || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>}
      </Stack>
    </CardContent></Card>
  )
}
