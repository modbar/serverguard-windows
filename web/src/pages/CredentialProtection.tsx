import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Button, Card, CardContent, Chip, FormControlLabel, Grid, LinearProgress, Stack, Switch, Tab, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, Tabs, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import {
  api, type CredentialDeviceRow, type CredentialOverview, type CredentialSettings, type LsaMode, type SiloRequest, type SiloStatus,
} from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

export function CredentialProtection() {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.credProtect')}</Typography>
      <Tabs value={tab} onChange={(_, v: number) => setTab(v)}>
        <Tab label={t('cp.tabs.computers')} /><Tab label={t('cp.tabs.silo')} />
      </Tabs>
      {tab === 0 ? <Computers /> : <Silo />}
    </Stack>
  )
}

// ---------------- computers: LSA protection, Credential Guard, WDigest ----------------

function Computers() {
  const { t } = useTranslation()
  const ov = useQuery({ queryKey: ['credprotect'], queryFn: () => api.get<CredentialOverview>('/api/credprotect'), refetchInterval: 60_000 })
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const tiles: [string, number, string][] = [
    ['cp.tile.inScope', d.inScope, 'text.primary'], ['cp.tile.lsa', d.lsaProtected, 'success.main'], ['cp.tile.cg', d.credentialGuardRunning, 'success.main'],
    ['cp.tile.restart', d.restartNeeded, 'warning.main'], ['cp.tile.wdigest', d.wDigestOn, 'error.main'], ['cp.tile.errors', d.errors, 'error.main'],
  ]
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('cp.help')}</Alert>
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
      <LsaEvents d={d} />
      <Devices rows={d.devices} />
    </Stack>
  )
}

function Settings({ d }: { d: CredentialOverview }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [s, setS] = useState<CredentialSettings>(d.settings)
  const [confirm, setConfirm] = useState(false)
  useEffect(() => setS(d.settings), [d.settings])
  const machines = useMemo(() => d.devices.map(x => x.machine), [d.devices])
  const save = useMutation({
    mutationFn: () => api.put<CredentialSettings>('/api/credprotect/settings', s),
    onSuccess: () => { setConfirm(false); notify(t('cp.saved')); void qc.invalidateQueries({ queryKey: ['credprotect'] }) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const dirty = JSON.stringify(s) !== JSON.stringify(d.settings)
  const risky = (s.lsaMode === 'enforce' && d.settings.lsaMode !== 'enforce') || (s.credentialGuard && !d.settings.credentialGuard)
  const any = s.lsaMode !== 'off' || s.credentialGuard || s.disableWDigest
  const list = (key: 'lsaEnforceOnly' | 'credentialGuardOnly' | 'excluded', label: string, help?: string) => (
    <Autocomplete multiple freeSolo size="small" options={machines} value={s[key] ?? []} onChange={(_, v) => setS({ ...s, [key]: v })}
      renderInput={p => <TextField {...p} label={label} helperText={help} />} />
  )
  return (
    <Card><CardContent><Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
        <Typography fontWeight={600}>{t('cp.lsa')}</Typography>
        <ToggleButtonGroup exclusive size="small" value={s.lsaMode} onChange={(_, v: LsaMode | null) => v && setS({ ...s, lsaMode: v })}>
          <ToggleButton value="off">{t('ac.modes.off')}</ToggleButton>
          <ToggleButton value="audit">{t('ac.modes.audit')}</ToggleButton>
          <ToggleButton value="enforce" disabled={d.settings.lsaMode === 'off'}>{t('cp.enforce')}</ToggleButton>
        </ToggleButtonGroup>
        <Typography variant="body2" color="text.secondary" flex={1}>{t(`cp.lsaHelp.${s.lsaMode}`)}</Typography>
      </Stack>
      {s.lsaMode === 'enforce' && list('lsaEnforceOnly', t('ac.pilot'), t('cp.lsaPilotHelp'))}
      {s.lsaMode === 'enforce' && <Alert severity="warning">{t('cp.uefiWarn')}</Alert>}
      <FormControlLabel control={<Switch checked={s.credentialGuard} onChange={e => setS({ ...s, credentialGuard: e.target.checked })} />}
        label={<span><b>{t('cp.cg')}</b> — {t('cp.cgHelp')}</span>} />
      {s.credentialGuard && list('credentialGuardOnly', t('cp.cgPilot'), t('cp.cgPilotHelp'))}
      <FormControlLabel control={<Switch checked={s.disableWDigest} onChange={e => setS({ ...s, disableWDigest: e.target.checked })} />}
        label={<span><b>{t('cp.wdigest')}</b> — {t('cp.wdigestHelp')}</span>} />
      {any && list('excluded', t('ac.excluded'))}
      <FormControlLabel control={<Switch checked={s.includeServers} onChange={e => setS({ ...s, includeServers: e.target.checked })} />} label={t('cp.servers')} />
      {s.includeServers && <Alert severity="warning">{t('cp.serversWarn')}</Alert>}
      <Stack direction="row" spacing={1} justifyContent="flex-end">
        <Typography variant="body2" color="text.secondary" flex={1} alignSelf="center">{t('cp.restartNote')}</Typography>
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => risky ? setConfirm(true) : save.mutate()}>{t('common.save')}</Button>
      </Stack>
      {save.isPending && <LinearProgress />}
    </Stack></CardContent>
      <ConfirmDialog open={confirm} danger title={t('cp.confirmTitle')} busy={save.isPending} text={t('cp.confirmText')}
        onConfirm={() => save.mutate()} onClose={() => setConfirm(false)} />
    </Card>
  )
}

function LsaEvents({ d }: { d: CredentialOverview }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [clear, setClear] = useState(false)
  const del = useMutation({
    mutationFn: () => api.del('/api/credprotect/events'),
    onSuccess: () => { setClear(false); void qc.invalidateQueries({ queryKey: ['credprotect'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (d.settings.lsaMode === 'off' && d.lsaEvents.length === 0) return null
  return (
    <Card><CardContent><Stack spacing={1}>
      <Stack direction="row" alignItems="center">
        <Typography fontWeight={600} flex={1}>{t('cp.events', { count: d.lsaEvents.length })}</Typography>
        {d.lsaEvents.length > 0 && <Button size="small" color="error" onClick={() => setClear(true)}>{t('ac.clearEvents')}</Button>}
      </Stack>
      {d.lsaEvents.length === 0
        ? <Alert severity="success">{t('cp.noEvents')}</Alert>
        : <>
          <Alert severity="warning">{t('cp.eventsHelp')}</Alert>
          <TableContainer><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('cp.col.file')}</TableCell><TableCell>{t('cp.col.state')}</TableCell><TableCell>{t('cp.col.machines')}</TableCell><TableCell>{t('cp.col.last')}</TableCell>
            </TableRow></TableHead>
            <TableBody>{d.lsaEvents.map(g => (
              <TableRow key={g.file}>
                <TableCell dir="ltr" sx={{ fontFamily: 'monospace', fontSize: 12 }}>{g.file}</TableCell>
                <TableCell>{g.blocked > 0 ? <Chip size="small" color="error" label={t('cp.blocked', { count: g.blocked })} /> : <Chip size="small" color="info" label={t('cp.wouldBlock', { count: g.count })} />}</TableCell>
                <TableCell>{g.machines.slice(0, 5).join(', ')}{g.machines.length > 5 ? ` +${g.machines.length - 5}` : ''}</TableCell>
                <TableCell>{fmtDate(g.lastSeen, i18n.language)}</TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></TableContainer>
        </>}
    </Stack></CardContent>
      <ConfirmDialog open={clear} title={t('ac.clearEvents')} text={t('cp.clearText')} busy={del.isPending} onConfirm={() => del.mutate()} onClose={() => setClear(false)} />
    </Card>
  )
}

const yes = (v: boolean | null | undefined, t: (k: string) => string) => v == null ? '—' : v ? t('common.yes') : t('common.no')

function Devices({ rows }: { rows: CredentialDeviceRow[] }) {
  const { t, i18n } = useTranslation()
  return (
    <Card><CardContent>
      <Typography fontWeight={600} gutterBottom>{t('cp.devices')}</Typography>
      <TableContainer><Table size="small">
        <TableHead><TableRow>
          <TableCell>{t('cp.col.machine')}</TableCell><TableCell>{t('cp.col.wanted')}</TableCell><TableCell>{t('cp.col.lsa')}</TableCell>
          <TableCell>{t('cp.col.cg')}</TableCell><TableCell>{t('cp.col.wdigest')}</TableCell><TableCell>{t('cp.col.hw')}</TableCell><TableCell>{t('cp.col.status')}</TableCell>
        </TableRow></TableHead>
        <TableBody>{rows.map(r => {
          const rep = r.report
          const w = r.wanted
          return (
            <TableRow key={r.agentId}>
              <TableCell>
                <Typography variant="body2" fontWeight={600}>{r.machine}</Typography>
                <Typography variant="caption" color="text.secondary">{rep?.edition ?? r.os}{rep?.isDomainController ? ' · DC' : ''}</Typography>
              </TableCell>
              <TableCell>{w.managed
                ? <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                  {w.lsaMode !== 'off' && <Chip size="small" color={w.lsaMode === 'enforce' ? 'warning' : 'info'} label={`LSA ${t(`ac.modes.${w.lsaMode}`)}`} />}
                  {w.credentialGuard && <Chip size="small" label="CG" />}
                  {w.disableWDigest && <Chip size="small" label="WDigest" />}
                </Stack>
                : <Typography variant="caption" color="text.secondary">{t('cp.notManaged')}</Typography>}
              </TableCell>
              <TableCell>{!rep ? '—' : rep.lsaProtected ? <Chip size="small" color="success" label={t('cp.protected')} />
                : rep.lsaConfigured ? <Chip size="small" color="warning" label={t('cp.afterRestart')} />
                  : rep.lsaAudit ? <Chip size="small" color="info" label={t('ac.modes.audit')} /> : t('common.no')}</TableCell>
              <TableCell>{!rep ? '—' : rep.credentialGuardRunning ? <Chip size="small" color="success" label={t('cp.running')} />
                : rep.isDomainController ? <Typography variant="caption">{t('cp.cgDc')}</Typography>
                  : !rep.editionSupported ? <Tooltip title={rep.edition ?? ''}><Typography variant="caption" color="text.secondary">{t('cp.cgEdition')}</Typography></Tooltip>
                    : rep.credentialGuardConfigured ? <Chip size="small" color="warning" label={t('cp.afterRestart')} /> : t('common.no')}</TableCell>
              <TableCell>{!rep ? '—' : rep.wDigestOff ? <Chip size="small" color="success" label={t('cp.off')} /> : <Chip size="small" color="error" label={t('cp.on')} />}</TableCell>
              <TableCell><Typography variant="caption" component="div">
                VBS {yes(rep?.vbsCapable, t)} · SB {yes(rep?.secureBoot, t)} · TPM {yes(rep?.tpm, t)}
              </Typography></TableCell>
              <TableCell>
                <Stack spacing={0.5} alignItems="flex-start">
                  {!rep ? <Typography variant="caption" color="text.secondary">{t('cp.noReport')}</Typography>
                    : r.upToDate ? <Chip size="small" variant="outlined" color="success" label={t('cp.upToDate')} /> : <Chip size="small" variant="outlined" label={t('cp.pending')} />}
                  {rep?.rebootNeeded && <Chip size="small" color="warning" label={t('cp.restartNeeded')} />}
                  {rep?.error && <Typography variant="caption" color="error.main">{rep.error}</Typography>}
                  {r.reportedUtc && <Typography variant="caption" color="text.secondary">{fmtDate(r.reportedUtc, i18n.language)}</Typography>}
                </Stack>
              </TableCell>
            </TableRow>
          )
        })}</TableBody>
      </Table></TableContainer>
    </CardContent></Card>
  )
}

// ---------------- Tier 0 authentication silo ----------------

function Silo() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const st = useQuery({ queryKey: ['credprotect-silo'], queryFn: () => api.get<SiloStatus>('/api/credprotect/silo') })
  const [members, setMembers] = useState<string[]>([])
  const [tgt, setTgt] = useState(240)
  const [confirm, setConfirm] = useState<'enforce' | 'delete' | null>(null)
  useEffect(() => {
    if (!st.data) return
    setMembers(st.data.members.map(m => m.sam ?? m.dn))
    setTgt(st.data.tgtMinutes)
  }, [st.data])
  const done = (msg: string) => { setConfirm(null); notify(msg); void qc.invalidateQueries({ queryKey: ['credprotect-silo'] }) }
  const fail = (e: Error) => { setConfirm(null); notify(e.message, 'error') }
  const prepare = useMutation({ mutationFn: () => api.post('/api/credprotect/silo/prepare'), onSuccess: () => done(t('cp.silo.prepared')), onError: fail })
  const save = useMutation({
    mutationFn: (enforce: boolean) => api.put<SiloStatus>('/api/credprotect/silo', { members, tgtMinutes: tgt, enforce } satisfies SiloRequest),
    onSuccess: () => done(t('cp.saved')), onError: fail,
  })
  const del = useMutation({ mutationFn: () => api.del('/api/credprotect/silo'), onSuccess: () => done(t('cp.silo.deleted')), onError: fail })
  if (st.isError) return <QueryError error={st.error} />
  if (!st.data) return <LinearProgress />
  const s = st.data
  const busy = prepare.isPending || save.isPending || del.isPending
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('cp.silo.help')}</Alert>
      {s.error && <Alert severity="error" dir="ltr">{s.error}</Alert>}
      {!s.supported && s.domainMode && <Alert severity="error">{t('cp.silo.level', { mode: s.domainMode })}</Alert>}
      <Card><CardContent><Stack spacing={2}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <Typography fontWeight={600} flex={1}>{t('cp.silo.step1')}</Typography>
          {s.armoringDeployed ? <Chip color="success" label={t('cp.silo.armoringOk')} /> : <Chip label={t('cp.silo.armoringNo')} />}
          <Button disabled={busy || !s.supported} onClick={() => prepare.mutate()}>{s.armoringDeployed ? t('cp.silo.redeploy') : t('cp.silo.deploy')}</Button>
        </Stack>
        <Typography variant="body2" color="text.secondary">{t('cp.silo.step1Help')}</Typography>
      </Stack></CardContent></Card>
      <Card><CardContent><Stack spacing={2}>
        <Stack direction="row" spacing={1} alignItems="center">
          <Typography fontWeight={600} flex={1}>{t('cp.silo.step2')}</Typography>
          {s.exists && <Chip color={s.enforced ? 'warning' : 'info'} label={s.enforced ? t('cp.enforce') : t('ac.modes.audit')} />}
        </Stack>
        <Autocomplete multiple freeSolo size="small" options={[]} value={members} onChange={(_, v) => setMembers(v)}
          renderInput={p => <TextField {...p} label={t('cp.silo.members')} helperText={t('cp.silo.membersHelp')} />} />
        <TextField size="small" type="number" label={t('cp.silo.tgt')} value={tgt} onChange={e => setTgt(Number(e.target.value))} sx={{ maxWidth: 240 }}
          slotProps={{ htmlInput: { min: 30, max: 600 } }} />
        {s.members.length > 0 && (
          <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
            {s.members.map(m => (
              <Tooltip key={m.dn} title={<span dir="ltr">{m.dn}</span>}>
                <Chip size="small" color={m.granted && m.assigned ? 'default' : 'warning'} label={`${m.name} · ${t(`cp.silo.class.${m.objectClass}`, { defaultValue: m.objectClass })}`} />
              </Tooltip>
            ))}
          </Stack>
        )}
        {s.exists && (s.breakGlass.length > 0
          ? <Alert severity="success">{t('cp.silo.breakGlass', { names: s.breakGlass.join(', ') })}</Alert>
          : <Alert severity="error">{t('cp.silo.noBreakGlass')}</Alert>)}
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} justifyContent="flex-end">
          {s.exists && <Button color="error" disabled={busy} onClick={() => setConfirm('delete')}>{t('cp.silo.delete')}</Button>}
          <Button disabled={busy || !s.supported} onClick={() => save.mutate(false)}>{s.exists ? (s.enforced ? t('cp.silo.backToAudit') : t('cp.silo.saveAudit')) : t('cp.silo.create')}</Button>
          {s.exists && <Button variant="contained" color="warning" disabled={busy || !s.armoringDeployed} onClick={() => s.enforced ? save.mutate(true) : setConfirm('enforce')}>
            {s.enforced ? t('common.save') : t('cp.silo.enforce')}
          </Button>}
        </Stack>
        {busy && <LinearProgress />}
      </Stack></CardContent></Card>
      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('cp.silo.events', { count: s.events.length })}</Typography>
        {s.eventsError && <Alert severity="warning" dir="ltr">{s.eventsError}</Alert>}
        {s.events.length === 0 && !s.eventsError && <Typography variant="body2" color="text.secondary">{t('cp.silo.noEvents')}</Typography>}
        {s.events.length > 0 && (
          <TableContainer sx={{ maxHeight: 420 }}><Table size="small" stickyHeader>
            <TableHead><TableRow><TableCell>{t('cp.col.last')}</TableCell><TableCell>ID</TableCell><TableCell>{t('cp.col.message')}</TableCell></TableRow></TableHead>
            <TableBody>{s.events.map((e, i) => (
              <TableRow key={i}>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(e.at, i18n.language)}</TableCell>
                <TableCell><Chip size="small" color={e.audit ? 'info' : 'error'} label={e.id} /></TableCell>
                <TableCell dir="ltr" sx={{ fontSize: 12, whiteSpace: 'pre-wrap' }}>{e.message}</TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></TableContainer>
        )}
      </Stack></CardContent></Card>
      <ConfirmDialog open={confirm === 'enforce'} danger title={t('cp.silo.enforce')} text={t('cp.silo.enforceText')} busy={save.isPending}
        onConfirm={() => save.mutate(true)} onClose={() => setConfirm(null)} />
      <ConfirmDialog open={confirm === 'delete'} danger title={t('cp.silo.delete')} text={t('cp.silo.deleteText')} busy={del.isPending}
        onConfirm={() => del.mutate()} onClose={() => setConfirm(null)} />
    </Stack>
  )
}
