import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, FormControlLabel, LinearProgress, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography, Switch,
} from '@mui/material'
import { api, type StandbySettings, type StandbyStatus } from '../api'
import { ConfirmDialog, CopyField, QueryError, fmtDate, useNotify } from '../components/common'

export function Standby() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['standby'], queryFn: () => api.get<{ status: StandbyStatus; startupRestore?: string }>('/api/standby'), refetchInterval: 30_000 })
  const [v, setV] = useState<StandbySettings | null>(null)
  const [newKey, setNewKey] = useState<string | null>(null)
  const [activate, setActivate] = useState<string | null>(null)
  useEffect(() => { if (q.data) setV(q.data.status.settings) }, [q.data])
  const refresh = () => qc.invalidateQueries({ queryKey: ['standby'] })
  const fail = (e: Error) => notify(e.message, 'error')
  const save = useMutation({
    mutationFn: () => api.put('/api/standby/settings', v && { ...v, witnesses: (v.witnesses ?? []).map(w => w.trim()).filter(Boolean) }), onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: fail })
  const send = useMutation({ mutationFn: () => api.post('/api/standby/send'), onSuccess: () => { notify(t('sb.sent')); refresh() }, onError: e => { fail(e); refresh() } })
  const pause = useMutation({
    mutationFn: (minutes: number) => api.post('/api/standby/pause', { minutes }),
    onSuccess: (_, m) => { notify(m > 0 ? t('sb.paused') : t('sb.resumed')); refresh() }, onError: fail,
  })
  const gen = useMutation({
    mutationFn: () => api.get<{ key: string }>('/api/standby/new-key'),
    onSuccess: d => { setNewKey(d.key); setV(s => s && { ...s, sharedKey: d.key }) }, onError: fail,
  })
  const act = useMutation({
    mutationFn: (name: string) => api.post<{ restarting: boolean }>('/api/standby/activate', { name, restart: true }),
    onSuccess: d => { setActivate(null); notify(d.restarting ? t('sb.restarting') : t('sb.atNextStart')); refresh() },
    onError: e => { setActivate(null); fail(e) },
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending || !v) return <LinearProgress />
  const s = q.data.status
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.standby')}</Typography>
      <Alert severity="info">{t('sb.help')}</Alert>
      {q.data.startupRestore && <Alert severity="success">{q.data.startupRestore}</Alert>}
      {s.restorePending && <Alert severity="warning">{t('sb.pending')}</Alert>}
      {s.supersededUtc && <Alert severity="error">{t('sb.superseded', { by: s.supersededBy ?? '?', at: fmtDate(s.supersededUtc, i18n.language) })}</Alert>}
      {s.tookOverUtc && !s.supersededUtc && <Alert severity="success">{t('sb.tookOver', { at: fmtDate(s.tookOverUtc, i18n.language), how: s.tookOverHow ?? '' })}</Alert>}

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('sb.settings')}</Typography>
        <TextField select label={t('sb.role')} value={v.role} onChange={e => setV({ ...v, role: e.target.value })} sx={{ maxWidth: 360 }}>
          <MenuItem value="off">{t('sb.roles.off')}</MenuItem><MenuItem value="primary">{t('sb.roles.primary')}</MenuItem><MenuItem value="standby">{t('sb.roles.standby')}</MenuItem>
        </TextField>
        {v.role === 'primary' && <TextField label={t('sb.peer')} helperText={t('sb.peerHelp')} value={v.peerUrl ?? ''} onChange={e => setV({ ...v, peerUrl: e.target.value })} inputProps={{ dir: 'ltr' }} />}
        {v.role !== 'off' && (
          <Stack direction="row" spacing={1} alignItems="center">
            <TextField type="password" label={t('sb.key')} helperText={t('sb.keyHelp')} value={v.sharedKey ?? ''} onChange={e => setV({ ...v, sharedKey: e.target.value })} sx={{ flexGrow: 1 }} />
            <Button onClick={() => gen.mutate()}>{t('sb.generate')}</Button>
          </Stack>
        )}
        {newKey && <Box><Typography variant="body2">{t('sb.copyKey')}</Typography><CopyField value={newKey} /></Box>}
        {v.role === 'standby' && <>
          <TextField label={t('sb.primaryUrl')} helperText={t('sb.primaryUrlHelp')} value={v.primaryUrl ?? ''} onChange={e => setV({ ...v, primaryUrl: e.target.value })} inputProps={{ dir: 'ltr' }} />
          <Box>
            <FormControlLabel control={<Switch checked={v.autoFailover} onChange={e => setV({ ...v, autoFailover: e.target.checked })} />} label={t('sb.auto')} />
            <Typography variant="body2" color="text.secondary">{t('sb.autoHelp')}</Typography>
          </Box>
          {v.autoFailover && <>
            <TextField type="number" label={t('sb.failoverMinutes')} value={v.failoverMinutes} onChange={e => setV({ ...v, failoverMinutes: +e.target.value })} inputProps={{ min: 10, max: 1440 }} sx={{ maxWidth: 300 }} />
            <TextField multiline minRows={2} label={t('sb.witnesses')} helperText={t('sb.witnessesHelp')} value={(v.witnesses ?? []).join('\n')}
              onChange={e => setV({ ...v, witnesses: e.target.value.split('\n') })} inputProps={{ dir: 'ltr' }} />
          </>}
        </>}
        {v.role === 'primary' && <TextField type="number" label={t('sb.interval')} value={v.intervalMinutes} onChange={e => setV({ ...v, intervalMinutes: +e.target.value })} sx={{ maxWidth: 240 }} />}
        <Stack direction="row" spacing={1}>
          <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
          {s.settings.role === 'primary' && <Button variant="outlined" disabled={send.isPending} onClick={() => send.mutate()}>{t('sb.sendNow')}</Button>}
        </Stack>
      </Stack></CardContent></Card>

      {s.settings.role === 'primary' && (
        <Card variant="outlined"><CardContent><Stack spacing={1}>
          <Typography variant="h6">{t('sb.primaryState')}</Typography>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            <Chip color={s.lastSendError ? 'error' : s.lastSentUtc ? 'success' : 'default'} label={s.lastSentUtc ? t('sb.lastSent', { at: fmtDate(s.lastSentUtc, i18n.language) }) : t('sb.neverSent')} />
            {s.sendFailures > 0 && <Chip color="error" label={t('sb.failures', { count: s.sendFailures })} />}
          </Stack>
          {s.lastSendError && <Alert severity="error">{s.lastSendError}</Alert>}
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            {s.lastSentUtc && <Chip variant="outlined" label={t('sb.secretsSent', { count: s.secretsSent })} />}
            {s.peerThumbprint && <Chip variant="outlined" color="success" label={t('sb.peerProof', { thumb: s.peerThumbprint })} />}
          </Stack>
          {s.agentFailover.length > 0
            ? <Box><Typography variant="body2">{t('sb.agentFailover')}</Typography>
              {s.agentFailover.map(f => <Typography key={f.url} variant="body2" dir="ltr" sx={{ fontFamily: 'monospace' }}>{f.url}</Typography>)}</Box>
            : <Typography variant="body2" color="text.secondary">{t('sb.agentFailoverNone')}</Typography>}
        </Stack></CardContent></Card>
      )}

      {s.settings.role === 'standby' && (
        <Card variant="outlined"><CardContent><Stack spacing={1}>
          <Typography variant="h6">{t('sb.copies')}</Typography>
          <Chip sx={{ alignSelf: 'flex-start' }} color={s.lastReceivedUtc ? 'success' : 'default'}
            label={s.lastReceivedUtc ? t('sb.lastReceived', { at: fmtDate(s.lastReceivedUtc, i18n.language), from: s.lastReceivedFrom ?? '?' }) : t('sb.nothingYet')} />
          {s.lastReceivedUtc && <Chip sx={{ alignSelf: 'flex-start' }} variant="outlined" label={t('sb.secretsReceived', { count: s.secretsReceived })} />}
          <Table size="small">
            <TableHead><TableRow><TableCell>{t('sb.copy')}</TableCell><TableCell>{t('sb.size')}</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>
              {s.snapshots.map(x => (
                <TableRow key={x.name}>
                  <TableCell>{fmtDate(x.at, i18n.language)}</TableCell>
                  <TableCell>{(x.bytes / 1048576).toFixed(1)} MB</TableCell>
                  <TableCell><Button color="error" size="small" onClick={() => setActivate(x.name)}>{t('sb.activate')}</Button></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <Alert severity="warning">{t('sb.activateWarn')}</Alert>
        </Stack></CardContent></Card>
      )}

      {s.settings.role === 'standby' && s.settings.autoFailover && s.failover && (() => {
        const f = s.failover
        const paused = !!f.pausedUntilUtc && new Date(f.pausedUntilUtc) > new Date()
        const sev = f.waiting === 'waiting' ? 'success' : f.waiting === 'pending' || f.waiting === 'witness' || f.waiting === 'unverified' ? 'warning' : 'info'
        return (
          <Card variant="outlined"><CardContent><Stack spacing={1}>
            <Typography variant="h6">{t('sb.autoState')}</Typography>
            {f.waiting && <Alert severity={sev}>{t(`sb.waiting.${f.waiting}`, { defaultValue: f.waiting })}</Alert>}
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              <Chip color={f.primaryOkUtc && !f.primaryError ? 'success' : 'error'}
                label={f.primaryOkUtc && !f.primaryError ? t('sb.primaryOk', { at: fmtDate(f.primaryOkUtc, i18n.language) }) : t('sb.primaryDown')} />
              <Chip color={f.witnessOkUtc && !f.witnessError ? 'success' : 'warning'}
                label={f.witnessOkUtc && !f.witnessError ? t('sb.witnessOk', { at: fmtDate(f.witnessOkUtc, i18n.language) }) : t('sb.witnessDown')} />
              {paused && <Chip color="warning" label={t('sb.pausedUntil', { at: fmtDate(f.pausedUntilUtc!, i18n.language) })} />}
              {!paused && f.failoverAtUtc && f.waiting === 'waiting' && <Chip variant="outlined" label={t('sb.failoverAt', { at: fmtDate(f.failoverAtUtc, i18n.language) })} />}
            </Stack>
            {(f.primaryError || f.witnessError) && <Typography variant="caption" color="text.secondary" dir="ltr">{[f.primaryError, f.witnessError].filter(Boolean).join(' · ')}</Typography>}
            <Stack direction="row" spacing={1}>
              {paused
                ? <Button variant="outlined" disabled={pause.isPending} onClick={() => pause.mutate(0)}>{t('sb.resume')}</Button>
                : <>
                  <Button variant="outlined" disabled={pause.isPending} onClick={() => pause.mutate(60)}>{t('sb.pause1')}</Button>
                  <Button variant="outlined" disabled={pause.isPending} onClick={() => pause.mutate(1440)}>{t('sb.pause24')}</Button>
                </>}
            </Stack>
          </Stack></CardContent></Card>
        )
      })()}

      <Card variant="outlined"><CardContent>
        <Typography variant="h6" gutterBottom>{t('sb.runbook')}</Typography>
        <Box component="ol" sx={{ m: 0, ps: 3 }}>
          {[1, 2, 3, 4, 5, 6].map(i => <li key={i}><Typography variant="body2">{t(`sb.step${i}`)}</Typography></li>)}
        </Box>
        <Typography variant="caption" color="text.secondary" dir="ltr">{s.dataDirectory}</Typography>
      </CardContent></Card>

      <ConfirmDialog open={!!activate} title={t('sb.activate')} text={t('sb.activateConfirm')} danger busy={act.isPending}
        onConfirm={() => activate && act.mutate(activate)} onClose={() => setActivate(null)} />
    </Stack>
  )
}
