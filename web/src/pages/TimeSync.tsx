import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { api, type TimeSyncOverview, type TimeZoneOption } from '../api'
import { ConfirmDialog, fmtDate, useNotify } from '../components/common'

/** One clock for the domain: PDC internet source, enforced time zone, drift per computer, resync. */
export function TimeSync() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['timesync'], queryFn: () => api.get<TimeSyncOverview>('/api/timesync'), refetchInterval: 30_000 })
  const [v, setV] = useState({ ntpServers: '', timeZoneId: null as string | null, maxOffsetSeconds: 120 })
  const [confirm, setConfirm] = useState<'pdc' | 'all' | null>(null)
  const [search, setSearch] = useState('')
  useEffect(() => {
    if (q.data) setV({ ntpServers: q.data.settings.ntpServers, timeZoneId: q.data.settings.timeZoneId ?? null, maxOffsetSeconds: q.data.settings.maxOffsetSeconds })
  }, [q.data])
  const refresh = () => void qc.invalidateQueries({ queryKey: ['timesync'] })
  const fail = (e: Error) => { setConfirm(null); notify(e.message, 'error') }
  const save = useMutation({ mutationFn: () => api.put('/api/gpo/timesync', v), onSuccess: () => { notify(t('ts.saved')); refresh() }, onError: fail })
  const pdc = useMutation({
    mutationFn: () => api.post<{ source: string }>('/api/gpo/timesync/pdc'),
    onSuccess: r => { setConfirm(null); notify(t('ts.pdcDone', { source: r.source })); refresh() }, onError: fail,
  })
  const resync = useMutation({
    mutationFn: (ids: string[] | null) => api.post<{ queued: number }>('/api/timesync/resync', { ids }),
    onSuccess: r => { setConfirm(null); notify(t('ts.queued', { count: r.queued })) }, onError: fail,
  })

  const d = q.data
  const zones = d?.zones ?? []
  const zone = zones.find(z => z.id === v.timeZoneId) ?? null
  const rows = useMemo(() => {
    const s = search.trim().toLowerCase()
    return (d?.devices ?? []).filter(r => !s || r.machineName.toLowerCase().includes(s))
      .sort((a, b) => Number(b.drift || b.wrongZone) - Number(a.drift || a.wrongZone) || a.machineName.localeCompare(b.machineName))
  }, [d, search])
  const problems = (d?.devices ?? []).filter(r => r.drift || r.wrongZone).length
  const fmtOffset = (s?: number | null) => s === undefined || s === null ? '—' : `${s > 0 ? '+' : ''}${Math.abs(s) >= 120 ? `${(s / 60).toFixed(1)} min` : `${s.toFixed(0)} s`}`
  const dirty = d && (v.ntpServers !== d.settings.ntpServers || (v.timeZoneId ?? null) !== (d.settings.timeZoneId ?? null) || v.maxOffsetSeconds !== d.settings.maxOffsetSeconds)

  if (q.isError) return <Alert severity="error">{q.error.message}</Alert>
  return (
    <Stack spacing={2}>
      <Typography variant="h5">{t('ts.title')}</Typography>
      <Typography variant="body2" color="text.secondary">{t('ts.help')}</Typography>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('ts.settings')}</Typography>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
          <TextField label={t('ts.ntp')} value={v.ntpServers} onChange={e => setV({ ...v, ntpServers: e.target.value })} helperText={t('ts.ntpHelp')}
            slotProps={{ htmlInput: { dir: 'ltr' } }} sx={{ minWidth: 320 }} />
          <Autocomplete<TimeZoneOption> options={zones} value={zone} onChange={(_, z) => setV({ ...v, timeZoneId: z?.id ?? null })}
            getOptionLabel={z => z.name} isOptionEqualToValue={(a, b) => a.id === b.id} sx={{ minWidth: 360 }}
            renderInput={p => <TextField {...p} label={t('ts.zone')} helperText={t('ts.zoneHelp')} />} />
          <TextField type="number" label={t('ts.maxOffset')} value={v.maxOffsetSeconds} sx={{ width: 160 }}
            onChange={e => setV({ ...v, maxOffsetSeconds: Number(e.target.value) })} />
        </Stack>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
          <Button variant="outlined" disabled={!d?.pdcEmulator || !!dirty || pdc.isPending} onClick={() => setConfirm('pdc')}>
            {t('ts.applyPdc', { pdc: d?.pdcEmulator ?? '—' })}
          </Button>
        </Stack>
        {d && !d.pdcEmulator && <Alert severity="info">{t('ts.noDomain')}</Alert>}
        {d?.pdcSource && (
          <Typography variant="caption" color="text.secondary">
            {t('ts.pdcSource', { source: d.pdcSource, when: d.pdcAppliedUtc ? fmtDate(d.pdcAppliedUtc, i18n.language) : '—' })}
          </Typography>
        )}
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography variant="h6">{t('ts.devices')}</Typography>
          <Chip size="small" color={problems ? 'warning' : 'success'} label={problems ? t('ts.problems', { count: problems }) : t('ts.allGood')} />
          <Box sx={{ flex: 1 }} />
          <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)} />
          <Button variant="outlined" disabled={resync.isPending} onClick={() => setConfirm('all')}>{t('ts.resyncAll')}</Button>
        </Stack>
        <Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('ts.computer')}</TableCell><TableCell>{t('ts.offset')}</TableCell><TableCell>{t('ts.zone')}</TableCell>
            <TableCell>{t('ts.source')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>
            {rows.map(r => (
              <TableRow key={r.id} sx={{ opacity: r.online ? 1 : 0.55 }}>
                <TableCell>{r.machineName}</TableCell>
                <TableCell dir="ltr">{r.drift ? <Chip size="small" color="error" label={fmtOffset(r.offsetSeconds)} /> : fmtOffset(r.offsetSeconds)}</TableCell>
                <TableCell>{r.wrongZone ? <Chip size="small" color="warning" label={r.timeZoneId} /> : (r.timeZoneId ?? '—')}</TableCell>
                <TableCell dir="ltr">{r.timeSource ?? '—'}</TableCell>
                <TableCell align="right">
                  <Button size="small" disabled={!r.online || resync.isPending} onClick={() => resync.mutate([r.id])}>{t('ts.resync')}</Button>
                </TableCell>
              </TableRow>
            ))}
            {rows.length === 0 && <TableRow><TableCell colSpan={5}><Typography variant="body2" color="text.secondary">{t('ts.noDevices')}</Typography></TableCell></TableRow>}
          </TableBody>
        </Table>
        <Typography variant="caption" color="text.secondary">{t('ts.oldAgents')}</Typography>
      </Stack></CardContent></Card>

      <ConfirmDialog open={confirm === 'pdc'} title={t('ts.applyPdc', { pdc: d?.pdcEmulator ?? '' })} text={t('ts.confirmPdc', { servers: v.ntpServers })}
        busy={pdc.isPending} onConfirm={() => pdc.mutate()} onClose={() => setConfirm(null)} />
      <ConfirmDialog open={confirm === 'all'} title={t('ts.resyncAll')} text={t('ts.confirmAll')}
        busy={resync.isPending} onConfirm={() => resync.mutate(null)} onClose={() => setConfirm(null)} />
    </Stack>
  )
}
