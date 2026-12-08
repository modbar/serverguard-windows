import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, FormControlLabel, FormGroup, LinearProgress, MenuItem, Stack, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { api, type M365Action, type M365Overview, type M365Settings, type M365Sku } from '../api'
import { QueryError, SecretDialog, fmtDate, useNotify } from '../components/common'

export function M365() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['m365'], queryFn: () => api.get<M365Overview>('/api/m365'), refetchInterval: 60_000 })
  const [v, setV] = useState<M365Settings | null>(null)
  const [skus, setSkus] = useState<M365Sku[] | null>(null)
  const [org, setOrg] = useState<string | null>(null)
  const [sam, setSam] = useState('')
  const [upn, setUpn] = useState('')
  const [secret, setSecret] = useState<{ pw: string; user: string } | null>(null)
  useEffect(() => { if (q.data) setV(q.data.settings) }, [q.data])
  const refresh = () => qc.invalidateQueries({ queryKey: ['m365'] })
  const fail = (e: Error) => notify(e.message, 'error')
  const save = useMutation({ mutationFn: () => api.put('/api/m365/settings', v), onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: fail })
  const test = useMutation({
    mutationFn: () => api.post<{ organization: string; skus: M365Sku[] }>('/api/m365/test'),
    onSuccess: d => { setOrg(d.organization); setSkus(d.skus) }, onError: fail,
  })
  const shown = (a: M365Action) => { if (a.tempPassword) setSecret({ pw: a.tempPassword, user: a.upn ?? a.user }) }
  const onboard = useMutation({ mutationFn: () => api.post<M365Action>('/api/m365/onboard', { samAccountName: sam }), onSuccess: a => { notify(`${a.status}: ${a.detail ?? ''}`, a.status === 'failed' ? 'error' : 'success'); shown(a); refresh() }, onError: fail })
  const offboard = useMutation({ mutationFn: () => api.post<M365Action>('/api/m365/offboard', { upn }), onSuccess: a => { notify(`${a.status}: ${a.detail ?? ''}`, a.status === 'failed' ? 'error' : 'success'); refresh() }, onError: fail })
  const takePw = useMutation({ mutationFn: (a: M365Action) => api.post<{ password: string }>(`/api/m365/actions/${a.id}/password`), onSuccess: (d, a) => { setSecret({ pw: d.password, user: a.upn ?? a.user }); refresh() }, onError: fail })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending || !v) return <LinearProgress />
  const toggle = (id: string) => setV({ ...v, licences: (v.licences ?? []).includes(id) ? (v.licences ?? []).filter(x => x !== id) : [...(v.licences ?? []), id] })
  const statusColor = (s: string) => (s === 'done' ? 'success' : s === 'failed' ? 'error' : 'warning') as 'success' | 'error' | 'warning'
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.m365')}</Typography>
      <Alert severity="info">{t('m365.help')}</Alert>
      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('m365.setup')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('m365.appHelp')}</Typography>
        <FormControlLabel control={<Checkbox checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('m365.enable')} />
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
          <TextField label={t('m365.tenant')} value={v.tenantId ?? ''} onChange={e => setV({ ...v, tenantId: e.target.value })} inputProps={{ dir: 'ltr' }} fullWidth />
          <TextField label={t('m365.client')} value={v.clientId ?? ''} onChange={e => setV({ ...v, clientId: e.target.value })} inputProps={{ dir: 'ltr' }} fullWidth />
        </Stack>
        <TextField type="password" label={t('m365.secret')} value={v.clientSecret ?? ''} onChange={e => setV({ ...v, clientSecret: e.target.value })} />
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
          <TextField select label={t('m365.mode')} value={v.mode} onChange={e => setV({ ...v, mode: e.target.value })} sx={{ minWidth: 280 }}>
            <MenuItem value="synced">{t('m365.synced')}</MenuItem><MenuItem value="cloud">{t('m365.cloud')}</MenuItem>
          </TextField>
          {v.mode === 'cloud' && <TextField label={t('m365.domain')} value={v.domain ?? ''} onChange={e => setV({ ...v, domain: e.target.value })} inputProps={{ dir: 'ltr' }} />}
          <TextField label={t('m365.location')} value={v.usageLocation} onChange={e => setV({ ...v, usageLocation: e.target.value.toUpperCase() })} sx={{ maxWidth: 160 }} />
        </Stack>
        <Typography variant="caption" color="text.secondary">{v.mode === 'synced' ? t('m365.syncedHelp') : t('m365.cloudHelp')}</Typography>
        <FormGroup row>
          <FormControlLabel control={<Checkbox checked={v.autoOnboard} onChange={e => setV({ ...v, autoOnboard: e.target.checked })} />} label={t('m365.autoOn')} />
          <FormControlLabel control={<Checkbox checked={v.autoOffboard} onChange={e => setV({ ...v, autoOffboard: e.target.checked })} />} label={t('m365.autoOff')} />
        </FormGroup>
        <Box>
          <Typography fontWeight={600}>{t('m365.licences')}</Typography>
          {!skus && <Typography variant="body2" color="text.secondary">{t('m365.testFirst')} {(v.licences ?? []).length > 0 && `(${t('m365.chosen', { count: (v.licences ?? []).length })})`}</Typography>}
          {org && <Typography variant="body2">{t('m365.connected', { org })}</Typography>}
          <FormGroup>
            {skus?.map(k => <FormControlLabel key={k.skuId} control={<Checkbox checked={(v.licences ?? []).includes(k.skuId)} onChange={() => toggle(k.skuId)} />}
              label={`${k.skuPartNumber} — ${t('m365.free', { free: k.enabled - k.consumed, total: k.enabled })}`} />)}
          </FormGroup>
        </Box>
        <Stack direction="row" spacing={1}>
          <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
          <Button variant="outlined" disabled={test.isPending} onClick={() => test.mutate()}>{t('m365.test')}</Button>
        </Stack>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('m365.manual')}</Typography>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems="center">
          <TextField size="small" label={t('m365.sam')} value={sam} onChange={e => setSam(e.target.value)} inputProps={{ dir: 'ltr' }} />
          <Button variant="outlined" disabled={!sam.trim() || onboard.isPending || !q.data.settings.enabled} onClick={() => onboard.mutate()}>{t('m365.onboard')}</Button>
        </Stack>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems="center">
          <TextField size="small" label={t('m365.upn')} value={upn} onChange={e => setUpn(e.target.value)} inputProps={{ dir: 'ltr' }} />
          <Button variant="outlined" color="error" disabled={!upn.trim() || offboard.isPending || !q.data.settings.enabled} onClick={() => offboard.mutate()}>{t('m365.offboard')}</Button>
        </Stack>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('m365.history')}</Typography>
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow><TableCell>{t('m365.when')}</TableCell><TableCell>{t('m365.kind')}</TableCell><TableCell>{t('m365.user')}</TableCell><TableCell>{t('m365.status')}</TableCell><TableCell>{t('m365.detail')}</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>
              {q.data.actions.map(a => (
                <TableRow key={a.id}>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(a.at, i18n.language)}</TableCell>
                  <TableCell>{t(`m365.k.${a.kind}`)}</TableCell>
                  <TableCell dir="ltr">{a.upn ?? a.user}</TableCell>
                  <TableCell><Chip size="small" color={statusColor(a.status)} label={t(`m365.st.${a.status}`, { defaultValue: a.status })} /></TableCell>
                  <TableCell sx={{ wordBreak: 'break-word' }}>{a.detail}</TableCell>
                  <TableCell>{a.kind === 'onboard' && a.status === 'done' && q.data.settings.mode === 'cloud' &&
                    <Button size="small" onClick={() => takePw.mutate(a)}>{t('m365.showPw')}</Button>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {q.data.actions.length === 0 && <Typography color="text.secondary">{t('m365.noHistory')}</Typography>}
      </Stack></CardContent></Card>
      <SecretDialog secret={secret?.pw ?? null} account={secret?.user} onClose={() => setSecret(null)} />
    </Stack>
  )
}
