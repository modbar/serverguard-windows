import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, LinearProgress,
  MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { api, type CertOverview, type Me, type WifiProfile } from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

export function Certificates({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const admin = can(me.roles, 'manageDomain')
  const q = useQuery({ queryKey: ['certs'], queryFn: () => api.get<CertOverview>('/api/certificates') })
  const refresh = () => qc.invalidateQueries({ queryKey: ['certs'] })
  const [endpoints, setEndpoints] = useState('')
  const [warn, setWarn] = useState(30)
  const [caName, setCaName] = useState('')
  const [caConfirm, setCaConfirm] = useState(false)
  const [ae, setAe] = useState({ computers: true, users: false })
  const [wifi, setWifi] = useState<WifiProfile>({ ssid: '', method: 'peap', npsServerName: '', caThumbprint: '', wpa3: false })
  const [preview, setPreview] = useState<string | null>(null)
  useEffect(() => {
    if (!q.data) return
    setEndpoints((q.data.settings.endpoints ?? []).join('\n'))
    setWarn(q.data.settings.warnDays)
    if (q.data.settings.wifi) setWifi(q.data.settings.wifi)
    else if (q.data.cas[0]?.thumbprint) setWifi(w => ({ ...w, caThumbprint: q.data!.cas[0].thumbprint }))
  }, [q.data])
  const fail = (e: Error) => notify(e.message, 'error')
  const check = useMutation({ mutationFn: () => api.post('/api/certificates/check'), onSuccess: refresh, onError: fail })
  const save = useMutation({
    mutationFn: () => api.put('/api/certificates/settings', { ...q.data!.settings, endpoints: endpoints.split(/\s+/).filter(Boolean), warnDays: warn }),
    onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: fail,
  })
  const ca = useMutation({ mutationFn: () => api.post('/api/certificates/ca', { name: caName }), onSuccess: () => { setCaConfirm(false); notify(t('cert.caDone')); refresh() }, onError: e => { setCaConfirm(false); fail(e) } })
  const autoEnroll = useMutation({ mutationFn: () => api.post('/api/certificates/autoenroll', ae), onSuccess: () => { notify(t('cert.aeDone')); refresh() }, onError: fail })
  const deployWifi = useMutation({ mutationFn: () => api.post('/api/certificates/wifi', wifi), onSuccess: () => { notify(t('cert.wifiDone')); refresh() }, onError: fail })
  const showPreview = useMutation({
    mutationFn: async () => {
      const res = await fetch('/api/certificates/wifi/preview', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(wifi) })
      const text = await res.text()
      if (!res.ok) { try { throw new Error(JSON.parse(text).error) } catch (e) { throw e instanceof Error ? e : new Error(text) } }
      return text
    },
    onSuccess: setPreview, onError: fail,
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.certificates')}</Typography>
      <Alert severity="info">{t('cert.help')}</Alert>
      {d.error && <Alert severity="warning">{d.error}</Alert>}

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('cert.expiry')}</Typography>
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow><TableCell>{t('cert.source')}</TableCell><TableCell>{t('cert.subject')}</TableCell><TableCell>{t('cert.expires')}</TableCell><TableCell>{t('cert.daysLeft')}</TableCell></TableRow></TableHead>
            <TableBody>
              {d.certificates.map((c, i) => (
                <TableRow key={i}>
                  <TableCell dir="ltr">{c.source}</TableCell>
                  <TableCell sx={{ wordBreak: 'break-word' }}>{c.error ? <Typography variant="body2" color="error">{c.error}</Typography> : c.subject}</TableCell>
                  <TableCell>{c.error ? '—' : fmtDate(c.notAfter, i18n.language)}</TableCell>
                  <TableCell>{!c.error && <Chip size="small" color={c.daysLeft <= 7 ? 'error' : c.daysLeft <= warn ? 'warning' : 'success'} label={c.daysLeft} />}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {d.certificates.length === 0 && <Typography color="text.secondary">{t('cert.noneChecked')}</Typography>}
        <TextField multiline minRows={3} label={t('cert.endpoints')} helperText={t('cert.endpointsHelp')} value={endpoints} onChange={e => setEndpoints(e.target.value)} inputProps={{ dir: 'ltr' }} />
        <TextField type="number" label={t('cert.warnDays')} value={warn} onChange={e => setWarn(+e.target.value)} sx={{ maxWidth: 200 }} />
        <Stack direction="row" spacing={1}>
          <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
          <Button variant="outlined" disabled={check.isPending} onClick={() => check.mutate()}>{t('cert.checkNow')}</Button>
        </Stack>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('cert.ca')}</Typography>
        {d.cas.length === 0 ? <Alert severity="warning">{t('cert.noCa')}</Alert> : d.cas.map(c => (
          <Typography key={c.name} variant="body2">{c.name} — <span dir="ltr">{c.host}</span>{c.expires ? ` — ${t('cert.expires')}: ${fmtDate(c.expires, i18n.language)}` : ''}</Typography>
        ))}
        {admin && d.cas.length === 0 && (
          <Stack direction="row" spacing={1} alignItems="center">
            <TextField size="small" label={t('cert.caName')} value={caName} onChange={e => setCaName(e.target.value)} />
            <Button variant="outlined" disabled={!caName.trim()} onClick={() => setCaConfirm(true)}>{t('cert.installCa')}</Button>
          </Stack>
        )}
      </Stack></CardContent></Card>

      {admin && (
        <Card variant="outlined"><CardContent><Stack spacing={1.5}>
          <Typography variant="h6">{t('cert.autoEnroll')}</Typography>
          <Typography variant="body2" color="text.secondary">{t('cert.aeHelp')}</Typography>
          {d.settings.autoEnrollDeployed && <Chip color="success" label={t('cert.aeOn')} sx={{ alignSelf: 'flex-start' }} />}
          <Stack direction="row">
            <FormControlLabel control={<Checkbox checked={ae.computers} onChange={e => setAe({ ...ae, computers: e.target.checked })} />} label={t('cert.computers')} />
            <FormControlLabel control={<Checkbox checked={ae.users} onChange={e => setAe({ ...ae, users: e.target.checked })} />} label={t('cert.users')} />
          </Stack>
          <Box><Button variant="contained" disabled={autoEnroll.isPending || d.cas.length === 0} onClick={() => autoEnroll.mutate()}>{t('cert.deploy')}</Button></Box>
        </Stack></CardContent></Card>
      )}

      {admin && (
        <Card variant="outlined"><CardContent><Stack spacing={1.5}>
          <Typography variant="h6">{t('cert.wifi')}</Typography>
          <Typography variant="body2" color="text.secondary">{t('cert.wifiHelp')}</Typography>
          {d.settings.wifiDeployedUtc && <Chip color="success" label={t('cert.wifiDeployed', { at: fmtDate(d.settings.wifiDeployedUtc, i18n.language) })} sx={{ alignSelf: 'flex-start' }} />}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField label="SSID" value={wifi.ssid} onChange={e => setWifi({ ...wifi, ssid: e.target.value })} />
            <TextField select label={t('cert.method')} value={wifi.method} onChange={e => setWifi({ ...wifi, method: e.target.value })} sx={{ minWidth: 220 }}>
              <MenuItem value="peap">{t('cert.peap')}</MenuItem><MenuItem value="eap-tls">{t('cert.eapTls')}</MenuItem>
            </TextField>
          </Stack>
          <TextField label={t('cert.nps')} helperText={t('cert.npsHelp')} value={wifi.npsServerName} onChange={e => setWifi({ ...wifi, npsServerName: e.target.value })} inputProps={{ dir: 'ltr' }} />
          <TextField label={t('cert.caThumb')} value={wifi.caThumbprint ?? ''} onChange={e => setWifi({ ...wifi, caThumbprint: e.target.value })} inputProps={{ dir: 'ltr' }} />
          <FormControlLabel control={<Checkbox checked={wifi.wpa3} onChange={e => setWifi({ ...wifi, wpa3: e.target.checked })} />} label={t('cert.wpa3')} />
          <Alert severity="warning">{t('cert.wifiTest')}</Alert>
          <Stack direction="row" spacing={1}>
            <Button variant="outlined" disabled={showPreview.isPending} onClick={() => showPreview.mutate()}>{t('cert.preview')}</Button>
            <Button variant="contained" disabled={deployWifi.isPending || !wifi.ssid || !wifi.npsServerName} onClick={() => deployWifi.mutate()}>{t('cert.deploy')}</Button>
          </Stack>
        </Stack></CardContent></Card>
      )}

      <ConfirmDialog open={caConfirm} title={t('cert.installCa')} text={t('cert.caConfirm')} busy={ca.isPending} onConfirm={() => ca.mutate()} onClose={() => setCaConfirm(false)} />
      <Dialog open={preview !== null} onClose={() => setPreview(null)} maxWidth="md" fullWidth>
        <DialogTitle>{t('cert.preview')}</DialogTitle>
        <DialogContent><Box component="pre" dir="ltr" sx={{ whiteSpace: 'pre-wrap', fontSize: 12 }}>{preview}</Box></DialogContent>
        <DialogActions><Button onClick={() => setPreview(null)}>{t('common.close')}</Button></DialogActions>
      </Dialog>
    </Stack>
  )
}
