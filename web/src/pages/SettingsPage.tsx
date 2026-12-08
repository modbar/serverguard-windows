import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Autocomplete, Box, Button, Card, CardContent, FormControlLabel, Grid, LinearProgress, MenuItem, Stack, Switch, TextField, Typography } from '@mui/material'
import { api, type NotificationSettings } from '../api'
import { useNotify } from '../components/common'

export function SettingsPage() {
  const { t } = useTranslation()
  const notify = useNotify()
  const q = useQuery({ queryKey: ['notify-settings'], queryFn: () => api.get<NotificationSettings>('/api/settings/notifications') })
  const [f, setF] = useState<NotificationSettings | null>(null)
  const [results, setResults] = useState<Record<string, string> | null>(null)
  const v = f ?? q.data
  const save = useMutation({
    mutationFn: () => api.put<NotificationSettings>('/api/settings/notifications', v),
    onSuccess: () => { setF(null); void q.refetch(); notify(t('settings.saved')) }, onError: e => notify(e.message, 'error'),
  })
  const test = useMutation({ mutationFn: () => api.post<Record<string, string>>('/api/settings/notifications/test'), onSuccess: setResults, onError: e => notify(e.message, 'error') })
  if (q.isError) return <Alert severity="error">{q.error.message}</Alert>
  if (!v) return <LinearProgress />
  const set = <K extends keyof NotificationSettings>(k: K, patch: Partial<NotificationSettings[K]>) =>
    setF({ ...v, [k]: { ...(v[k] as object), ...patch } })

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.settings')}</Typography>
      <Alert severity="info">{t('settings.help')}</Alert>
      <Card><CardContent>
        <TextField select size="small" label={t('settings.minSeverity')} value={v.minSeverity} sx={{ width: 260 }}
          onChange={e => setF({ ...v, minSeverity: e.target.value as NotificationSettings['minSeverity'] })}>
          <MenuItem value="info">{t('dash.sev.info')}</MenuItem><MenuItem value="warning">{t('dash.sev.warning')}</MenuItem><MenuItem value="critical">{t('dash.sev.critical')}</MenuItem>
        </TextField>
      </CardContent></Card>

      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ height: '100%' }}><CardContent><Stack spacing={2}>
            <FormControlLabel control={<Switch checked={v.email.enabled} onChange={e => set('email', { enabled: e.target.checked })} />} label={<b>{t('settings.email')}</b>} />
            <Stack direction="row" spacing={1}>
              <TextField fullWidth size="small" label="SMTP" value={v.email.host ?? ''} onChange={e => set('email', { host: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <TextField size="small" type="number" label="Port" value={v.email.port} sx={{ width: 100 }} onChange={e => set('email', { port: Number(e.target.value) })} />
            </Stack>
            <FormControlLabel control={<Switch checked={v.email.useSsl} onChange={e => set('email', { useSsl: e.target.checked })} />} label="SSL/TLS" />
            <TextField size="small" label={t('settings.user')} value={v.email.user ?? ''} onChange={e => set('email', { user: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            <TextField size="small" type="password" label={t('settings.password')} value={v.email.password ?? ''} onChange={e => set('email', { password: e.target.value })} />
            <TextField size="small" label={t('settings.from')} value={v.email.from ?? ''} onChange={e => set('email', { from: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            <Autocomplete multiple freeSolo size="small" options={[] as string[]} value={v.email.to ?? []} onChange={(_, x) => set('email', { to: x })}
              renderInput={p => <TextField {...p} label={t('settings.to')} />} />
          </Stack></CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 6 }}>
          <Stack spacing={2}>
            <Card><CardContent><Stack spacing={2}>
              <FormControlLabel control={<Switch checked={v.telegram.enabled} onChange={e => set('telegram', { enabled: e.target.checked })} />} label={<b>Telegram</b>} />
              <TextField size="small" type="password" label={t('settings.botToken')} value={v.telegram.botToken ?? ''} onChange={e => set('telegram', { botToken: e.target.value })} />
              <TextField size="small" label="Chat ID" value={v.telegram.chatId ?? ''} onChange={e => set('telegram', { chatId: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            </Stack></CardContent></Card>
            <Card><CardContent><Stack spacing={2}>
              <FormControlLabel control={<Switch checked={v.webhook.enabled} onChange={e => set('webhook', { enabled: e.target.checked })} />} label={<b>Teams / Slack webhook</b>} />
              <TextField size="small" type="password" label="https://..." value={v.webhook.url ?? ''} onChange={e => set('webhook', { url: e.target.value })} />
            </Stack></CardContent></Card>
            <Card><CardContent><Stack spacing={2}>
              <FormControlLabel control={<Switch checked={v.syslog.enabled} onChange={e => set('syslog', { enabled: e.target.checked })} />} label={<b>{t('settings.syslog')}</b>} />
              <Stack direction="row" spacing={1}>
                <TextField fullWidth size="small" label={t('settings.host')} value={v.syslog.host ?? ''} onChange={e => set('syslog', { host: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
                <TextField size="small" type="number" label="Port" value={v.syslog.port} sx={{ width: 100 }} onChange={e => set('syslog', { port: Number(e.target.value) })} />
                <TextField select size="small" value={v.syslog.protocol} sx={{ width: 100 }} onChange={e => set('syslog', { protocol: e.target.value })}>
                  <MenuItem value="udp">UDP</MenuItem><MenuItem value="tcp">TCP</MenuItem>
                </TextField>
              </Stack>
              <FormControlLabel control={<Switch checked={v.syslog.forwardAudit} onChange={e => set('syslog', { forwardAudit: e.target.checked })} />} label={t('settings.forwardAudit')} />
            </Stack></CardContent></Card>
          </Stack>
        </Grid>
      </Grid>
      {results && <Alert severity={Object.values(results).every(r => r === 'ok') ? 'success' : 'warning'}>
        {Object.keys(results).length === 0 ? t('settings.noChannels') : Object.entries(results).map(([k, r]) => <Box key={k}><b>{k}</b>: {r}</Box>)}
      </Alert>}
      <Stack direction="row" spacing={1}>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
        <Button variant="outlined" disabled={test.isPending || !!f} onClick={() => test.mutate()}>{t('settings.test')}</Button>
      </Stack>
    </Stack>
  )
}
