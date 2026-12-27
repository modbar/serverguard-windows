import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, FormControlLabel, Link, Stack, Switch, Table, TableBody, TableCell, TableHead, TableRow,
  TextField, Typography,
} from '@mui/material'
import { api, type ChatApprovalSettings, type ChatLinkCode, type ChatSettingsView, type MyChatStatus } from '../api'
import { CopyField, fmtDate, useNotify } from '../components/common'

/** Every user: link their own Telegram to get approval requests (approvers) or the answers to their requests. */
export function MyTelegramCard() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [code, setCode] = useState<ChatLinkCode | null>(null)
  const q = useQuery({ queryKey: ['chat-me'], queryFn: () => api.get<MyChatStatus>('/api/chat-approvals/me'), refetchInterval: code ? 5000 : false })
  const link = useMutation({
    mutationFn: () => api.post<ChatLinkCode>('/api/chat-approvals/me/link'),
    onSuccess: setCode, onError: e => notify(e.message, 'error'),
  })
  const unlink = useMutation({
    mutationFn: () => api.del('/api/chat-approvals/me/link'),
    onSuccess: () => { setCode(null); void qc.invalidateQueries({ queryKey: ['chat-me'] }) }, onError: e => notify(e.message, 'error'),
  })
  const d = q.data
  useEffect(() => { if (d?.link) setCode(null) }, [d?.link])
  if (!d?.telegramEnabled) return null
  return (
    <Card variant="outlined"><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('chat.myTitle')}</Typography>
      <Typography variant="body2" color="text.secondary">{d.canApprove ? t('chat.myHelpApprover') : t('chat.myHelp')}</Typography>
      {d.link
        ? (
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Chip color={d.link.active ? 'success' : 'warning'} label={d.link.active ? t('chat.linked', { name: d.link.telegramName ?? '' }) : t('chat.expired')} />
            <Typography variant="caption" color="text.secondary">{t('chat.until', { at: fmtDate(d.link.expiresUtc, i18n.language) })}</Typography>
            <Button color="inherit" size="small" disabled={unlink.isPending} onClick={() => unlink.mutate()}>{t('chat.unlink')}</Button>
          </Stack>
        )
        : code
          ? (
            <Stack spacing={1}>
              {code.deepLink && (
                <Typography variant="body2">
                  {t('chat.step1')} <Link href={code.deepLink} target="_blank" rel="noopener" dir="ltr">{code.deepLink}</Link>
                </Typography>
              )}
              <Typography variant="body2">{t('chat.step2', { bot: d.botName ? '@' + d.botName : 'bot' })}</Typography>
              <Box sx={{ maxWidth: 260 }}><CopyField value={code.code} /></Box>
              <Typography variant="caption" color="text.secondary">{t('chat.codeExpires', { at: fmtDate(code.expiresUtc, i18n.language) })}</Typography>
            </Stack>
          )
          : <Box><Button variant="outlined" disabled={link.isPending} onClick={() => link.mutate()}>{t('chat.link')}</Button></Box>}
    </Stack></CardContent></Card>
  )
}

/** Domain admins: switch Telegram / Teams on, and see who is linked. */
export function ChatSettingsCard() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['chat-settings'], queryFn: () => api.get<ChatSettingsView>('/api/chat-approvals/settings') })
  const [v, setV] = useState<ChatApprovalSettings | null>(null)
  useEffect(() => { if (q.data) setV(q.data.settings) }, [q.data])
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['chat-settings'] }); void qc.invalidateQueries({ queryKey: ['chat-me'] }) }
  const save = useMutation({
    mutationFn: () => api.put<ChatApprovalSettings>('/api/chat-approvals/settings', { ...v, linkDays: Number(v?.linkDays) }),
    onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const test = useMutation({
    mutationFn: () => api.post<Record<string, string>>('/api/chat-approvals/test'),
    onSuccess: r => notify(Object.keys(r).length ? Object.entries(r).map(([k, x]) => `${k}: ${x}`).join(' · ') : t('chat.nothingToTest'),
      Object.values(r).every(x => x === 'ok') ? 'success' : 'info'),
    onError: e => notify(e.message, 'error'),
  })
  const revoke = useMutation({
    mutationFn: (user: string) => api.del(`/api/chat-approvals/links?user=${encodeURIComponent(user)}`),
    onSuccess: refresh, onError: e => notify(e.message, 'error'),
  })
  if (!q.data || !v) return null
  const set = (k: keyof ChatApprovalSettings, x: unknown) => setV({ ...v, [k]: x })
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('chat.title')}</Typography>
      <Typography variant="body2" color="text.secondary">{t('chat.help')}</Typography>

      <Typography fontWeight={600}>Telegram</Typography>
      {!q.data.botConfigured && <Alert severity="info">{t('chat.noBot')}</Alert>}
      <FormControlLabel control={<Switch checked={v.telegram} disabled={!q.data.botConfigured} onChange={e => set('telegram', e.target.checked)} />} label={t('chat.telegramOn')} />
      <FormControlLabel control={<Switch checked={v.requireCode} onChange={e => set('requireCode', e.target.checked)} />} label={t('chat.requireCode')} />
      {!v.requireCode && <Alert severity="warning">{t('chat.noCodeWarn')}</Alert>}
      <FormControlLabel control={<Switch checked={v.notifyRequester} onChange={e => set('notifyRequester', e.target.checked)} />} label={t('chat.notifyRequester')} />
      <FormControlLabel control={<Switch checked={v.threatButtons ?? true} onChange={e => set('threatButtons', e.target.checked)} />} label={t('chat.threatButtons')} />
      <TextField size="small" type="number" label={t('chat.linkDays')} value={v.linkDays} onChange={e => set('linkDays', e.target.value)}
        helperText={t('chat.linkDaysHelp')} sx={{ maxWidth: 320 }} />

      <Typography fontWeight={600}>Microsoft Teams</Typography>
      <FormControlLabel control={<Switch checked={v.teams} onChange={e => set('teams', e.target.checked)} />} label={t('chat.teamsOn')} />
      <TextField size="small" label={t('chat.teamsUrl')} value={v.teamsUrl ?? ''} onChange={e => set('teamsUrl', e.target.value)} helperText={t('chat.teamsUrlHelp')}
        slotProps={{ htmlInput: { dir: 'ltr' } }} />
      <TextField size="small" label={t('chat.publicUrl')} value={v.publicUrl ?? ''} onChange={e => set('publicUrl', e.target.value)} helperText={t('chat.publicUrlHelp')}
        placeholder="https://serverguard.company.local:8443" slotProps={{ htmlInput: { dir: 'ltr' } }} />

      <Stack direction="row" spacing={1}>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
        <Button disabled={test.isPending} onClick={() => test.mutate()}>{t('chat.test')}</Button>
      </Stack>

      {q.data.links.length > 0 && (
        <Box sx={{ overflowX: 'auto' }}><Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('chat.colUser')}</TableCell><TableCell>Telegram</TableCell><TableCell>{t('chat.colRole')}</TableCell>
            <TableCell>{t('chat.colSeen')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>{q.data.links.map(l => (
            <TableRow key={l.user}>
              <TableCell dir="ltr">{l.user}</TableCell>
              <TableCell dir="ltr">{l.telegramName ?? '—'}</TableCell>
              <TableCell>{l.canApprove ? t('chat.approver') : t('chat.requester')}</TableCell>
              <TableCell>
                {fmtDate(l.refreshedUtc, i18n.language)}
                {!l.active && <Chip size="small" color="warning" label={t('chat.expired')} sx={{ ml: 1 }} />}
              </TableCell>
              <TableCell align="right"><Button size="small" color="error" disabled={revoke.isPending} onClick={() => revoke.mutate(l.user)}>{t('chat.revoke')}</Button></TableCell>
            </TableRow>
          ))}</TableBody>
        </Table></Box>
      )}
    </Stack></CardContent></Card>
  )
}
