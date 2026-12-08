import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, FormGroup,
  LinearProgress, Stack, Switch, Tab, Tabs, TextField, Typography,
} from '@mui/material'
import { api, type Approval, type ApprovalSettings, type ApprovalsInfo, type Me } from '../api'
import { can } from '../perm'
import { QueryError, fmtDate, useNotify } from '../components/common'
import { ChatSettingsCard, MyTelegramCard } from './ChatApprovals'

const roles = ['SuperAdmin', 'SecurityOperator', 'DirectoryOperator', 'BackupOperator', 'Auditor', 'Helpdesk']
const statusColor = (s: string) => (s === 'approved' ? 'success' : s === 'pending' ? 'warning' : s === 'rejected' ? 'error' : 'default') as 'success' | 'warning' | 'error' | 'default'

export function Approvals({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [tab, setTab] = useState(0)
  const [result, setResult] = useState<unknown>(null)
  const [params] = useSearchParams()
  const linked = params.get('id') // opened from a Teams card or a Telegram button
  const q = useQuery({ queryKey: ['approvals'], queryFn: () => api.get<ApprovalsInfo>('/api/approvals'), refetchInterval: 30_000 })
  const refresh = () => qc.invalidateQueries({ queryKey: ['approvals'] })
  const decide = useMutation({
    mutationFn: (v: { id: string; approve: boolean; note?: string }) => api.post(`/api/approvals/${v.id}/decide`, { approve: v.approve, note: v.note }),
    onSuccess: () => { notify(t('apr.decided')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const cancel = useMutation({ mutationFn: (id: string) => api.post(`/api/approvals/${id}/cancel`), onSuccess: refresh, onError: e => notify(e.message, 'error') })
  const run = useMutation({
    mutationFn: (a: Approval) => api.replay<unknown>(a),
    onSuccess: d => { notify(t('apr.ran')); setResult(d ?? {}); refresh() }, onError: e => { notify(e.message, 'error'); refresh() },
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  const mine = d.items.filter(a => sameUser(a.requestedBy, me.user))
  const waiting = d.items.filter(a => a.status === 'pending' && !sameUser(a.requestedBy, me.user))
  const lists = [waiting, mine, d.items]
  const kind = (k: string) => t(`apr.kind.${k}`, { defaultValue: k })
  const target = linked ? d.items.find(a => a.id === linked) : undefined

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.approvals')}</Typography>
      <Alert severity="info">{t('apr.help')}</Alert>
      {d.settings.enabled?.length ? null : <Alert severity="warning">{t('apr.off')}</Alert>}
      {linked && (target ? card(target, true) : <Alert severity="warning">{t('chat.notFound')}</Alert>)}
      <Tabs value={tab} onChange={(_, v) => setTab(v)}>
        {d.canApprove && <Tab value={0} label={`${t('apr.tab.waiting')} (${waiting.length})`} />}
        <Tab value={1} label={`${t('apr.tab.mine')} (${mine.length})`} />
        {d.canApprove && <Tab value={2} label={t('apr.tab.all')} />}
      </Tabs>
      {(d.canApprove ? lists[tab] : mine).length === 0 && <Typography color="text.secondary">{t('apr.none')}</Typography>}
      {(d.canApprove ? lists[tab] : mine).map(a => card(a))}
      <MyTelegramCard />
      {can(me.roles, 'manageDomain') && <ChatSettingsCard />}
      {can(me.roles, 'manageDomain') && <SettingsCard s={d.settings} kinds={d.kinds} superAdmin={me.roles.includes('SuperAdmin')} />}
      <Dialog open={result !== null} onClose={() => setResult(null)} maxWidth="md" fullWidth>
        <DialogTitle>{t('apr.result')}</DialogTitle>
        <DialogContent><Box component="pre" dir="ltr" sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: 13 }}>{JSON.stringify(result, null, 2)}</Box></DialogContent>
        <DialogActions><Button onClick={() => setResult(null)}>{t('common.close')}</Button></DialogActions>
      </Dialog>
    </Stack>
  )

  function card(a: Approval, highlight = false) {
    return (
        <Card key={(highlight ? 'linked-' : '') + a.id} variant={highlight ? 'outlined' : undefined} sx={highlight ? { borderColor: 'primary.main', borderWidth: 2 } : undefined}><CardContent>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Chip size="small" color={statusColor(a.status)} label={t(`apr.st.${a.status}`, { defaultValue: a.status })} />
            <Typography fontWeight={600}>{kind(a.kind)}</Typography>
            <Typography variant="body2" color="text.secondary">{t('apr.by', { user: a.requestedBy, at: fmtDate(a.requestedUtc, i18n.language) })}</Typography>
          </Stack>
          <Typography variant="body2" dir="ltr" sx={{ mt: 1, wordBreak: 'break-word', fontFamily: 'monospace' }}>{a.summary}</Typography>
          {a.reason && <Typography variant="body2" sx={{ mt: 0.5 }}>{t('apr.reason')}: {a.reason}</Typography>}
          {a.decidedBy && <Typography variant="caption" color="text.secondary">{t('apr.decidedBy', { user: a.decidedBy, at: fmtDate(a.decidedUtc, i18n.language) })}{a.note ? ` — ${a.note}` : ''}</Typography>}
          <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
            {a.status === 'pending' && d.canApprove && !sameUser(a.requestedBy, me.user) && <Decide busy={decide.isPending} onDecide={(approve, note) => decide.mutate({ id: a.id, approve, note })} />}
            {a.status === 'approved' && sameUser(a.requestedBy, me.user) && a.kind !== 'elevation' &&
              <Button variant="contained" disabled={run.isPending} onClick={() => run.mutate(a)}>{t('apr.runNow')}</Button>}
            {(a.status === 'pending' || a.status === 'approved') && sameUser(a.requestedBy, me.user) &&
              <Button color="inherit" onClick={() => cancel.mutate(a.id)}>{t('apr.cancel')}</Button>}
          </Stack>
        </CardContent></Card>
    )
  }
}

const sameUser = (a: string, b: string) => bare(a) === bare(b)
const bare = (u: string) => u.split('\\').pop()!.split('@')[0].toLowerCase()

function Decide({ busy, onDecide }: { busy: boolean; onDecide: (approve: boolean, note?: string) => void }) {
  const { t } = useTranslation()
  const [note, setNote] = useState('')
  return (
    <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
      <TextField size="small" label={t('apr.note')} value={note} onChange={e => setNote(e.target.value)} />
      <Button variant="contained" color="success" disabled={busy} onClick={() => onDecide(true, note)}>{t('apr.approve')}</Button>
      <Button variant="outlined" color="error" disabled={busy} onClick={() => onDecide(false, note)}>{t('apr.reject')}</Button>
    </Stack>
  )
}

function SettingsCard({ s, kinds, superAdmin }: { s: ApprovalSettings; kinds: string[]; superAdmin: boolean }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [v, setV] = useState(s)
  useEffect(() => setV(s), [s])
  const save = useMutation({
    mutationFn: () => api.put('/api/approvals/settings', v),
    onSuccess: () => { notify(t('settings.saved')); qc.invalidateQueries({ queryKey: ['approvals'] }) }, onError: e => notify(e.message, 'error'),
  })
  const toggle = (list: string[] | undefined, x: string) => (list ?? []).includes(x) ? (list ?? []).filter(y => y !== x) : [...(list ?? []), x]
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('apr.settings')}</Typography>
      <Box>
        <FormControlLabel control={<Switch checked={!!v.adminsSkip} disabled={!superAdmin} onChange={e => setV({ ...v, adminsSkip: e.target.checked })} />}
          label={<Typography fontWeight={600}>{t('apr.adminsSkip')}</Typography>} />
        <Typography variant="body2" color="text.secondary">{t('apr.adminsSkipHelp')}</Typography>
      </Box>
      {v.adminsSkip && <Alert severity="warning">{t('apr.adminsSkipWarn')}</Alert>}
      <Typography variant="body2" color="text.secondary">{t('apr.settingsHelp')}</Typography>
      <FormGroup>
        {kinds.filter(k => k !== 'elevation').map(k => <FormControlLabel key={k} control={<Checkbox checked={!!v.enabled?.includes(k)} onChange={() => setV({ ...v, enabled: toggle(v.enabled, k) })} />}
          label={t(`apr.kind.${k}`, { defaultValue: k })} />)}
      </FormGroup>
      <Typography fontWeight={600}>{t('apr.approvers')}</Typography>
      <FormGroup row>
        {roles.map(r => <FormControlLabel key={r} control={<Checkbox checked={(v.approverRoles?.length ? v.approverRoles : ['SuperAdmin']).includes(r)}
          onChange={() => setV({ ...v, approverRoles: toggle(v.approverRoles?.length ? v.approverRoles : ['SuperAdmin'], r) })} />} label={r} />)}
      </FormGroup>
      <Stack direction="row" spacing={2}>
        <TextField type="number" size="small" label={t('apr.window')} value={v.executeWindowMinutes} onChange={e => setV({ ...v, executeWindowMinutes: +e.target.value })} />
        <TextField type="number" size="small" label={t('apr.pendingHours')} value={v.pendingHours} onChange={e => setV({ ...v, pendingHours: +e.target.value })} />
      </Stack>
      <Alert severity="warning">{t('apr.twoAdmins')}</Alert>
      <Box><Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>
    </Stack></CardContent></Card>
  )
}
