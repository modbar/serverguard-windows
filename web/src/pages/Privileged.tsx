import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, FormControlLabel, LinearProgress, MenuItem, Stack, Switch, Table, TableBody, TableCell, TableHead,
  TableRow, TextField, Typography,
} from '@mui/material'
import { api, type Elevation, type Me, type MyElevations, type PrivilegedOverview, type PrivilegedSettings } from '../api'
import { can } from '../perm'
import { ConfirmDialog, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

const stColor = (s: string) => (s === 'active' ? 'success' : s === 'pending' ? 'warning' : s === 'failed' ? 'error' : 'default') as 'success' | 'warning' | 'error' | 'default'

export function Privileged({ me }: { me: Me }) {
  const { t } = useTranslation()
  const admin = can(me.roles, 'manageSecurity')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.privileged')}</Typography>
      <Alert severity="info">{t('jit.help')}</Alert>
      <RequestCard me={me} />
      {admin && <AdminView me={me} />}
    </Stack>
  )
}

function useRemaining(end?: string) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 30_000); return () => clearInterval(id) }, [])
  return end ? Math.max(0, Math.round((new Date(end).getTime() - now) / 60000)) : 0
}

function ElevationRow({ e, onRevoke }: { e: Elevation; onRevoke?: () => void }) {
  const { t, i18n } = useTranslation()
  const left = useRemaining(e.endUtc)
  return (
    <TableRow>
      <TableCell dir="ltr">{e.user}</TableCell>
      <TableCell dir="ltr">{e.group}</TableCell>
      <TableCell><Chip size="small" color={stColor(e.status)} label={t(`jit.st.${e.status}`, { defaultValue: e.status })} />
        {e.status === 'active' && <Typography variant="caption" sx={{ mx: 1 }}>{t('jit.left', { count: left })}</Typography>}
        {e.adTimeToLive && <Chip size="small" variant="outlined" sx={{ mx: 0.5 }} label="AD TTL" />}</TableCell>
      <TableCell>{e.minutes} {t('jit.min')}</TableCell>
      <TableCell>{e.reason}{e.error && <Typography variant="caption" color="error" display="block" dir="ltr">{e.error}</Typography>}</TableCell>
      <TableCell>{fmtDate(e.startUtc ?? e.requestedUtc, i18n.language)}{e.approvedBy && <Typography variant="caption" display="block">{t('jit.approvedBy', { user: e.approvedBy })}</Typography>}</TableCell>
      <TableCell>{onRevoke && e.status === 'active' && <Button size="small" color="error" onClick={onRevoke}>{t('jit.revoke')}</Button>}</TableCell>
    </TableRow>
  )
}

function ElevationTable({ rows, onRevoke }: { rows: Elevation[]; onRevoke?: (id: string) => void }) {
  const { t } = useTranslation()
  if (rows.length === 0) return <Typography color="text.secondary">{t('jit.none')}</Typography>
  return (
    <Box sx={{ overflowX: 'auto' }}><Table size="small">
      <TableHead><TableRow>
        <TableCell>{t('jit.user')}</TableCell><TableCell>{t('jit.group')}</TableCell><TableCell>{t('jit.status')}</TableCell>
        <TableCell>{t('jit.duration')}</TableCell><TableCell>{t('jit.reason')}</TableCell><TableCell>{t('jit.when')}</TableCell><TableCell />
      </TableRow></TableHead>
      <TableBody>{rows.map(e => <ElevationRow key={e.id} e={e} onRevoke={onRevoke ? () => onRevoke(e.id) : undefined} />)}</TableBody>
    </Table></Box>
  )
}

function RequestCard({ me }: { me: Me }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['jit-mine'], queryFn: () => api.get<MyElevations>('/api/privileged/mine'), refetchInterval: 60_000 })
  const [group, setGroup] = useState('Domain Admins')
  const [minutes, setMinutes] = useState(60)
  const [reason, setReason] = useState('')
  const [user, setUser] = useState('')
  const ask = useMutation({
    mutationFn: () => api.post<Elevation>('/api/privileged/elevations', { group, minutes, reason, user: user || undefined }),
    onSuccess: e => {
      notify(e.status === 'active' ? t('jit.granted') : e.status === 'failed' ? e.error ?? 'failed' : t('jit.requested'), e.status === 'failed' ? 'error' : 'success')
      setReason(''); qc.invalidateQueries({ queryKey: ['jit-mine'] }); qc.invalidateQueries({ queryKey: ['jit'] })
    },
    onError: e => notify(e.message, 'error'),
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api.post(`/api/privileged/elevations/${id}/revoke`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['jit-mine'] }); qc.invalidateQueries({ queryKey: ['jit'] }) }, onError: e => notify(e.message, 'error'),
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('jit.ask')}</Typography>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5}>
        <TextField select size="small" label={t('jit.group')} value={group} onChange={e => setGroup(e.target.value)} sx={{ minWidth: 220 }}>
          {d.groups.map(g => <MenuItem key={g} value={g} dir="ltr">{g}</MenuItem>)}
        </TextField>
        <TextField select size="small" label={t('jit.duration')} value={minutes} onChange={e => setMinutes(+e.target.value)} sx={{ minWidth: 140 }}>
          {[15, 30, 60, 120, 240, 480, 1440].filter(m => m <= d.maxMinutes).map(m => <MenuItem key={m} value={m}>{m < 60 ? `${m} ${t('jit.min')}` : `${m / 60} ${t('jit.hours')}`}</MenuItem>)}
        </TextField>
        {can(me.roles, 'manageDomain') && <TextField size="small" label={t('jit.forUser')} value={user} onChange={e => setUser(e.target.value)} placeholder={me.user.split('\\').pop()} />}
      </Stack>
      <TextField size="small" label={t('jit.reason')} value={reason} onChange={e => setReason(e.target.value)} multiline minRows={2} required />
      <Typography variant="caption" color="text.secondary">{d.requireApproval ? t('jit.needsApproval') : t('jit.noApproval')}</Typography>
      <Box><Button variant="contained" disabled={ask.isPending || reason.trim().length < 5} onClick={() => ask.mutate()}>{t('jit.send')}</Button></Box>
      <Typography fontWeight={600}>{t('jit.mine')}</Typography>
      <ElevationTable rows={d.items} onRevoke={id => revoke.mutate(id)} />
    </Stack></CardContent></Card>
  )
}

function AdminView({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const domainAdmin = can(me.roles, 'manageDomain')
  const q = useQuery({ queryKey: ['jit'], queryFn: () => api.get<PrivilegedOverview>('/api/privileged'), refetchInterval: 60_000 })
  const refresh = () => { qc.invalidateQueries({ queryKey: ['jit'] }); qc.invalidateQueries({ queryKey: ['jit-mine'] }) }
  const post = useMutation({
    mutationFn: (v: { url: string; body?: unknown }) => api.post(v.url, v.body),
    onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const [confirm, setConfirm] = useState<null | { title: string; text: string; url: string; body?: unknown }>(null)
  const [protectedAdd, setProtectedAdd] = useState('')
  const [ou, setOu] = useState('')
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  const permanent = d.standing.filter(m => !m.temporary)
  return (
    <>
      {d.error && <Alert severity="error">{d.error}</Alert>}
      <Card><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('jit.activeTitle')} ({d.active.length})</Typography>
        <ElevationTable rows={[...d.active, ...d.pending]} onRevoke={id => post.mutate({ url: `/api/privileged/elevations/${id}/revoke` })} />
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('jit.standingTitle')} ({permanent.length})</Typography>
        <Typography variant="body2" color="text.secondary">{t('jit.standingHelp')}</Typography>
        <Box sx={{ overflowX: 'auto' }}><Table size="small">
          <TableHead><TableRow><TableCell>{t('jit.group')}</TableCell><TableCell>{t('jit.member')}</TableCell><TableCell /></TableRow></TableHead>
          <TableBody>{permanent.map(m => (
            <TableRow key={m.group + m.dn}>
              <TableCell dir="ltr">{m.group}</TableCell>
              <TableCell dir="ltr">{m.name} {m.objectClass !== 'user' && <Chip size="small" label={m.objectClass} />} {m.builtIn && <Chip size="small" color="info" label={t('jit.breakGlass')} />}</TableCell>
              <TableCell>{domainAdmin && !m.builtIn && <Button size="small" color="warning" onClick={() => setConfirm({
                title: t('jit.removeTitle'), text: t('jit.removeText', { member: m.name, group: m.group }), url: '/api/privileged/standing/remove', body: { group: m.group, member: m.dn },
              })}>{t('jit.makeJit')}</Button>}</TableCell>
            </TableRow>))}</TableBody>
        </Table></Box>
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('jit.protectedTitle')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('jit.protectedHelp')}</Typography>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          {d.protectedUsers.map(m => <Chip key={m.distinguishedName} label={m.name} dir="ltr"
            onDelete={domainAdmin ? () => post.mutate({ url: '/api/privileged/protected-users/remove', body: { group: 'Protected Users', member: m.distinguishedName } }) : undefined} />)}
          {d.protectedUsers.length === 0 && <Typography color="text.secondary">{t('jit.protectedEmpty')}</Typography>}
        </Stack>
        {domainAdmin && <Stack direction="row" spacing={1}>
          <TextField size="small" label={t('jit.addAccount')} value={protectedAdd} onChange={e => setProtectedAdd(e.target.value)} />
          <Button disabled={!protectedAdd.trim()} onClick={() => setConfirm({
            title: t('jit.protectedTitle'), text: t('jit.protectedWarn'), url: '/api/privileged/protected-users/add', body: { group: 'Protected Users', member: protectedAdd.trim() },
          })}>{t('jit.add')}</Button>
        </Stack>}
      </Stack></CardContent></Card>

      {domainAdmin && <Card><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('jit.tieringTitle')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('jit.tieringHelp')}</Typography>
        {d.tiering.deployed && <Typography variant="body2">{t('jit.tieringOn', { at: fmtDate(d.tiering.updatedUtc, i18n.language) })}: <span dir="ltr">{d.tiering.linkedTo.join(' · ')}</span></Typography>}
        <Stack direction="row" spacing={1}>
          <OuSelect value={ou} onChange={setOu} label={t('jit.workstationOu')} sx={{ minWidth: 320 }} size="small" />
          <Button variant="contained" color="warning" disabled={!ou} onClick={() => setConfirm({ title: t('jit.tieringTitle'), text: t('jit.tieringWarn'), url: '/api/privileged/tiering', body: { targetDns: [ou] } })}>
            {t('jit.deploy')}
          </Button>
        </Stack>
      </Stack></CardContent></Card>}

      {domainAdmin && <JitSettings s={d.settings} pam={d.pamFeature} onPam={() => setConfirm({ title: t('jit.pamTitle'), text: t('jit.pamWarn'), url: '/api/privileged/pam' })} />}
      <ConfirmDialog open={!!confirm} danger title={confirm?.title ?? ''} text={confirm?.text ?? ''} busy={post.isPending}
        onConfirm={() => { if (confirm) post.mutate({ url: confirm.url, body: confirm.body }); setConfirm(null) }} onClose={() => setConfirm(null)} />
    </>
  )
}

function JitSettings({ s, pam, onPam }: { s: PrivilegedSettings; pam: boolean; onPam: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [groups, setGroups] = useState((s.eligibleGroups ?? []).join('\n'))
  const [max, setMax] = useState(s.maxMinutes)
  const [approval, setApproval] = useState(s.requireApproval)
  const save = useMutation({
    mutationFn: () => api.put('/api/privileged/settings', { eligibleGroups: groups.split('\n').map(x => x.trim()).filter(Boolean), maxMinutes: max, requireApproval: approval }),
    onSuccess: () => { notify(t('settings.saved')); qc.invalidateQueries({ queryKey: ['jit'] }); qc.invalidateQueries({ queryKey: ['jit-mine'] }) },
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('jit.settings')}</Typography>
      <Alert severity={pam ? 'success' : 'warning'} action={pam ? undefined : <Button color="inherit" onClick={onPam}>{t('jit.pamEnable')}</Button>}>
        {pam ? t('jit.pamOn') : t('jit.pamOff')}
      </Alert>
      <TextField label={t('jit.eligible')} helperText={t('jit.eligibleHelp')} multiline minRows={3} value={groups} onChange={e => setGroups(e.target.value)} inputProps={{ dir: 'ltr' }} />
      <TextField type="number" size="small" label={t('jit.max')} value={max} onChange={e => setMax(+e.target.value)} sx={{ maxWidth: 220 }} />
      <FormControlLabel control={<Switch checked={approval} onChange={e => setApproval(e.target.checked)} />} label={t('jit.requireApproval')} />
      <Box><Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>
    </Stack></CardContent></Card>
  )
}
