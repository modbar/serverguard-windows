import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, LinearProgress, Link,
  MenuItem, Stack, Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Typography,
} from '@mui/material'
import { api, type AdGroup, type EmployeeRequest, type Me, type PackageSummary, type RequestItem, type Ticket, type TicketSla } from '../api'
import { can } from '../perm'
import { CopyField, QueryError, fmtDate, useNotify } from '../components/common'
import { KnowledgeTab, SlaChip, SlaTab, TicketArticles, TicketSlaInfo } from './ServiceDesk'
import { useSla } from './useSla'
import { TicketAsset } from './Assets'
import { PortalShortcutCard } from './PortalShortcut'
import { RemoteSupportCard } from './RemoteSupport'

const chipColor = (s: string) => (['done', 'resolved', 'closed'].includes(s) ? 'success' : ['rejected', 'failed'].includes(s) ? 'error'
  : ['open', 'pending-it', 'pending-manager', 'urgent', 'high'].includes(s) ? 'warning' : 'default') as 'success' | 'error' | 'warning' | 'default'

export function Helpdesk({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const portal = `${location.origin}/portal`
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.helpdesk')}</Typography>
      <Alert severity="info">{t('hd.help')}<Box sx={{ mt: 1, maxWidth: 420 }}><CopyField value={portal} /></Box></Alert>
      {can(me.roles, 'manageDomain') && <PortalShortcutCard />}
      {can(me.roles, 'manageDomain') && <RemoteSupportCard />}
      <Tabs value={tab} onChange={(_, v) => setTab(v)}>
        <Tab label={t('hd.tickets')} /><Tab label={t('hd.requests')} /><Tab label={t('hd.catalog')} /><Tab label={t('sd.kbTab')} /><Tab label={t('sd.slaTab')} />
      </Tabs>
      {tab === 0 && <Tickets />}
      {tab === 1 && <Requests me={me} />}
      {tab === 2 && <Catalog me={me} />}
      {tab === 3 && <KnowledgeTab />}
      {tab === 4 && <SlaTab me={me} />}
    </Stack>
  )
}

function Tickets() {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState<string | null>(null)
  const [all, setAll] = useState(false)
  const q = useQuery({ queryKey: ['tickets'], queryFn: () => api.get<Ticket[]>('/api/helpdesk'), refetchInterval: 30_000 })
  const sla = useSla()
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const rows = q.data.filter(x => all || ['open', 'in-progress', 'waiting'].includes(x.status))
  const current = q.data.find(x => x.id === open)
  return (
    <Card><CardContent>
      <FormControlLabel control={<Checkbox checked={all} onChange={e => setAll(e.target.checked)} />} label={t('hd.showClosed')} />
      {rows.length === 0 ? <Typography color="text.secondary">{t('hd.noTickets')}</Typography> : (
        <Box sx={{ overflowX: 'auto' }}><Table size="small">
          <TableHead><TableRow>
            <TableCell>#</TableCell><TableCell>{t('hd.subject')}</TableCell><TableCell>{t('hd.user')}</TableCell><TableCell>{t('hd.computer')}</TableCell>
            <TableCell>{t('hd.priority')}</TableCell><TableCell>{t('hd.status')}</TableCell>{sla.size > 0 && <TableCell>SLA</TableCell>}<TableCell>{t('hd.assigned')}</TableCell><TableCell>{t('hd.updated')}</TableCell>
          </TableRow></TableHead>
          <TableBody>{rows.map(x => (
            <TableRow key={x.id} hover sx={{ cursor: 'pointer' }} onClick={() => setOpen(x.id)}>
              <TableCell>{x.number}</TableCell>
              <TableCell>{x.subject} {x.hasScreenshot && '📷'}</TableCell>
              <TableCell dir="ltr">{x.user}</TableCell><TableCell dir="ltr">{x.computer ?? '—'}</TableCell>
              <TableCell><Chip size="small" color={chipColor(x.priority)} label={t(`hd.pr.${x.priority}`)} /></TableCell>
              <TableCell><Chip size="small" color={chipColor(x.status)} label={t(`hd.st.${x.status}`)} /></TableCell>
              {sla.size > 0 && <TableCell><SlaChip sla={sla.get(x.id)} open={['open', 'in-progress', 'waiting'].includes(x.status)} /></TableCell>}
              <TableCell dir="ltr">{x.assignedTo ?? '—'}</TableCell>
              <TableCell>{fmtDate(x.updatedUtc, i18n.language)}</TableCell>
            </TableRow>))}</TableBody>
        </Table></Box>)}
      {current && <TicketDialog t0={current} sla={sla.get(current.id)} onClose={() => setOpen(null)} />}
    </CardContent></Card>
  )
}

function TicketDialog({ t0, sla, onClose }: { t0: Ticket; sla?: TicketSla; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [reply, setReply] = useState('')
  const [internal, setInternal] = useState(false)
  const [msg, setMsg] = useState('')
  const update = useMutation({
    mutationFn: (u: { status?: string; priority?: string; assignedTo?: string; comment?: string; internal?: boolean }) => api.post<Ticket>(`/api/helpdesk/${t0.id}`, u),
    onSuccess: () => { setReply(''); qc.invalidateQueries({ queryKey: ['tickets'] }) }, onError: e => notify(e.message, 'error'),
  })
  const message = useMutation({
    mutationFn: () => api.post<{ online: boolean }>(`/api/helpdesk/${t0.id}/message`, { text: msg }),
    onSuccess: r => { setMsg(''); notify(r.online ? t('hd.msgSent') : t('hd.msgQueued')) }, onError: e => notify(e.message, 'error'),
  })
  const d = t0.device
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>#{t0.number} {t0.subject}</DialogTitle>
      <DialogContent><Stack spacing={1.5}>
        <Typography variant="body2" color="text.secondary">{t0.user} · {t0.computer ?? '—'} · {t(`hd.cat.${t0.category}`)} · {fmtDate(t0.createdUtc, i18n.language)}</Typography>
        <Stack direction="row" spacing={1}>
          <TextField select size="small" label={t('hd.status')} value={t0.status} onChange={e => update.mutate({ status: e.target.value })} sx={{ minWidth: 160 }}>
            {['open', 'in-progress', 'waiting', 'resolved', 'closed'].map(s => <MenuItem key={s} value={s}>{t(`hd.st.${s}`)}</MenuItem>)}
          </TextField>
          <TextField select size="small" label={t('hd.priority')} value={t0.priority} onChange={e => update.mutate({ priority: e.target.value })} sx={{ minWidth: 140 }}>
            {['low', 'normal', 'high', 'urgent'].map(s => <MenuItem key={s} value={s}>{t(`hd.pr.${s}`)}</MenuItem>)}
          </TextField>
          <Button onClick={() => update.mutate({ assignedTo: 'me', status: 'in-progress' })}>{t('hd.takeIt')}</Button>
        </Stack>
        <TicketSlaInfo sla={sla} />
        <Typography sx={{ whiteSpace: 'pre-wrap' }}>{t0.description}</Typography>
        {t0.hasScreenshot && <Box component="img" src={`/api/helpdesk/${t0.id}/screenshot`} alt="screenshot" sx={{ maxWidth: '100%', borderRadius: 1, border: 1, borderColor: 'divider' }} />}
        {d && <Alert severity={d.rebootPending || d.defender?.includes('OFF') || d.memoryPercent > 90 ? 'warning' : 'info'}>
          <b>{t('hd.device')}:</b> <span dir="ltr">{d.machine} · {d.os} · {d.ips.join(', ')}</span><br />
          CPU {d.cpu}% · RAM {d.memoryPercent}% · {d.disks.join(' · ')}{d.rebootPending ? ` · ${t('hd.reboot')}` : ''}{d.defender ? ` · Defender: ${d.defender}` : ''}
        </Alert>}
        {t0.computer && <TicketAsset computer={t0.computer} />}
        {t0.computer && <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <Button variant="outlined" href={`/api/helpdesk/${t0.id}/rdp`}>{t('hd.rdp')}</Button>
          <Typography variant="caption" color="text.secondary" sx={{ alignSelf: 'center' }}>{t('hd.remoteHelp')} <span dir="ltr">msra /offerra {t0.computer}</span></Typography>
        </Stack>}
        {t0.computer && <Stack direction="row" spacing={1}>
          <TextField size="small" fullWidth label={t('hd.popup')} value={msg} onChange={e => setMsg(e.target.value)} />
          <Button disabled={!msg.trim() || message.isPending} onClick={() => message.mutate()}>{t('hd.sendPopup')}</Button>
        </Stack>}
        <TicketArticles ticket={t0} />
        {t0.comments.map((c, i) => (
          <Box key={i} sx={{ borderInlineStart: 3, borderColor: c.internal ? 'warning.main' : 'divider', ps: 1.5 }}>
            <Typography variant="caption" color="text.secondary">{c.by} · {fmtDate(c.at, i18n.language)}{c.internal ? ` · ${t('hd.internal')}` : ''}</Typography>
            <Typography sx={{ whiteSpace: 'pre-wrap' }}>{c.text}</Typography>
          </Box>))}
        <TextField label={t('hd.reply')} multiline minRows={2} value={reply} onChange={e => setReply(e.target.value)} />
        <FormControlLabel control={<Checkbox checked={internal} onChange={e => setInternal(e.target.checked)} />} label={t('hd.internalNote')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.close')}</Button>
        <Button disabled={!reply.trim() || update.isPending} onClick={() => update.mutate({ comment: reply, internal, status: internal ? undefined : 'waiting' })}>{t('hd.sendWait')}</Button>
        <Button variant="contained" disabled={update.isPending} onClick={() => update.mutate({ comment: reply || undefined, internal, status: 'resolved' })}>{t('hd.resolve')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function Requests({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [all, setAll] = useState(false)
  const q = useQuery({ queryKey: ['requests'], queryFn: () => api.get<{ items: RequestItem[]; requests: EmployeeRequest[] }>('/api/requests'), refetchInterval: 30_000 })
  const act = useMutation({
    mutationFn: (v: { id: string; op: 'decide' | 'complete'; approve?: boolean }) => api.post<EmployeeRequest>(`/api/requests/${v.id}/${v.op}`, { approve: v.approve ?? true }),
    onSuccess: r => { notify(r.status === 'failed' ? r.result ?? 'failed' : t('apr.decided'), r.status === 'failed' ? 'error' : 'success'); qc.invalidateQueries({ queryKey: ['requests'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const it = can(me.roles, 'manageDirectory')
  const rows = q.data.requests.filter(r => all || ['pending-it', 'pending-manager', 'approved', 'failed'].includes(r.status))
  return (
    <Card><CardContent>
      <FormControlLabel control={<Checkbox checked={all} onChange={e => setAll(e.target.checked)} />} label={t('hd.showClosed')} />
      {rows.length === 0 ? <Typography color="text.secondary">{t('hd.noRequests')}</Typography> : (
        <Box sx={{ overflowX: 'auto' }}><Table size="small">
          <TableHead><TableRow>
            <TableCell>#</TableCell><TableCell>{t('hd.request')}</TableCell><TableCell>{t('hd.user')}</TableCell><TableCell>{t('hd.status')}</TableCell>
            <TableCell>{t('hd.updated')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>{rows.map(r => (
            <TableRow key={r.id}>
              <TableCell>{r.number}</TableCell>
              <TableCell>{r.title}{r.computer && <Typography variant="caption" dir="ltr" display="block">{r.computer}</Typography>}
                {r.details && <Typography variant="caption" color="text.secondary" display="block">{r.details}</Typography>}
                {r.result && <Typography variant="caption" color={r.status === 'failed' ? 'error' : 'success.main'} display="block">{r.result}</Typography>}</TableCell>
              <TableCell dir="ltr">{r.displayName ?? r.user}{r.manager && <Typography variant="caption" display="block">{t('hd.manager')}: {r.manager}</Typography>}</TableCell>
              <TableCell><Chip size="small" color={chipColor(r.status)} label={t(`hd.rs.${r.status}`)} /></TableCell>
              <TableCell>{fmtDate(r.createdUtc, i18n.language)}</TableCell>
              <TableCell>{it && <Stack direction="row" spacing={0.5}>
                {(r.status === 'pending-it' || r.status === 'pending-manager') && <>
                  <Button size="small" color="success" onClick={() => act.mutate({ id: r.id, op: 'decide', approve: true })}>{t('apr.approve')}</Button>
                  <Button size="small" color="error" onClick={() => act.mutate({ id: r.id, op: 'decide', approve: false })}>{t('apr.reject')}</Button></>}
                {r.status === 'approved' && <Button size="small" onClick={() => act.mutate({ id: r.id, op: 'complete' })}>{t('hd.markDone')}</Button>}
                {r.status === 'failed' && <Button size="small" onClick={() => act.mutate({ id: r.id, op: 'complete' })}>{t('hd.retry')}</Button>}
              </Stack>}</TableCell>
            </TableRow>))}</TableBody>
        </Table></Box>)}
    </CardContent></Card>
  )
}

const emptyItem: Omit<RequestItem, 'id'> = { kind: 'group', name: '', description: '', groupDn: '', approval: 'manager', enabled: true, category: '' }

function Catalog({ me }: { me: Me }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const it = can(me.roles, 'manageDirectory')
  const q = useQuery({ queryKey: ['requests'], queryFn: () => api.get<{ items: RequestItem[]; requests: EmployeeRequest[] }>('/api/requests') })
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups'), enabled: it })
  const pkgs = useQuery({ queryKey: ['software'], queryFn: () => api.get<PackageSummary[]>('/api/software'), enabled: can(me.roles, 'manageDomain'), retry: false })
  const [edit, setEdit] = useState<(Omit<RequestItem, 'id'> & { id?: string }) | null>(null)
  const save = useMutation({
    mutationFn: () => edit!.id ? api.put(`/api/requests/items/${edit!.id}`, edit) : api.post('/api/requests/items', edit),
    onSuccess: () => { setEdit(null); notify(t('settings.saved')); qc.invalidateQueries({ queryKey: ['requests'] }) }, onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({ mutationFn: (id: string) => api.del(`/api/requests/items/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ['requests'] }) })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="body2" color="text.secondary">{t('hd.catalogHelp')}</Typography>
      {it && <Box><Button variant="contained" onClick={() => setEdit({ ...emptyItem })}>{t('hd.addItem')}</Button></Box>}
      <Table size="small">
        <TableHead><TableRow><TableCell>{t('hd.itemName')}</TableCell><TableCell>{t('hd.kind')}</TableCell><TableCell>{t('hd.approval')}</TableCell><TableCell /></TableRow></TableHead>
        <TableBody>{q.data.items.map(i => (
          <TableRow key={i.id}>
            <TableCell>{i.name} {!i.enabled && <Chip size="small" label={t('hd.hidden')} />}{i.groupDn && <Typography variant="caption" dir="ltr" display="block">{i.groupDn}</Typography>}</TableCell>
            <TableCell>{t(`hd.kinds.${i.kind}`)}</TableCell><TableCell>{t(`hd.appr.${i.approval}`)}</TableCell>
            <TableCell>{it && <><Button size="small" onClick={() => setEdit({ ...i })}>{t('hd.edit')}</Button>
              <Button size="small" color="error" onClick={() => del.mutate(i.id)}>{t('common.delete')}</Button></>}</TableCell>
          </TableRow>))}</TableBody>
      </Table>
      {edit && <Dialog open onClose={() => setEdit(null)} maxWidth="sm" fullWidth>
        <DialogTitle>{edit.id ? t('hd.edit') : t('hd.addItem')}</DialogTitle>
        <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
          <TextField select label={t('hd.kind')} value={edit.kind} onChange={e => setEdit({ ...edit, kind: e.target.value as RequestItem['kind'] })}>
            {['group', 'software', 'other'].map(k => <MenuItem key={k} value={k}>{t(`hd.kinds.${k}`)}</MenuItem>)}
          </TextField>
          <TextField label={t('hd.itemName')} value={edit.name} onChange={e => setEdit({ ...edit, name: e.target.value })} placeholder={t('hd.itemExample')} />
          <TextField label={t('common.description')} value={edit.description ?? ''} onChange={e => setEdit({ ...edit, description: e.target.value })} />
          <TextField label={t('hd.category')} value={edit.category ?? ''} onChange={e => setEdit({ ...edit, category: e.target.value })} />
          {edit.kind === 'group' && <TextField select label={t('hd.group')} value={edit.groupDn ?? ''} onChange={e => setEdit({ ...edit, groupDn: e.target.value })} helperText={t('hd.groupHelp')}>
            {(groups.data ?? []).filter(g => !g.isCritical).map(g => <MenuItem key={g.distinguishedName} value={g.distinguishedName} dir="ltr">{g.name}</MenuItem>)}
          </TextField>}
          {edit.kind === 'software' && <TextField select label={t('hd.package')} value={edit.packageId ?? ''} onChange={e => setEdit({ ...edit, packageId: e.target.value })}>
            {(pkgs.data ?? []).filter(p => p.package.ready).map(p => <MenuItem key={p.package.id} value={p.package.id}>{p.package.name} {p.package.version}</MenuItem>)}
          </TextField>}
          <TextField select label={t('hd.approval')} value={edit.approval} onChange={e => setEdit({ ...edit, approval: e.target.value })}>
            {['manager', 'it', 'manager+it', 'none'].filter(a => edit.kind !== 'group' || a !== 'none').map(a => <MenuItem key={a} value={a}>{t(`hd.appr.${a}`)}</MenuItem>)}
          </TextField>
          <FormControlLabel control={<Checkbox checked={edit.enabled} onChange={e => setEdit({ ...edit, enabled: e.target.checked })} />} label={t('hd.visible')} />
          <Typography variant="caption" color="text.secondary">{t('hd.managerNote')} <Link href="/users">{t('nav.users')}</Link></Typography>
        </Stack></DialogContent>
        <DialogActions><Button onClick={() => setEdit(null)}>{t('common.cancel')}</Button>
          <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></DialogActions>
      </Dialog>}
    </Stack></CardContent></Card>
  )
}
