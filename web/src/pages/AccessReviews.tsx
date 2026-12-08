import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  IconButton, LinearProgress, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/Delete'
import EditIcon from '@mui/icons-material/Edit'
import { api, type AdGroup, type Me, type ReviewCampaign, type ReviewItem, type ReviewOverview, type ReviewTemplate, type ReviewTemplateRequest } from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'
import { can } from '../perm'

const blank: ReviewTemplateRequest = {
  name: '', groups: [], reviewer: 'manager', fallbackReviewer: '', durationDays: 14, frequency: 'quarterly', defaultDecision: 'keep', autoRemove: false, enabled: true,
}

export function AccessReviews({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const manage = can(me.roles, 'manageDirectory')
  const q = useQuery({ queryKey: ['reviews'], queryFn: () => api.get<ReviewOverview>('/api/access-reviews/'), refetchInterval: 60_000 })
  const [edit, setEdit] = useState<{ id?: string; v: ReviewTemplateRequest } | null>(null)
  const [del, setDel] = useState<ReviewTemplate | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['reviews'] })
  const fail = (e: Error) => notify(e.message, 'error')
  const start = useMutation({
    mutationFn: (id: string) => api.post<{ id: string; total: number }>(`/api/access-reviews/templates/${id}/start`),
    onSuccess: s => { notify(t('rv.started', { count: s.total })); refresh(); setOpen(s.id) }, onError: fail,
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/api/access-reviews/templates/${id}`),
    onSuccess: () => { setDel(null); refresh() }, onError: e => { setDel(null); fail(e) },
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  if (open) return <CampaignView id={open} manage={manage} onBack={() => { setOpen(null); refresh() }} />

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.accessReviews')}</Typography>
      <Alert severity="info">{t('rv.help')}</Alert>

      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Typography variant="h6">{t('rv.templates')}</Typography>
          {manage && <Button variant="contained" onClick={() => setEdit({ v: blank })}>{t('rv.new')}</Button>}
        </Stack>
        {q.data.templates.length === 0 ? <Typography color="text.secondary">{t('rv.noTemplates')}</Typography> : (
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('rv.name')}</TableCell><TableCell>{t('rv.groups')}</TableCell><TableCell>{t('rv.reviewer')}</TableCell>
              <TableCell>{t('rv.frequency')}</TableCell><TableCell>{t('rv.next')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {q.data.templates.map(({ template: x, nextStart }) => (
                <TableRow key={x.id}>
                  <TableCell>{x.name}{!x.enabled && <Chip size="small" sx={{ mx: 1 }} label={t('rv.paused')} />}</TableCell>
                  <TableCell>{x.groups.length}</TableCell>
                  <TableCell>{t(`rv.mode.${x.reviewer}`)}{x.fallbackReviewer && <Typography variant="caption" display="block" dir="ltr">{x.fallbackReviewer}</Typography>}</TableCell>
                  <TableCell>{t(`rv.freq.${x.frequency}`)}</TableCell>
                  <TableCell>{nextStart ? fmtDate(nextStart, i18n.language) : '—'}</TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>
                    {manage && <>
                      <Button size="small" disabled={start.isPending} onClick={() => start.mutate(x.id)}>{t('rv.startNow')}</Button>
                      <IconButton size="small" onClick={() => setEdit({ id: x.id, v: { ...x, fallbackReviewer: x.fallbackReviewer ?? '' } })}><EditIcon fontSize="small" /></IconButton>
                      <IconButton size="small" onClick={() => setDel(x)}><DeleteIcon fontSize="small" /></IconButton>
                    </>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table></Box>
        )}
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('rv.rounds')}</Typography>
        {q.data.campaigns.length === 0 ? <Typography color="text.secondary">{t('rv.noRounds')}</Typography> : (
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('rv.name')}</TableCell><TableCell>{t('rv.due')}</TableCell><TableCell>{t('rv.progress')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {q.data.campaigns.map(c => (
                <TableRow key={c.id} hover sx={{ cursor: 'pointer' }} onClick={() => setOpen(c.id)}>
                  <TableCell>{c.name}</TableCell>
                  <TableCell>{fmtDate(c.dueUtc, i18n.language)}</TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                      <Chip size="small" label={t('rv.total', { count: c.total })} />
                      {c.pending > 0 && <Chip size="small" color="warning" label={t('rv.pendingN', { count: c.pending })} />}
                      <Chip size="small" color="success" label={t('rv.keepN', { count: c.keep })} />
                      {c.remove > 0 && <Chip size="small" color="error" label={t('rv.removeN', { count: c.remove })} />}
                      {c.needsIt > 0 && <Chip size="small" color="error" variant="outlined" label={t('rv.needsItN', { count: c.needsIt })} />}
                    </Stack>
                  </TableCell>
                  <TableCell>{c.closed ? <Chip size="small" label={t('rv.closed')} /> : <Chip size="small" color="primary" label={t('rv.open')} />}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table></Box>
        )}
      </Stack></CardContent></Card>

      {edit && <TemplateDialog init={edit.v} id={edit.id} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      <ConfirmDialog open={!!del} title={t('rv.delete')} text={t('rv.deleteText', { name: del?.name })} danger busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}

function TemplateDialog({ init, id, onClose, onSaved }: { init: ReviewTemplateRequest; id?: string; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [v, setV] = useState(init)
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const byDn = useMemo(() => new Map((groups.data ?? []).map(g => [g.distinguishedName, g])), [groups.data])
  const save = useMutation({
    mutationFn: () => {
      const body = { ...v, fallbackReviewer: v.fallbackReviewer?.trim() || null }
      return id ? api.put(`/api/access-reviews/templates/${id}`, body) : api.post('/api/access-reviews/templates', body)
    },
    onSuccess: () => { notify(t('settings.saved')); onSaved() }, onError: (e: Error) => notify(e.message, 'error'),
  })
  const privileged = v.groups.some(dn => byDn.get(dn)?.isCritical)
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{id ? t('rv.edit') : t('rv.new')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField label={t('rv.name')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} placeholder={t('rv.namePh')} />
        <Autocomplete multiple options={(groups.data ?? []).map(g => g.distinguishedName)} value={v.groups} loading={groups.isPending}
          getOptionLabel={dn => byDn.get(dn)?.name ?? dn}
          onChange={(_, val) => setV({ ...v, groups: val })}
          renderTags={(val, getTagProps) => val.map((dn, i) => <Chip {...getTagProps({ index: i })} key={dn} size="small" color={byDn.get(dn)?.isCritical ? 'error' : 'default'} label={byDn.get(dn)?.name ?? dn} />)}
          renderInput={p => <TextField {...p} label={t('rv.groups')} helperText={t('rv.groupsHelp')} />} />
        {privileged && <Alert severity="warning">{t('rv.privilegedNote')}</Alert>}
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
          <TextField select label={t('rv.reviewer')} value={v.reviewer} onChange={e => setV({ ...v, reviewer: e.target.value })} sx={{ minWidth: 240 }}>
            {['manager', 'owner', 'fixed'].map(m => <MenuItem key={m} value={m}>{t(`rv.mode.${m}`)}</MenuItem>)}
          </TextField>
          <TextField label={v.reviewer === 'fixed' ? t('rv.fixedReviewer') : t('rv.fallback')} helperText={t('rv.fallbackHelp')} value={v.fallbackReviewer ?? ''}
            onChange={e => setV({ ...v, fallbackReviewer: e.target.value })} inputProps={{ dir: 'ltr' }} fullWidth />
        </Stack>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
          <TextField select label={t('rv.frequency')} value={v.frequency} onChange={e => setV({ ...v, frequency: e.target.value })} sx={{ minWidth: 200 }}>
            {['manual', 'quarterly', 'semiannual', 'annual'].map(f => <MenuItem key={f} value={f}>{t(`rv.freq.${f}`)}</MenuItem>)}
          </TextField>
          <TextField type="number" label={t('rv.duration')} value={v.durationDays} onChange={e => setV({ ...v, durationDays: +e.target.value })} sx={{ maxWidth: 180 }} />
          <TextField select label={t('rv.default')} value={v.defaultDecision} onChange={e => setV({ ...v, defaultDecision: e.target.value })} sx={{ minWidth: 240 }}>
            <MenuItem value="keep">{t('rv.defaultKeep')}</MenuItem><MenuItem value="remove">{t('rv.defaultRemove')}</MenuItem>
          </TextField>
        </Stack>
        <FormControlLabel control={<Checkbox checked={v.autoRemove} onChange={e => setV({ ...v, autoRemove: e.target.checked })} />} label={t('rv.autoRemove')} />
        <Typography variant="caption" color="text.secondary">{t('rv.autoRemoveHelp')}</Typography>
        <FormControlLabel control={<Checkbox checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('rv.enabled')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending || !v.name.trim() || v.groups.length === 0} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function CampaignView({ id, manage, onBack }: { id: string; manage: boolean; onBack: () => void }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['review', id], queryFn: () => api.get<ReviewCampaign>(`/api/access-reviews/campaigns/${id}`) })
  const [filter, setFilter] = useState('pending')
  const [closing, setClosing] = useState(false)
  const refresh = () => qc.invalidateQueries({ queryKey: ['review', id] })
  const fail = (e: Error) => notify(e.message, 'error')
  const decide = useMutation({
    mutationFn: ({ item, decision }: { item: ReviewItem; decision: string }) =>
      api.post(`/api/access-reviews/campaigns/${id}/items/${item.id}/decide`, { decision, note: null }),
    onSuccess: refresh, onError: fail,
  })
  const apply = useMutation({ mutationFn: (item: ReviewItem) => api.post(`/api/access-reviews/campaigns/${id}/items/${item.id}/apply`), onSuccess: refresh, onError: fail })
  const close = useMutation({
    mutationFn: () => api.post(`/api/access-reviews/campaigns/${id}/close`),
    onSuccess: () => { setClosing(false); notify(t('rv.closedOk')); refresh() }, onError: e => { setClosing(false); fail(e) },
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const c = q.data
  const counts = {
    pending: c.items.filter(i => i.decision === 'pending').length,
    remove: c.items.filter(i => i.decision === 'remove').length,
    needsIt: c.items.filter(i => i.applied === 'needs-it').length,
    all: c.items.length,
  }
  const shown = c.items.filter(i => filter === 'all' || (filter === 'needsIt' ? i.applied === 'needs-it' : i.decision === filter))
  return (
    <Stack spacing={2}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Button onClick={onBack}>{t('rv.back')}</Button>
        <Typography variant="h5" fontWeight={700} sx={{ flexGrow: 1 }}>{c.name}</Typography>
        <Button href={`/api/access-reviews/campaigns/${id}/export`}>{t('rv.export')}</Button>
        {manage && !c.closed && <Button color="warning" variant="outlined" onClick={() => setClosing(true)}>{t('rv.closeNow')}</Button>}
      </Stack>
      <Typography color="text.secondary">
        {t('rv.window', { from: fmtDate(c.startedUtc, i18n.language), to: fmtDate(c.dueUtc, i18n.language) })} · {t(c.defaultDecision === 'remove' ? 'rv.defaultRemove' : 'rv.defaultKeep')}
        {c.autoRemove ? ` · ${t('rv.autoRemove')}` : ''}
      </Typography>
      {(c.warnings ?? []).map(w => <Alert key={w} severity="warning">{w}</Alert>)}
      <Tabs value={filter} onChange={(_, v) => setFilter(v)} variant="scrollable">
        {(['pending', 'remove', 'needsIt', 'all'] as const).map(k => <Tab key={k} value={k} label={`${t(`rv.f.${k}`)} (${counts[k]})`} />)}
      </Tabs>
      <Box sx={{ overflowX: 'auto' }}><Table size="small">
        <TableHead><TableRow>
          <TableCell>{t('rv.member')}</TableCell><TableCell>{t('rv.group')}</TableCell><TableCell>{t('rv.reviewer')}</TableCell>
          <TableCell>{t('rv.decision')}</TableCell><TableCell />
        </TableRow></TableHead>
        <TableBody>
          {shown.map(i => (
            <TableRow key={i.id}>
              <TableCell>{i.memberName}<Typography variant="caption" display="block" dir="ltr">{i.memberSam}</Typography></TableCell>
              <TableCell>{i.groupName}{i.privileged && <Chip size="small" color="error" variant="outlined" sx={{ mx: 1 }} label={t('rv.admin')} />}</TableCell>
              <TableCell dir="ltr">{i.reviewer ?? 'IT'}</TableCell>
              <TableCell>
                <Chip size="small" color={i.decision === 'keep' ? 'success' : i.decision === 'remove' ? 'error' : 'warning'} label={t(`rv.d.${i.decision}`)} />
                {i.applied && <Chip size="small" variant="outlined" sx={{ mx: 0.5 }} label={t(`rv.a.${i.applied}`)} />}
                {i.decidedBy && <Typography variant="caption" display="block">{i.decidedBy} · {i.decidedUtc && fmtDate(i.decidedUtc, i18n.language)}</Typography>}
                {i.note && <Typography variant="caption" display="block" color="text.secondary">{i.note}</Typography>}
                {i.applyError && <Typography variant="caption" display="block" color="error">{i.applyError}</Typography>}
              </TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>
                {manage && !c.closed && <>
                  <Button size="small" color="success" disabled={decide.isPending} onClick={() => decide.mutate({ item: i, decision: 'keep' })}>{t('rv.keep')}</Button>
                  <Button size="small" color="error" disabled={decide.isPending} onClick={() => decide.mutate({ item: i, decision: 'remove' })}>{t('rv.remove')}</Button>
                </>}
                {manage && i.applied === 'needs-it' &&
                  <Tooltip title={t('rv.applyHelp')}><Button size="small" variant="outlined" color="error" disabled={apply.isPending} onClick={() => apply.mutate(i)}>{t('rv.apply')}</Button></Tooltip>}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table></Box>
      {shown.length === 0 && <Typography color="text.secondary">{t('rv.nothing')}</Typography>}
      <ConfirmDialog open={closing} title={t('rv.closeNow')} text={t('rv.closeText', { count: counts.pending, decision: t(c.defaultDecision === 'remove' ? 'rv.defaultRemove' : 'rv.defaultKeep') })}
        danger busy={close.isPending} onConfirm={() => close.mutate()} onClose={() => setClosing(false)} />
    </Stack>
  )
}
