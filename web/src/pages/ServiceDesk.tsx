import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, LinearProgress,
  MenuItem, Stack, Switch, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import {
  api, type Article, type ArticleHit, type ArticleRequest, type Me, type RecurringProblem, type SlaClock, type SlaOverview, type SlaRow, type SlaSettings,
  type Ticket, type TicketSla,
} from '../api'
import { can } from '../perm'
import { QueryError, fmtDate, useNotify } from '../components/common'

const PRIORITIES = ['urgent', 'high', 'normal', 'low'] as const
const DAYS = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'] as const
const CATEGORIES = ['hardware', 'software', 'network', 'printer', 'email', 'account', 'other'] as const

const stateColor = (s: string) => (s === 'breached' ? 'error' : s === 'at-risk' ? 'warning' : s === 'met' || s === 'ok' ? 'success' : 'default') as
  'error' | 'warning' | 'success' | 'default'

/** Working minutes as "45 min" / "3.5 h". */
function useMinutes() {
  const { t } = useTranslation()
  return (m?: number | null) => (m == null ? '—' : m < 60 ? t('sd.mins', { n: Math.round(m) }) : t('sd.hours', { n: Math.round(m / 6) / 10 }))
}

export function SlaChip({ sla, open }: { sla?: TicketSla; open: boolean }) {
  const { t, i18n } = useTranslation()
  if (!sla) return <>—</>
  const running = [sla.response, sla.resolve].find(c => !c.doneUtc && c.dueUtc)
  const label = t(`sd.state.${sla.worst}`) + (open && running?.dueUtc && sla.worst !== 'breached' ? ` · ${fmtDate(running.dueUtc, i18n.language)}` : '')
  return <Chip size="small" variant={sla.worst === 'met' ? 'outlined' : 'filled'} color={stateColor(sla.worst)} label={label} />
}

function ClockLine({ name, c }: { name: string; c: SlaClock }) {
  const { t, i18n } = useTranslation()
  const mins = useMinutes()
  return (
    <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
      <Typography variant="body2" sx={{ minWidth: 90 }}>{t(`sd.${name}`)}</Typography>
      <Chip size="small" color={stateColor(c.state)} label={t(`sd.state.${c.state}`)} />
      <Typography variant="body2" color="text.secondary">
        {t('sd.used', { used: mins(c.usedMinutes), target: mins(c.targetMinutes) })}
        {c.doneUtc ? ` · ${t('sd.doneAt', { at: fmtDate(c.doneUtc, i18n.language) })}` : c.dueUtc ? ` · ${t('sd.dueAt', { at: fmtDate(c.dueUtc, i18n.language) })}` : ''}
      </Typography>
    </Stack>
  )
}

export function TicketSlaInfo({ sla }: { sla?: TicketSla }) {
  if (!sla) return null
  return <Box sx={{ border: 1, borderColor: 'divider', borderRadius: 1, p: 1 }}><ClockLine name="response" c={sla.response} /><ClockLine name="resolution" c={sla.resolve} /></Box>
}

// ---------------- knowledge base ----------------

const toRequest = (a: Article): ArticleRequest => ({
  title: a.title, body: a.body, category: a.category, tags: a.tags, audience: a.audience, published: a.published, fromTicket: a.fromTicket,
})

function ArticleDialog({ id, initial, onClose }: { id?: string; initial: ArticleRequest; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [v, setV] = useState(initial)
  const [tags, setTags] = useState(initial.tags.join(', '))
  const save = useMutation({
    mutationFn: () => {
      const body = { ...v, tags: tags.split(/[,،]/).map(x => x.trim()).filter(Boolean) }
      return id ? api.put<Article>(`/api/kb/${id}`, body) : api.post<Article>('/api/kb', body)
    },
    onSuccess: () => { notify(t('settings.saved')); qc.invalidateQueries({ queryKey: ['kb'] }); onClose() }, onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({
    mutationFn: () => api.del(`/api/kb/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['kb'] }); onClose() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{id ? t('sd.editArticle') : t('sd.newArticle')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
        <TextField label={t('sd.title')} value={v.title} onChange={e => setV({ ...v, title: e.target.value })} />
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField select label={t('hd.category')} value={v.category} onChange={e => setV({ ...v, category: e.target.value })} sx={{ minWidth: 200 }}>
            {CATEGORIES.map(c => <MenuItem key={c} value={c}>{t(`hd.cat.${c}`)}</MenuItem>)}
          </TextField>
          <TextField select label={t('sd.audience')} value={v.audience} onChange={e => setV({ ...v, audience: e.target.value as ArticleRequest['audience'] })} sx={{ minWidth: 240 }}>
            <MenuItem value="everyone">{t('sd.aud.everyone')}</MenuItem><MenuItem value="it">{t('sd.aud.it')}</MenuItem>
          </TextField>
          <TextField label={t('sd.tags')} helperText={t('sd.tagsHelp')} value={tags} onChange={e => setTags(e.target.value)} sx={{ flexGrow: 1 }} />
        </Stack>
        <TextField label={t('sd.body')} helperText={t('sd.bodyHelp')} multiline minRows={10} value={v.body} onChange={e => setV({ ...v, body: e.target.value })} />
        <FormControlLabel control={<Checkbox checked={v.published} onChange={e => setV({ ...v, published: e.target.checked })} />} label={t('sd.published')} />
        {v.fromTicket && <Typography variant="caption" color="text.secondary">{t('sd.fromTicket', { n: v.fromTicket })}</Typography>}
      </Stack></DialogContent>
      <DialogActions>
        {id && <Button color="error" disabled={del.isPending} onClick={() => del.mutate()} sx={{ me: 'auto' }}>{t('common.delete')}</Button>}
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function ArticleChips({ a }: { a: Article }) {
  const { t } = useTranslation()
  return <>
    {!a.published && <Chip size="small" sx={{ ms: 1 }} label={t('sd.draft')} />}
    {a.audience === 'it' && <Chip size="small" sx={{ ms: 1 }} color="info" label={t('sd.aud.it')} />}
  </>
}

/** Inside a ticket: articles that may solve it, send one to the employee, or write one from this ticket. */
export function TicketArticles({ ticket }: { ticket: Ticket }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [open, setOpen] = useState<string | null>(null)
  const [write, setWrite] = useState(false)
  const q = useQuery({ queryKey: ['kb', 'suggest', ticket.id], queryFn: () => api.get<ArticleHit[]>(`/api/kb/suggest/${ticket.id}`), retry: false })
  const send = useMutation({
    mutationFn: (id: string) => api.post<Ticket>(`/api/kb/${id}/send/${ticket.id}`),
    onSuccess: () => { notify(t('sd.sent')); qc.invalidateQueries({ queryKey: ['tickets'] }); qc.invalidateQueries({ queryKey: ['kb'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (q.isError) return null
  const answer = [...ticket.comments].reverse().find(c => !c.internal && c.by !== ticket.user)
  return (
    <Box sx={{ border: 1, borderColor: 'divider', borderRadius: 1, p: 1 }}>
      <Stack direction="row" alignItems="center" spacing={1}>
        <Typography variant="subtitle2" sx={{ flexGrow: 1 }}>{t('sd.suggested')}</Typography>
        <Button size="small" onClick={() => setWrite(true)}>{t('sd.writeFromTicket')}</Button>
      </Stack>
      {(q.data ?? []).length === 0
        ? <Typography variant="body2" color="text.secondary">{t('sd.noSuggestions')}</Typography>
        : q.data!.map(h => (
          <Box key={h.article.id} sx={{ py: 0.5 }}>
            <Stack direction="row" alignItems="center" spacing={1}>
              <Button size="small" sx={{ textAlign: 'start', justifyContent: 'flex-start', flexGrow: 1 }} onClick={() => setOpen(open === h.article.id ? null : h.article.id)}>
                #{h.article.number} {h.article.title}
              </Button>
              <ArticleChips a={h.article} />
              {h.article.published && h.article.audience === 'everyone' &&
                <Button size="small" variant="outlined" disabled={send.isPending} onClick={() => send.mutate(h.article.id)}>{t('sd.sendToUser')}</Button>}
            </Stack>
            {open === h.article.id && <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', px: 1 }}>{h.article.body}</Typography>}
          </Box>
        ))}
      {write && <ArticleDialog onClose={() => setWrite(false)} initial={{
        title: ticket.subject, category: ticket.category, tags: [], audience: 'everyone', published: false, fromTicket: ticket.number,
        body: `${t('sd.tplProblem')}\n${ticket.description}\n\n${t('sd.tplSolution')}\n${answer?.text ?? ''}`,
      }} />}
    </Box>
  )
}

export function KnowledgeTab() {
  const { t, i18n } = useTranslation()
  const [q, setQ] = useState('')
  const [search, setSearch] = useState('')
  const [edit, setEdit] = useState<{ id?: string; initial: ArticleRequest } | null>(null)
  useEffect(() => { const h = setTimeout(() => setSearch(q), 300); return () => clearTimeout(h) }, [q])
  const list = useQuery({ queryKey: ['kb', 'list', search], queryFn: () => api.get<ArticleHit[]>(`/api/kb?q=${encodeURIComponent(search)}`) })
  const rec = useQuery({ queryKey: ['kb', 'recurring'], queryFn: () => api.get<RecurringProblem[]>('/api/kb/recurring') })
  if (list.isError) return <QueryError error={list.error} />
  const blank: ArticleRequest = { title: '', body: '', category: 'other', tags: [], audience: 'everyone', published: true }
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sd.kbHelp')}</Alert>
      {(rec.data ?? []).length > 0 && (
        <Card variant="outlined"><CardContent><Stack spacing={1}>
          <Typography variant="h6">{t('sd.recurring')}</Typography>
          <Typography variant="body2" color="text.secondary">{t('sd.recurringHelp')}</Typography>
          {rec.data!.slice(0, 8).map(r => (
            <Stack key={r.tickets.join(',')} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Chip size="small" color="warning" label={t('sd.times', { count: r.count })} />
              <Typography variant="body2" fontWeight={600}>{r.words.join(' · ')}</Typography>
              <Typography variant="caption" color="text.secondary">{t(`hd.cat.${r.category}`)} · #{r.tickets.slice(0, 6).join(', #')}</Typography>
              <Button size="small" onClick={() => setEdit({ initial: { ...blank, title: r.words.join(' '), category: r.category } })}>{t('sd.writeArticle')}</Button>
            </Stack>
          ))}
        </Stack></CardContent></Card>
      )}
      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Stack direction="row" spacing={1}>
          <TextField size="small" fullWidth label={t('common.search')} value={q} onChange={e => setQ(e.target.value)} />
          <Button variant="contained" onClick={() => setEdit({ initial: blank })} sx={{ whiteSpace: 'nowrap' }}>{t('sd.newArticle')}</Button>
        </Stack>
        {list.isPending ? <LinearProgress /> : list.data.length === 0 ? <Typography color="text.secondary">{t('sd.noArticles')}</Typography> : (
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>#</TableCell><TableCell>{t('sd.title')}</TableCell><TableCell>{t('hd.category')}</TableCell>
              <TableCell>{t('sd.views')}</TableCell><TableCell>{t('sd.solvedCol')}</TableCell><TableCell>{t('sd.votes')}</TableCell>
              <TableCell>{t('sd.sentCol')}</TableCell><TableCell>{t('hd.updated')}</TableCell>
            </TableRow></TableHead>
            <TableBody>{list.data.map(({ article: a }) => (
              <TableRow key={a.id} hover sx={{ cursor: 'pointer' }} onClick={() => setEdit({ id: a.id, initial: toRequest(a) })}>
                <TableCell>{a.number}</TableCell>
                <TableCell>{a.title}<ArticleChips a={a} /></TableCell>
                <TableCell>{t(`hd.cat.${a.category}`)}</TableCell>
                <TableCell>{a.views}</TableCell><TableCell>{a.solved}</TableCell>
                <TableCell>👍 {a.helpful} · 👎 {a.notHelpful}</TableCell><TableCell>{a.sentToUsers}</TableCell>
                <TableCell>{fmtDate(a.updatedUtc, i18n.language)}</TableCell>
              </TableRow>))}</TableBody>
          </Table></Box>)}
      </Stack></CardContent></Card>
      {edit && <ArticleDialog id={edit.id} initial={edit.initial} onClose={() => setEdit(null)} />}
    </Stack>
  )
}

// ---------------- SLA report and settings ----------------

const pct = (met: number, done: number) => (done === 0 ? '—' : `${Math.round((100 * met) / done)}%`)

function ReportTable({ rows, keyLabel, label }: { rows: SlaRow[]; keyLabel: string; label: (k: string) => string }) {
  const { t } = useTranslation()
  const mins = useMinutes()
  return (
    <Box sx={{ overflowX: 'auto' }}><Table size="small">
      <TableHead><TableRow>
        <TableCell>{keyLabel}</TableCell><TableCell>{t('sd.col.tickets')}</TableCell><TableCell>{t('sd.col.responseMet')}</TableCell>
        <TableCell>{t('sd.col.resolveMet')}</TableCell><TableCell>{t('sd.col.avgResponse')}</TableCell><TableCell>{t('sd.col.avgResolve')}</TableCell>
      </TableRow></TableHead>
      <TableBody>{rows.map(r => (
        <TableRow key={r.key}>
          <TableCell dir={keyLabel === t('hd.assigned') ? 'ltr' : undefined}>{label(r.key)}</TableCell><TableCell>{r.tickets}</TableCell>
          <TableCell>{pct(r.responseMet, r.responseDone)}</TableCell><TableCell>{pct(r.resolveMet, r.resolveDone)}</TableCell>
          <TableCell>{mins(r.avgResponseMinutes)}</TableCell><TableCell>{mins(r.avgResolveMinutes)}</TableCell>
        </TableRow>))}</TableBody>
    </Table></Box>
  )
}

export function SlaTab({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [days, setDays] = useState(30)
  const q = useQuery({ queryKey: ['sla', days], queryFn: () => api.get<SlaOverview>(`/api/servicedesk/sla?days=${days}`) })
  const [v, setV] = useState<SlaSettings | null>(null)
  const [holidays, setHolidays] = useState('')
  useEffect(() => { if (q.data) { setV(q.data.settings); setHolidays((q.data.settings.hours.holidays ?? []).join('\n')) } }, [q.data])
  const save = useMutation({
    mutationFn: () => api.put<SlaSettings>('/api/servicedesk/sla/settings', v && {
      ...v, hours: { ...v.hours, holidays: holidays.split(/\s+/).filter(d => /^\d{4}-\d{2}-\d{2}$/.test(d)) },
    }),
    onSuccess: () => { notify(t('settings.saved')); qc.invalidateQueries({ queryKey: ['sla'] }) }, onError: e => notify(e.message, 'error'),
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending || !v) return <LinearProgress />
  const r = q.data.report
  const manage = can(me.roles, 'manageDirectory')
  const dayName = (d: number) => new Intl.DateTimeFormat(i18n.language, { weekday: 'long' }).format(new Date(2026, 11, 6 + d)) // 6 Dec 2026 is a Sunday
  const setTarget = (p: string, k: 'responseMinutes' | 'resolveMinutes', hours: number) =>
    setV({ ...v, targets: { ...v.targets, [p]: { ...v.targets[p], [k]: Math.round(hours * 60) } } })
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('sd.slaHelp')}</Alert>
      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Stack direction="row" spacing={2} alignItems="center">
          <Typography variant="h6" sx={{ flexGrow: 1 }}>{t('sd.report')}</Typography>
          <TextField select size="small" value={days} onChange={e => setDays(+e.target.value)} sx={{ minWidth: 160 }}>
            {[7, 30, 90, 365].map(d => <MenuItem key={d} value={d}>{t('sd.lastDays', { count: d })}</MenuItem>)}
          </TextField>
        </Stack>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <Chip label={t('sd.kpi.tickets', { n: r.overall.tickets })} />
          <Chip color="primary" label={t('sd.kpi.response', { p: pct(r.overall.responseMet, r.overall.responseDone) })} />
          <Chip color="primary" label={t('sd.kpi.resolve', { p: pct(r.overall.resolveMet, r.overall.resolveDone) })} />
          <Chip color={r.openAtRisk ? 'warning' : 'default'} label={t('sd.kpi.atRisk', { n: r.openAtRisk })} />
          <Chip color={r.openBreached ? 'error' : 'default'} label={t('sd.kpi.breached', { n: r.openBreached })} />
        </Stack>
        <ReportTable rows={r.byPriority} keyLabel={t('hd.priority')} label={k => t(`hd.pr.${k}`)} />
        {r.byAssignee.length > 0 && <ReportTable rows={r.byAssignee} keyLabel={t('hd.assigned')} label={k => k} />}
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('sd.settings')}</Typography>
        {!manage && <Alert severity="warning">{t('sd.readOnly')}</Alert>}
        <FormControlLabel control={<Switch checked={v.enabled} disabled={!manage} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('sd.enabled')} />
        <Box sx={{ overflowX: 'auto' }}><Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('hd.priority')}</TableCell><TableCell>{t('sd.responseHours')}</TableCell><TableCell>{t('sd.resolveHours')}</TableCell><TableCell>{t('sd.always')}</TableCell>
          </TableRow></TableHead>
          <TableBody>{PRIORITIES.map(p => (
            <TableRow key={p}>
              <TableCell>{t(`hd.pr.${p}`)}</TableCell>
              <TableCell><TextField size="small" type="number" disabled={!manage} value={v.targets[p].responseMinutes / 60}
                onChange={e => setTarget(p, 'responseMinutes', +e.target.value)} inputProps={{ step: 0.25, min: 0.1 }} sx={{ width: 110 }} /></TableCell>
              <TableCell><TextField size="small" type="number" disabled={!manage} value={v.targets[p].resolveMinutes / 60}
                onChange={e => setTarget(p, 'resolveMinutes', +e.target.value)} inputProps={{ step: 0.5, min: 0.1 }} sx={{ width: 110 }} /></TableCell>
              <TableCell><Checkbox disabled={!manage} checked={v.targets[p].aroundTheClock}
                onChange={e => setV({ ...v, targets: { ...v.targets, [p]: { ...v.targets[p], aroundTheClock: e.target.checked } } })} /></TableCell>
            </TableRow>))}</TableBody>
        </Table></Box>
        <Typography variant="subtitle2">{t('sd.workdays')}</Typography>
        <Stack direction="row" flexWrap="wrap" useFlexGap>
          {[0, 1, 2, 3, 4, 5, 6].map(d => (
            <FormControlLabel key={d} label={dayName(d)} control={<Checkbox disabled={!manage} checked={v.hours.days.includes(DAYS[d])}
              onChange={e => setV({ ...v, hours: { ...v.hours, days: e.target.checked ? [...v.hours.days, DAYS[d]] : v.hours.days.filter(x => x !== DAYS[d]) } })} />} />
          ))}
        </Stack>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField type="time" label={t('sd.start')} disabled={!manage} value={v.hours.start} onChange={e => setV({ ...v, hours: { ...v.hours, start: e.target.value } })} InputLabelProps={{ shrink: true }} />
          <TextField type="time" label={t('sd.end')} disabled={!manage} value={v.hours.end} onChange={e => setV({ ...v, hours: { ...v.hours, end: e.target.value } })} InputLabelProps={{ shrink: true }} />
          <TextField type="number" label={t('sd.warnPercent')} disabled={!manage} value={v.warnPercent} onChange={e => setV({ ...v, warnPercent: +e.target.value })} inputProps={{ min: 50, max: 95 }} />
          <TextField label={t('sd.escalateTo')} helperText={t('sd.escalateHelp')} disabled={!manage} value={v.escalateTo ?? ''}
            onChange={e => setV({ ...v, escalateTo: e.target.value })} inputProps={{ dir: 'ltr' }} sx={{ flexGrow: 1 }} />
        </Stack>
        <TextField multiline minRows={2} label={t('sd.holidays')} helperText={t('sd.holidaysHelp')} disabled={!manage} value={holidays}
          onChange={e => setHolidays(e.target.value)} inputProps={{ dir: 'ltr' }} />
        <FormControlLabel control={<Switch checked={v.alertAtRisk} disabled={!manage} onChange={e => setV({ ...v, alertAtRisk: e.target.checked })} />} label={t('sd.alertAtRisk')} />
        {manage && <Box><Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>}
      </Stack></CardContent></Card>
    </Stack>
  )
}
