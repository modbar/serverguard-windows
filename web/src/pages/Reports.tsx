import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, FormGroup,
  IconButton, LinearProgress, MenuItem, Stack, TextField, Typography,
} from '@mui/material'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/Delete'
import SendIcon from '@mui/icons-material/Send'
import { api, type Me, type ReportSchedule } from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

type Info = { sections: string[]; schedules: ReportSchedule[] }

export function Reports({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const admin = can(me.roles, 'manageDomain')
  const q = useQuery({ queryKey: ['reports'], queryFn: () => api.get<Info>('/api/reports') })
  const [picked, setPicked] = useState<string[] | null>(null)
  const [lang, setLang] = useState(i18n.language === 'en' ? 'en' : 'ar')
  const [edit, setEdit] = useState<ReportSchedule | null>(null)
  const [del, setDel] = useState<ReportSchedule | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['reports'] })
  const run = useMutation({
    mutationFn: (id: string) => api.post<Record<string, string>>(`/api/reports/schedules/${id}/run`),
    onSuccess: r => { notify(Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(' — '), Object.values(r).every(v => v === 'ok') ? 'success' : 'error'); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({ mutationFn: (id: string) => api.del(`/api/reports/schedules/${id}`), onSuccess: () => { setDel(null); refresh() }, onError: e => notify(e.message, 'error') })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const sections = picked ?? q.data.sections
  const toggle = (s: string) => setPicked(sections.includes(s) ? sections.filter(x => x !== s) : [...sections, s])
  const download = (format: string) =>
    window.open(`/api/reports/download?sections=${sections.join(',')}&format=${format}&lang=${lang}`, '_blank')
  const freq = (s: ReportSchedule) => s.frequency === 'daily' ? t('rep.dailyAt', { h: s.hour })
    : s.frequency === 'weekly' ? t('rep.weeklyAt', { d: t(`rep.day.${s.dayOfWeek}`), h: s.hour }) : t('rep.monthlyAt', { d: s.dayOfMonth, h: s.hour })

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.reports')}</Typography>
      <Alert severity="info">{t('rep.help')}</Alert>
      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('rep.now')}</Typography>
        <Sections all={q.data.sections} value={sections} onToggle={toggle} />
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <TextField select size="small" label={t('rep.language')} value={lang} onChange={e => setLang(e.target.value)} sx={{ minWidth: 120 }}>
            <MenuItem value="ar">العربية</MenuItem><MenuItem value="en">English</MenuItem>
          </TextField>
          <Button variant="contained" disabled={!sections.length} onClick={() => download('xlsx')}>{t('rep.excel')}</Button>
          <Button variant="outlined" disabled={!sections.length} onClick={() => download('html')}>{t('rep.html')}</Button>
        </Stack>
        <Typography variant="caption" color="text.secondary">{t('rep.pdfHint')}</Typography>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Stack direction="row" alignItems="center">
          <Typography variant="h6" sx={{ flexGrow: 1 }}>{t('rep.scheduled')}</Typography>
          {admin && <Button variant="contained" onClick={() => setEdit(newSchedule(q.data.sections, lang))}>{t('rep.addSchedule')}</Button>}
        </Stack>
        {q.data.schedules.length === 0 && <Typography color="text.secondary">{t('rep.noSchedules')}</Typography>}
        {q.data.schedules.map(s => (
          <Card key={s.id} variant="outlined"><CardContent>
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Chip size="small" color={s.enabled ? 'success' : 'default'} label={s.enabled ? t('rep.on') : t('rep.off')} />
              <Typography fontWeight={600} sx={{ flexGrow: 1 }}>{s.name}</Typography>
              {admin && <>
                <IconButton size="small" title={t('rep.sendNow')} disabled={run.isPending} onClick={() => run.mutate(s.id)}><SendIcon /></IconButton>
                <IconButton size="small" onClick={() => setEdit(s)}><EditIcon /></IconButton>
                <IconButton size="small" onClick={() => setDel(s)}><DeleteIcon /></IconButton>
              </>}
            </Stack>
            <Typography variant="body2" color="text.secondary">
              {freq(s)} — {[s.email && t('rep.email'), s.telegram && 'Telegram'].filter(Boolean).join(' + ')} — {[s.excel && 'Excel', s.html && 'HTML'].filter(Boolean).join(' + ')}
            </Typography>
            <Typography variant="body2">{s.sections.map(x => t(`rep.sec.${x}`)).join('، ')}</Typography>
            {s.lastRunUtc && <Typography variant="caption" color="text.secondary">{t('rep.lastRun', { at: fmtDate(s.lastRunUtc, i18n.language), result: s.lastResult ?? '' })}</Typography>}
          </CardContent></Card>
        ))}
        <Typography variant="caption" color="text.secondary">{t('rep.channelsHint')}</Typography>
      </Stack></CardContent></Card>

      {edit && <ScheduleDialog all={q.data.sections} value={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      <ConfirmDialog open={!!del} title={t('rep.deleteTitle', { name: del?.name })} text={t('rep.deleteText')} danger busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}

const newSchedule = (sections: string[], language: string): ReportSchedule => ({
  id: '', name: '', enabled: true, frequency: 'weekly', dayOfWeek: 0, dayOfMonth: 1, hour: 8, sections, excel: true, html: true,
  email: true, emailTo: [], telegram: false, language,
})

function Sections({ all, value, onToggle }: { all: string[]; value: string[]; onToggle: (s: string) => void }) {
  const { t } = useTranslation()
  return (
    <FormGroup row>
      {all.map(s => <FormControlLabel key={s} control={<Checkbox checked={value.includes(s)} onChange={() => onToggle(s)} />} label={t(`rep.sec.${s}`)} />)}
    </FormGroup>
  )
}

function ScheduleDialog({ all, value, onClose, onSaved }: { all: string[]; value: ReportSchedule; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [v, setV] = useState(value)
  const save = useMutation({
    mutationFn: () => v.id ? api.put(`/api/reports/schedules/${v.id}`, v) : api.post('/api/reports/schedules', v),
    onSuccess: () => { notify(t('settings.saved')); onSaved() }, onError: e => notify(e.message, 'error'),
  })
  const toggle = (s: string) => setV({ ...v, sections: v.sections.includes(s) ? v.sections.filter(x => x !== s) : [...v.sections, s] })
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{v.id ? v.name : t('rep.addSchedule')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField label={t('rep.name')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} />
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField select label={t('rep.frequency')} value={v.frequency} onChange={e => setV({ ...v, frequency: e.target.value })} sx={{ minWidth: 160 }}>
            <MenuItem value="daily">{t('rep.daily')}</MenuItem><MenuItem value="weekly">{t('rep.weekly')}</MenuItem><MenuItem value="monthly">{t('rep.monthly')}</MenuItem>
          </TextField>
          {v.frequency === 'weekly' && (
            <TextField select label={t('rep.dayOfWeek')} value={v.dayOfWeek} onChange={e => setV({ ...v, dayOfWeek: +e.target.value })} sx={{ minWidth: 160 }}>
              {[0, 1, 2, 3, 4, 5, 6].map(d => <MenuItem key={d} value={d}>{t(`rep.day.${d}`)}</MenuItem>)}
            </TextField>
          )}
          {v.frequency === 'monthly' && <TextField type="number" label={t('rep.dayOfMonth')} value={v.dayOfMonth} onChange={e => setV({ ...v, dayOfMonth: +e.target.value })} inputProps={{ min: 1, max: 28 }} />}
          <TextField type="number" label={t('rep.hour')} value={v.hour} onChange={e => setV({ ...v, hour: +e.target.value })} inputProps={{ min: 0, max: 23 }} />
          <TextField select label={t('rep.language')} value={v.language} onChange={e => setV({ ...v, language: e.target.value })} sx={{ minWidth: 120 }}>
            <MenuItem value="ar">العربية</MenuItem><MenuItem value="en">English</MenuItem>
          </TextField>
        </Stack>
        <Box><Typography fontWeight={600}>{t('rep.sections')}</Typography><Sections all={all} value={v.sections} onToggle={toggle} /></Box>
        <FormGroup row>
          <FormControlLabel control={<Checkbox checked={v.excel} onChange={e => setV({ ...v, excel: e.target.checked })} />} label="Excel" />
          <FormControlLabel control={<Checkbox checked={v.html} onChange={e => setV({ ...v, html: e.target.checked })} />} label={t('rep.htmlPdf')} />
        </FormGroup>
        <FormGroup row>
          <FormControlLabel control={<Checkbox checked={v.email} onChange={e => setV({ ...v, email: e.target.checked })} />} label={t('rep.email')} />
          <FormControlLabel control={<Checkbox checked={v.telegram} onChange={e => setV({ ...v, telegram: e.target.checked })} />} label="Telegram" />
        </FormGroup>
        {v.email && <TextField label={t('rep.emailTo')} helperText={t('rep.emailToHelp')} value={(v.emailTo ?? []).join(', ')}
          onChange={e => setV({ ...v, emailTo: e.target.value.split(/[,;\s]+/).filter(Boolean) })} inputProps={{ dir: 'ltr' }} />}
        <FormControlLabel control={<Checkbox checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />} label={t('rep.enabled')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}
