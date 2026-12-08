import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Card, CardContent, Checkbox, Chip, CircularProgress, LinearProgress, Stack, Table,
  TableBody, TableCell, TableHead, TableRow, Typography,
} from '@mui/material'
import ExpandIcon from '@mui/icons-material/ExpandMore'
import RefreshIcon from '@mui/icons-material/Refresh'
import CheckIcon from '@mui/icons-material/CheckCircle'
import { api, type AssessmentReport, type Finding, type FindingSeverity, type FixResult, type Me } from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

const sevColor: Record<FindingSeverity, 'error' | 'warning' | 'info' | 'default'> = { critical: 'error', high: 'warning', medium: 'info', low: 'default' }
const gradeColor = (score: number) => (score >= 90 ? 'success.main' : score >= 70 ? 'warning.main' : 'error.main')

export function SecurityAssessment({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const r = useQuery({ queryKey: ['assessment'], queryFn: async () => (await api.get<AssessmentReport | null>('/api/assessment')) ?? null })
  const run = useMutation({
    mutationFn: () => api.post<AssessmentReport>('/api/assessment/run'),
    onSuccess: d => qc.setQueryData(['assessment'], d), onError: e => notify(e.message, 'error'),
  })
  if (r.isError) return <QueryError error={r.error} />
  if (r.isPending) return <LinearProgress />
  const d = r.data
  const canFix = can(me.roles, 'manageDomain')
  return (
    <Stack spacing={2}>
      <Stack direction="row" alignItems="center" spacing={2}>
        <Typography variant="h5" fontWeight={700} flexGrow={1}>{t('nav.assessment')}</Typography>
        <Button variant="contained" startIcon={run.isPending ? <CircularProgress size={16} color="inherit" /> : <RefreshIcon />} disabled={run.isPending} onClick={() => run.mutate()}>
          {t('as.run')}
        </Button>
      </Stack>
      <Alert severity="info">{t('as.help')}</Alert>
      {!d && <Alert severity="warning">{t('as.never')}</Alert>}
      {d?.error && <Alert severity="error">{d.error}</Alert>}
      {d && !d.error && <>
        <Card><CardContent>
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={3} alignItems="center">
            <Box sx={{ position: 'relative', display: 'inline-flex' }}>
              <CircularProgress variant="determinate" value={d.score} size={120} thickness={5} sx={{ color: gradeColor(d.score) }} />
              <Box sx={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
                <Typography variant="h4" fontWeight={800} color={gradeColor(d.score)}>{d.score}</Typography>
                <Typography variant="caption" color="text.secondary">{t('as.grade', { grade: d.grade })}</Typography>
              </Box>
            </Box>
            <Stack spacing={0.5} flexGrow={1}>
              <Typography>{t('as.summary', { findings: d.findings.length, passed: d.passed.length, users: d.users, computers: d.computers })}</Typography>
              <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                {(['critical', 'high', 'medium', 'low'] as const).map(s => {
                  const n = d.findings.filter(f => f.severity === s).length
                  return n > 0 && <Chip key={s} size="small" color={sevColor[s]} label={`${t(`as.sev.${s}`)}: ${n}`} />
                })}
              </Stack>
              <Typography variant="caption" color="text.secondary">{t('as.lastRun', { at: fmtDate(d.at, i18n.language) })}</Typography>
              {d.history && d.history.length > 1 && <Trend points={d.history} />}
            </Stack>
          </Stack>
        </CardContent></Card>
        {d.findings.map(f => <FindingCard key={f.id} f={f} canFix={canFix} onFixed={() => run.mutate()} />)}
        {d.passed.length > 0 && <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandIcon />}><Typography>{t('as.passedTitle', { count: d.passed.length })}</Typography></AccordionSummary>
          <AccordionDetails><Stack spacing={0.5}>
            {d.passed.map(id => <Stack key={id} direction="row" spacing={1} alignItems="center"><CheckIcon color="success" fontSize="small" /><Typography variant="body2">{t(`as.f.${id}.title`)}</Typography></Stack>)}
          </Stack></AccordionDetails>
        </Accordion>}
      </>}
    </Stack>
  )
}

/** Small score trend (last 30 runs). */
function Trend({ points }: { points: { at: string; score: number }[] }) {
  const last = points.slice(-30)
  const w = 240, h = 40
  const path = last.map((p, i) => `${i === 0 ? 'M' : 'L'}${(i / Math.max(1, last.length - 1)) * w},${h - (p.score / 100) * h}`).join(' ')
  return (
    <Box dir="ltr" sx={{ color: 'primary.main' }}>
      <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} role="img" aria-label="score trend"><path d={path} fill="none" stroke="currentColor" strokeWidth={2} /></svg>
    </Box>
  )
}

function FindingCard({ f, canFix, onFixed }: { f: Finding; canFix: boolean; onFixed: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const fixable = f.fix && f.items.some(i => i.dn)
  const [picked, setPicked] = useState<string[]>(() => f.items.map(i => i.dn).filter(Boolean))
  const [confirm, setConfirm] = useState(false)
  const fix = useMutation({
    mutationFn: () => api.post<FixResult>('/api/assessment/fix', { fix: f.fix, dns: picked }),
    onSuccess: r => {
      setConfirm(false)
      notify(r.failed.length ? t('as.fixPartial', { done: r.done.length, failed: r.failed.length }) + ' ' + r.failed.map(x => `${x.item}: ${x.error}`).join('; ') : t('as.fixDone', { count: r.done.length }),
        r.failed.length ? 'error' : 'success')
      onFixed()
    },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const toggle = (dn: string) => setPicked(p => p.includes(dn) ? p.filter(x => x !== dn) : [...p, dn])
  return (
    <Accordion disableGutters>
      <AccordionSummary expandIcon={<ExpandIcon />}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Chip size="small" color={sevColor[f.severity]} label={t(`as.sev.${f.severity}`)} />
          <Typography fontWeight={600}>{t(`as.f.${f.id}.title`)}</Typography>
          {f.items.length > 0 && f.items[0].dn && <Chip size="small" variant="outlined" label={f.count} />}
          <Typography variant="caption" color="text.secondary">−{f.penalty}</Typography>
        </Stack>
      </AccordionSummary>
      <AccordionDetails><Stack spacing={1.5}>
        <Typography variant="body2"><b>{t('as.why')}:</b> {t(`as.f.${f.id}.why`)}</Typography>
        <Typography variant="body2"><b>{t('as.how')}:</b> {t(`as.f.${f.id}.how`)}</Typography>
        {f.items.length > 0 && !f.items[0].dn && <Typography variant="body2" dir="ltr">{f.items[0].name}</Typography>}
        {f.items.length > 0 && f.items[0].dn && (
          <Box sx={{ maxHeight: 320, overflow: 'auto' }}>
            <Table size="small" stickyHeader>
              <TableHead><TableRow>
                {fixable && canFix && <TableCell padding="checkbox" />}
                <TableCell>{t('as.object')}</TableCell><TableCell>{t('as.detail')}</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {f.items.map(i => (
                  <TableRow key={i.dn || i.name}>
                    {fixable && canFix && <TableCell padding="checkbox"><Checkbox size="small" checked={picked.includes(i.dn)} onChange={() => toggle(i.dn)} /></TableCell>}
                    <TableCell dir="ltr"><b>{i.name}</b> <Typography variant="caption" color="text.secondary">{i.dn}</Typography></TableCell>
                    <TableCell dir="ltr">{i.detail ?? ''}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {f.count > f.items.length && <Typography variant="caption" color="text.secondary">{t('as.more', { count: f.count - f.items.length })}</Typography>}
          </Box>
        )}
        {fixable && canFix && <Box>
          <Button variant="contained" color="warning" disabled={picked.length === 0 || fix.isPending} onClick={() => setConfirm(true)}>
            {t(`as.fix.${f.fix}`, { count: picked.length })}
          </Button>
        </Box>}
        <ConfirmDialog open={confirm} danger title={t(`as.fix.${f.fix}`, { count: picked.length })} text={t('as.fixConfirm', { count: picked.length })} busy={fix.isPending}
          onConfirm={() => fix.mutate()} onClose={() => setConfirm(false)} />
      </Stack></AccordionDetails>
    </Accordion>
  )
}
