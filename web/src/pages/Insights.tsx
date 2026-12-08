import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Card, CardContent, Chip, Grid, LinearProgress, MenuItem, Stack,
  Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import SaveAltIcon from '@mui/icons-material/SaveAlt'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, type WebInsightsReport } from '../api'
import { CopyField, QueryError, fmtDate } from '../components/common'

const BOM = String.fromCharCode(0xfeff)

/** Monday 00:00 UTC of the week containing d. */
function weekStart(d: Date) {
  const x = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()))
  x.setUTCDate(x.getUTCDate() - ((x.getUTCDay() + 6) % 7))
  return x
}

function period(key: string): [Date, Date] {
  const now = new Date()
  if (key === 'thisWeek') return [weekStart(now), now]
  if (key === 'lastWeek') { const s = weekStart(now); const p = new Date(s); p.setUTCDate(p.getUTCDate() - 7); return [p, s] }
  const days = key === '30d' ? 30 : key === '14d' ? 14 : 7
  return [new Date(now.getTime() - days * 86_400_000), now]
}

function download(name: string, rows: (string | number)[][]) {
  const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\r\n')
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([BOM + csv], { type: 'text/csv;charset=utf-8' }))
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

export function Insights() {
  const { t, i18n } = useTranslation()
  const [key, setKey] = useState('7d')
  const [user, setUser] = useState('')
  const [applied, setApplied] = useState({ key: '7d', user: '' })
  const [from, to] = useMemo(() => period(applied.key), [applied.key])
  const q = useQuery({
    queryKey: ['insights', applied],
    queryFn: () => {
      const u = new URLSearchParams({ from: from.toISOString(), to: to.toISOString(), top: '30', perUser: '10' })
      if (applied.user) u.set('user', applied.user)
      return api.get<WebInsightsReport>(`/api/insights/web?${u}`)
    },
  })
  const r = q.data

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.insights')}</Typography>
      <Alert severity="info">{t('ins.intro')}</Alert>
      <Card><CardContent>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <TextField select size="small" label={t('ins.period')} value={key} sx={{ minWidth: 180 }} onChange={e => setKey(e.target.value)}>
            {['thisWeek', 'lastWeek', '7d', '14d', '30d'].map(k => <MenuItem key={k} value={k}>{t(`ins.periods.${k}`)}</MenuItem>)}
          </TextField>
          <TextField size="small" label={t('act.user')} value={user} onChange={e => setUser(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }}
            onKeyDown={e => { if (e.key === 'Enter') setApplied({ key, user }) }} />
          <Button variant="contained" onClick={() => setApplied({ key, user })}>{t('ins.analyze')}</Button>
          <Box sx={{ flexGrow: 1 }} />
          {r && <Button variant="outlined" startIcon={<SaveAltIcon />} onClick={() => download(`top-sites-per-user-${from.toISOString().slice(0, 10)}.csv`,
            [['user', 'domain', 'visits', 'days', 'share%', 'lastVisit'], ...r.perUser.flatMap(u => u.top.map(d => [u.user, d.domain, d.visits, d.days, d.share, d.lastVisit]))])}>
            CSV</Button>}
        </Stack>
        <Typography variant="caption" color="text.secondary">{fmtDate(from.toISOString(), i18n.language)} → {fmtDate(to.toISOString(), i18n.language)} · {t('act.audited')}</Typography>
      </CardContent></Card>

      {q.isError && <QueryError error={q.error} />}
      {q.isFetching && <LinearProgress />}
      {r && r.visits === 0 && <Alert severity="warning">{t('ins.empty')}</Alert>}
      {r && r.visits > 0 && <>
        <Grid container spacing={2}>
          {[['ins.visits', r.visits], ['ins.users', r.users], ['ins.domains', r.domains], ['ins.newSites', r.newDomains.length]].map(([k, v]) => (
            <Grid key={k as string} size={{ xs: 6, md: 3 }}>
              <Card><CardContent><Typography variant="caption" color="text.secondary">{t(k as string)}</Typography>
                <Typography variant="h4">{v}</Typography></CardContent></Card>
            </Grid>
          ))}
        </Grid>

        <Grid container spacing={2}>
          <Grid size={{ xs: 12, md: 7 }}>
            <Card sx={{ height: '100%' }}><CardContent>
              <Typography fontWeight={600} gutterBottom>{t('ins.topSites')}</Typography>
              <Box dir="ltr" sx={{ height: Math.max(260, Math.min(r.topDomains.length, 15) * 28) }}>
                <ResponsiveContainer>
                  <BarChart layout="vertical" data={r.topDomains.slice(0, 15)} margin={{ left: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" fontSize={11} />
                    <YAxis type="category" dataKey="domain" width={150} fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="users" name={t('ins.users')} fill="#1565c0" isAnimationActive={false} />
                    <Bar dataKey="days" name={t('ins.days')} fill="#00897b" isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </Box>
            </CardContent></Card>
          </Grid>
          <Grid size={{ xs: 12, md: 5 }}>
            <Card sx={{ height: '100%' }}><CardContent>
              <Typography fontWeight={600}>{t('ins.allowlist')}</Typography>
              <Typography variant="caption" color="text.secondary" display="block" sx={{ mb: 1 }}>{t('ins.allowlistHelp')}</Typography>
              <Box sx={{ maxHeight: 220, overflow: 'auto', mb: 1 }} dir="ltr">
                {r.suggestedAllowlist.map(d => <Chip key={d} label={d} size="small" sx={{ m: 0.25 }} />)}
                {r.suggestedAllowlist.length === 0 && <Typography variant="body2">—</Typography>}
              </Box>
              {r.suggestedAllowlist.length > 0 && <CopyField value={r.suggestedAllowlist.join(', ')} />}
              {r.newDomains.length > 0 && <>
                <Typography fontWeight={600} sx={{ mt: 2 }}>{t('ins.newSites')}</Typography>
                <Box dir="ltr">{r.newDomains.slice(0, 20).map(d => <Chip key={d.domain} color="warning" variant="outlined" size="small" sx={{ m: 0.25 }}
                  label={`${d.domain} (${d.users})`} />)}</Box>
              </>}
            </CardContent></Card>
          </Grid>
        </Grid>

        <Card>
          <TableContainer>
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>{t('ins.site')}</TableCell><TableCell>{t('ins.users')}</TableCell><TableCell>{t('ins.days')}</TableCell>
                <TableCell>{t('ins.visits')}</TableCell><TableCell>{t('ins.lastSeen')}</TableCell><TableCell />
              </TableRow></TableHead>
              <TableBody>
                {r.topDomains.map(d => (
                  <TableRow key={d.domain} hover>
                    <TableCell dir="ltr"><b>{d.domain}</b></TableCell>
                    <TableCell>{d.users}</TableCell><TableCell>{d.days}</TableCell><TableCell>{d.visits}</TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(d.lastSeen, i18n.language)}</TableCell>
                    <TableCell>
                      {d.suggested && <Chip size="small" color="success" label={t('ins.suggested')} sx={{ me: 0.5 }} />}
                      {d.new && <Chip size="small" color="warning" variant="outlined" label={t('ins.new')} />}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>

        <Typography variant="h6">{t('ins.perUser')}</Typography>
        <Box>
          {r.perUser.map(u => (
            <Accordion key={u.user} disableGutters>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Stack direction="row" spacing={2} alignItems="center" sx={{ width: '100%' }} flexWrap="wrap">
                  <Typography fontWeight={600} dir="ltr">{u.user}</Typography>
                  <Typography variant="body2" color="text.secondary">{t('ins.userSummary', { visits: u.visits, domains: u.domains, days: u.activeDays })}</Typography>
                  <Typography variant="caption" color="text.secondary" dir="ltr">{u.machines.join(', ')}</Typography>
                  <Box sx={{ flexGrow: 1 }} />
                  <Box dir="ltr">{u.top.slice(0, 3).map(d => <Chip key={d.domain} size="small" label={d.domain} sx={{ m: 0.25 }} />)}</Box>
                </Stack>
              </AccordionSummary>
              <AccordionDetails>
                <Table size="small">
                  <TableBody>
                    {u.top.map(d => (
                      <TableRow key={d.domain}>
                        <TableCell dir="ltr" sx={{ width: 260 }}>{d.domain}</TableCell>
                        <TableCell sx={{ width: '40%' }} dir="ltr">
                          <LinearProgress variant="determinate" value={Math.min(100, d.share)} sx={{ height: 8, borderRadius: 4 }} />
                        </TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>{d.share}%</TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>{t('ins.daysVisits', { days: d.days, visits: d.visits })}</TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(d.lastVisit, i18n.language)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </AccordionDetails>
            </Accordion>
          ))}
        </Box>
      </>}
    </Stack>
  )
}
