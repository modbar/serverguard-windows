import { Fragment, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, Collapse, Grid, IconButton, LinearProgress, Stack, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import ExpandIcon from '@mui/icons-material/ExpandMore'
import CollapseIcon from '@mui/icons-material/ExpandLess'
import ArrowIcon from '@mui/icons-material/ArrowRightAlt'
import { api, type AttackPathOverview, type AttackPathReport, type ExposedPrincipal, type PathStep } from '../api'
import { QueryError, fmtDate, useNotify } from '../components/common'

const sevColor = { critical: 'error', high: 'warning', medium: 'info' } as const

export function AttackPaths() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['attack-paths'], queryFn: () => api.get<AttackPathOverview>('/api/attack-paths') })
  const scan = useMutation({
    mutationFn: () => api.post<AttackPathReport>('/api/attack-paths/scan'),
    onSuccess: r => { notify(r.error ? r.error : t('apx.scanned', { count: r.exposedCount }), r.error ? 'error' : 'success'); void qc.invalidateQueries({ queryKey: ['attack-paths'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const r = ov.data.last
  const prev = ov.data.history.length > 1 ? ov.data.history[ov.data.history.length - 2] : null
  return (
    <Stack spacing={2}>
      <Stack direction="row" alignItems="center" spacing={2}>
        <Typography variant="h5" fontWeight={700} flex={1}>{t('nav.attackPaths')}</Typography>
        {r && <Typography variant="body2" color="text.secondary">{t('apx.lastScan', { date: fmtDate(r.scannedUtc, i18n.language), sec: r.seconds })}</Typography>}
        <Button variant="contained" disabled={scan.isPending || ov.data.running} onClick={() => scan.mutate()}>{t('apx.scanNow')}</Button>
      </Stack>
      {(scan.isPending || ov.data.running) && <LinearProgress />}
      <Alert severity="info">{t('apx.help')}</Alert>
      {!r && <Alert severity="warning">{t('apx.never')}</Alert>}
      {r?.error && <Alert severity="error"><b>{t('apx.failed')}</b> <span dir="ltr">{r.error}</span></Alert>}
      {r && !r.error && <Report r={r} prevExposed={prev?.exposed} />}
      <Typography variant="caption" color="text.secondary">{t('apx.limits')}</Typography>
    </Stack>
  )
}

function Report({ r, prevExposed }: { r: AttackPathReport; prevExposed?: number }) {
  const { t } = useTranslation()
  const [q, setQ] = useState('')
  const broad = r.exposed.filter(e => e.broad)
  const people = useMemo(() => r.exposed.filter(e => !e.broad && (!q || e.name.toLowerCase().includes(q.toLowerCase()))), [r.exposed, q])
  const tiles: [string, string | number, string][] = [
    ['apx.tile.exposed', r.exposedCount, r.exposedCount > 0 ? 'warning.main' : 'success.main'],
    ['apx.tile.broad', r.broadCount, r.broadCount > 0 ? 'error.main' : 'success.main'],
    ['apx.tile.findings', r.findings.length, r.findings.length > 0 ? 'warning.main' : 'success.main'],
    ['apx.tile.tier0', r.tier0Accounts.length, 'text.primary'],
    ['apx.tile.graph', `${r.nodes} / ${r.edges}`, 'text.secondary'],
  ]
  return (
    <Stack spacing={2}>
      <Grid container spacing={2}>
        {tiles.map(([k, v, c]) => (
          <Grid key={k} size={{ xs: 6, md: 2.4 }}>
            <Card><CardContent>
              <Typography variant="caption" color="text.secondary">{t(k)}</Typography>
              <Typography variant={typeof v === 'string' ? 'h5' : 'h4'} fontWeight={700} color={c} noWrap>{v}</Typography>
              {k === 'apx.tile.exposed' && prevExposed != null && prevExposed !== r.exposedCount &&
                <Typography variant="caption" color={r.exposedCount > prevExposed ? 'error.main' : 'success.main'}>{t('apx.vsLast', { n: prevExposed })}</Typography>}
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>

      {broad.length > 0 && (
        <Alert severity="error">
          <Typography fontWeight={700} gutterBottom>{t('apx.broadTitle')}</Typography>
          <Stack spacing={1}>{broad.map(b => <PathLine key={b.key} p={b} />)}</Stack>
        </Alert>
      )}
      {r.exposedCount === 0 && broad.length === 0 && <Alert severity="success">{t('apx.clean')}</Alert>}

      {r.findings.length > 0 && (
        <Card><CardContent><Stack spacing={1}>
          <Typography fontWeight={600}>{t('apx.findings')}</Typography>
          {r.findings.map((f, i) => (
            <Alert key={i} severity={sevColor[f.severity] ?? 'warning'} variant="outlined">
              <b>{t(`apx.finding.${f.kind}.title`, { subject: f.subject, object: f.object })}</b> — {t(`apx.finding.${f.kind}.fix`, { subject: f.subject, object: f.object })}
            </Alert>
          ))}
        </Stack></CardContent></Card>
      )}

      {r.exposedCount > 0 && (
        <Card><CardContent><Stack spacing={1}>
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
            <Typography fontWeight={600} flex={1}>{t('apx.exposed', { count: r.exposedCount })}</Typography>
            <TextField size="small" placeholder={t('common.search')} value={q} onChange={e => setQ(e.target.value)} />
          </Stack>
          <Typography variant="body2" color="text.secondary">{t('apx.exposedHelp')}</Typography>
          <TableContainer><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('apx.col.who')}</TableCell><TableCell>{t('apx.col.hops')}</TableCell><TableCell>{t('apx.col.path')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>{people.map(p => <ExposedRow key={p.key} p={p} />)}</TableBody>
          </Table></TableContainer>
        </Stack></CardContent></Card>
      )}

      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('apx.tier0', { count: r.tier0Accounts.length })}</Typography>
        <Typography variant="body2" color="text.secondary" gutterBottom>{t('apx.tier0Help')}</Typography>
        <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
          {r.tier0Accounts.map(a => <Chip key={a} size="small" label={a} dir="ltr" />)}
        </Stack>
      </CardContent></Card>
    </Stack>
  )
}

function Node({ name, cls }: { name: string; cls: string }) {
  const { t } = useTranslation()
  return <Tooltip title={t(`apx.class.${cls}`, { defaultValue: cls })}><Chip size="small" variant="outlined" label={name} dir="ltr" /></Tooltip>
}

function Steps({ steps }: { steps: PathStep[] }) {
  const { t } = useTranslation()
  return (
    <Stack direction="row" spacing={0.5} alignItems="center" flexWrap="wrap" useFlexGap>
      {steps.map((s, i) => (
        <Fragment key={i}>
          {i === 0 && <Node name={s.from} cls={s.fromClass} />}
          <Tooltip title={t(`apx.edge.${s.edge}.help`, { defaultValue: s.edge })}>
            <Stack direction="row" alignItems="center" sx={{ color: 'text.secondary' }}>
              <Typography variant="caption">{t(`apx.edge.${s.edge}.label`, { defaultValue: s.edge })}</Typography>
              <ArrowIcon fontSize="small" sx={th => ({ transform: th.direction === 'rtl' ? 'scaleX(-1)' : 'none' })} />
            </Stack>
          </Tooltip>
          <Node name={s.to} cls={s.toClass} />
        </Fragment>
      ))}
    </Stack>
  )
}

function PathLine({ p }: { p: ExposedPrincipal }) {
  return <Box><Steps steps={p.path} /></Box>
}

function ExposedRow({ p }: { p: ExposedPrincipal }) {
  const { t, i18n } = useTranslation()
  const arrow = i18n.dir() === 'rtl' ? '←' : '→'
  const [open, setOpen] = useState(false)
  return (
    <>
      <TableRow>
        <TableCell>
          <Typography variant="body2" fontWeight={600} dir="ltr">{p.name}</Typography>
          <Typography variant="caption" color="text.secondary">{t(`apx.class.${p.class}`, { defaultValue: p.class })}{p.enabled ? '' : ` · ${t('apx.disabled')}`}</Typography>
        </TableCell>
        <TableCell><Chip size="small" color={p.hops <= 1 ? 'error' : p.hops <= 2 ? 'warning' : 'default'} label={p.hops} /></TableCell>
        <TableCell><Steps steps={p.path} /></TableCell>
        <TableCell><IconButton size="small" onClick={() => setOpen(!open)}>{open ? <CollapseIcon /> : <ExpandIcon />}</IconButton></TableCell>
      </TableRow>
      <TableRow>
        <TableCell colSpan={4} sx={{ py: 0, borderBottom: open ? undefined : 'none' }}>
          <Collapse in={open} unmountOnExit>
            <Stack spacing={0.5} sx={{ py: 1 }}>
              {p.path.map((s, i) => (
                <Typography key={i} variant="body2">
                  {i + 1}. <b dir="ltr">{s.from}</b> {arrow} <b dir="ltr">{s.to}</b>: {t(`apx.edge.${s.edge}.help`, { defaultValue: s.edge })}{' '}
                  <Typography component="span" variant="body2" color="primary.main">{t(`apx.edge.${s.edge}.fix`, { defaultValue: '' })}</Typography>
                </Typography>
              ))}
            </Stack>
          </Collapse>
        </TableCell>
      </TableRow>
    </>
  )
}
