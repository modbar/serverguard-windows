import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Collapse, FormControlLabel, Grid, IconButton, LinearProgress, Stack, Switch, Table,
  TableBody, TableCell, TableContainer, TableHead, TableRow, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import ExpandIcon from '@mui/icons-material/ExpandMore'
import { api, type BlockStatus, type DeviceUpdateRow, type UpdateCatalogItem, type UpdateStatus, type UpdatesOverview } from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'

const statusColor: Record<UpdateStatus, 'success' | 'warning' | 'error' | 'info' | 'default'> = {
  ok: 'success', pending: 'warning', stale: 'error', reboot: 'error', installing: 'info', requested: 'info', unknown: 'default',
}

const blockColor: Record<BlockStatus, 'success' | 'warning' | 'error' | 'default'> = {
  confirmed: 'success', notBlocked: 'error', stale: 'warning', unknown: 'default',
}

type Action = 'install' | 'restart' | 'scan'

export function Updates() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['updates'], queryFn: () => api.get<UpdatesOverview>('/api/updates'), refetchInterval: 30000 })
  const [filter, setFilter] = useState<'all' | 'attention'>('attention')
  const [picked, setPicked] = useState<string[]>([])
  const [open, setOpen] = useState<string | null>(null)
  const [confirm, setConfirm] = useState<{ action: Action; all: boolean } | null>(null)
  const act = useMutation({
    mutationFn: ({ action, all }: { action: Action; all: boolean }) =>
      api.post<{ count: number }>(`/api/updates/${action}`, { agentIds: all ? null : picked, allWithPending: all }),
    onSuccess: (r, v) => {
      notify(t(`upd.done.${v.action}`, { count: r.count })); setConfirm(null); setPicked([])
      void qc.invalidateQueries({ queryKey: ['updates'] })
    },
    onError: e => { setConfirm(null); notify(e.message, 'error') },
  })
  const rows = useMemo(() => (ov.data?.rows ?? []).filter(r => filter === 'all' || r.status !== 'ok'
    || (!!ov.data?.block?.enabled && r.blockStatus !== 'confirmed')), [ov.data, filter])
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const toggle = (id: string) => setPicked(p => p.includes(id) ? p.filter(x => x !== id) : [...p, id])
  const tiles: [string, number, string][] = [
    ['upd.tile.devices', d.devices, 'text.primary'], ['upd.tile.ok', d.upToDate, 'success.main'], ['upd.tile.pending', d.withPending, 'warning.main'],
    ['upd.tile.stale', d.stale, 'error.main'], ['upd.tile.reboot', d.rebootPending, 'error.main'],
  ]
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.updates')}</Typography>
      <Alert severity="info">{t('upd.help')}</Alert>
      <Grid container spacing={2}>
        {tiles.map(([k, v, c]) => (
          <Grid key={k} size={{ xs: 6, md: 2.4 }}>
            <Card><CardContent>
              <Typography variant="caption" color="text.secondary">{t(k)}</Typography>
              <Typography variant="h4" fontWeight={700} color={c}>{v}</Typography>
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
      <BlockCard d={d} />
      <Approvals catalog={d.catalog ?? []} />
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }} flexWrap="wrap" useFlexGap>
        <ToggleButtonGroup exclusive size="small" value={filter} onChange={(_, v) => v && setFilter(v)}>
          <ToggleButton value="attention">{t('upd.filter.attention')}</ToggleButton>
          <ToggleButton value="all">{t('upd.filter.all')}</ToggleButton>
        </ToggleButtonGroup>
        <Box flexGrow={1} />
        <Button variant="contained" disabled={d.withPending + d.stale === 0} onClick={() => setConfirm({ action: 'install', all: true })}>{t('upd.installAll')}</Button>
        <Button color="error" variant="outlined" disabled={d.rebootPending === 0} onClick={() => setConfirm({ action: 'restart', all: true })}>{t('upd.restartAll')}</Button>
        <Button disabled={picked.length === 0} onClick={() => setConfirm({ action: 'install', all: false })}>{t('upd.installPicked', { count: picked.length })}</Button>
        <Button disabled={picked.length === 0} onClick={() => act.mutate({ action: 'scan', all: false })}>{t('upd.scanPicked')}</Button>
      </Stack>
      {rows.length === 0 ? <Alert severity="success">{t('upd.allGood')}</Alert> : (
        <TableContainer component={Card}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell padding="checkbox" />
              <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('upd.status')}</TableCell>
              <TableCell>{t('upd.missing')}</TableCell><TableCell>{t('upd.lastInstalled')}</TableCell><TableCell>{t('upd.lastRun')}</TableCell>
              <TableCell>{t('upd.block.column')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {rows.map(r => <Row key={r.agentId} r={r} picked={picked.includes(r.agentId)} onPick={() => toggle(r.agentId)}
                open={open === r.agentId} onOpen={() => setOpen(open === r.agentId ? null : r.agentId)} lng={i18n.language} />)}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      <ConfirmDialog open={!!confirm} danger={confirm?.action === 'restart'} busy={act.isPending}
        title={confirm ? t(`upd.confirm.${confirm.action}.title`) : ''} text={confirm ? t(`upd.confirm.${confirm.action}.text`) : ''}
        onConfirm={() => confirm && act.mutate(confirm)} onClose={() => setConfirm(null)} />
    </Stack>
  )
}

function Row({ r, picked, onPick, open, onOpen, lng }: { r: DeviceUpdateRow; picked: boolean; onPick: () => void; open: boolean; onOpen: () => void; lng: string }) {
  const { t } = useTranslation()
  return (
    <>
      <TableRow hover>
        <TableCell padding="checkbox"><Checkbox size="small" checked={picked} onChange={onPick} /></TableCell>
        <TableCell>
          <Stack direction="row" spacing={1} alignItems="center">
            <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: r.online ? 'success.main' : 'text.disabled' }} />
            <span>{r.machine}</span>
          </Stack>
          <Typography variant="caption" color="text.secondary">{r.os}</Typography>
        </TableCell>
        <TableCell><Chip size="small" color={statusColor[r.status]} label={t(`upd.st.${r.status}`)} /></TableCell>
        <TableCell>{r.pending ?? '—'}</TableCell>
        <TableCell>{fmtDate(r.lastUpdateInstalled, lng)}{r.daysSinceUpdate !== undefined && r.daysSinceUpdate !== null && <Typography variant="caption" color="text.secondary"> ({t('upd.daysAgo', { n: r.daysSinceUpdate })})</Typography>}</TableCell>
        <TableCell>
          {r.lastInstall ? <span>{fmtDate(r.lastInstall.at, lng)} — {t('upd.result', { ok: r.lastInstall.installed, bad: r.lastInstall.failed })}</span> : '—'}
        </TableCell>
        <TableCell>
          <Tooltip title={r.block ? [
            t('upd.block.checked', { when: fmtDate(r.block.checkedUtc, lng) }),
            r.block.blocked ? t(r.block.appliedByAgent ? 'upd.block.byAgent' : 'upd.block.byPolicy') : '',
            r.block.missing.length ? t('upd.block.missing', { list: r.block.missing.join(', ') }) : '',
            r.block.error ?? '',
          ].filter(Boolean).join(' · ') : ''}>
            <Chip size="small" variant={r.blockStatus === 'confirmed' ? 'filled' : 'outlined'} color={blockColor[r.blockStatus]}
              label={t(`upd.block.st.${r.blockStatus}`)} />
          </Tooltip>
        </TableCell>
        <TableCell padding="checkbox">
          {r.updates.length > 0 && <IconButton size="small" onClick={onOpen}><ExpandIcon sx={{ transform: open ? 'rotate(180deg)' : 'none' }} /></IconButton>}
        </TableCell>
      </TableRow>
      {r.updates.length > 0 && (
        <TableRow>
          <TableCell colSpan={8} sx={{ py: 0, borderBottom: open ? undefined : 0 }}>
            <Collapse in={open} unmountOnExit>
              <Box component="ul" sx={{ my: 1 }}>
                {r.updates.map((u, i) => (
                  <li key={i}><Typography variant="body2" dir="ltr" component="span">{u.title}</Typography>
                    {u.severity && <Chip size="small" sx={{ mx: 1 }} color={u.severity === 'Critical' ? 'error' : 'default'} label={u.severity} />}</li>
                ))}
              </Box>
              {r.lastInstall?.error && <Alert severity="error" sx={{ mb: 1 }}>{r.lastInstall.error}</Alert>}
            </Collapse>
          </TableCell>
        </TableRow>
      )}
    </>
  )
}

/** Updates missing somewhere, by KB: approving one makes every computer missing it install it by itself (no restart). */
function Approvals({ catalog }: { catalog: UpdateCatalogItem[] }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [ask, setAsk] = useState<UpdateCatalogItem | null>(null)
  const change = useMutation({
    mutationFn: ({ item, approve }: { item: UpdateCatalogItem; approve: boolean }) =>
      api.post(`/api/updates/${approve ? 'approve' : 'revoke'}`, { kb: item.kb, title: item.title }),
    onSuccess: (_, v) => {
      notify(t(v.approve ? 'upd.appr.doneApprove' : 'upd.appr.doneRevoke', { kb: v.item.kb })); setAsk(null)
      void qc.invalidateQueries({ queryKey: ['updates'] })
    },
    onError: e => { setAsk(null); notify(e.message, 'error') },
  })
  return (
    <Card>
      <CardContent>
        <Typography variant="h6" fontWeight={700}>{t('upd.appr.title')}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('upd.appr.help')}</Typography>
        {catalog.length === 0 ? <Alert severity="info">{t('upd.appr.empty')}</Alert> : (
          <TableContainer>
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>{t('upd.appr.kb')}</TableCell><TableCell>{t('upd.appr.title2')}</TableCell><TableCell>{t('upd.appr.severity')}</TableCell>
                <TableCell>{t('upd.appr.devices')}</TableCell><TableCell>{t('upd.appr.state')}</TableCell><TableCell />
              </TableRow></TableHead>
              <TableBody>
                {catalog.map(u => (
                  <TableRow key={u.kb} hover>
                    <TableCell dir="ltr">{u.kb}</TableCell>
                    <TableCell><Typography variant="body2" dir="ltr" component="span">{u.title}</Typography></TableCell>
                    <TableCell>{u.severity ? <Chip size="small" color={u.severity === 'Critical' ? 'error' : 'default'} label={u.severity} /> : '—'}</TableCell>
                    <TableCell>{u.devices}</TableCell>
                    <TableCell>
                      {u.approved
                        ? <Stack><Chip size="small" color="success" label={t('upd.appr.approved')} />
                            {u.approvedBy && <Typography variant="caption" color="text.secondary">{t('upd.appr.approvedBy', { who: u.approvedBy })}</Typography>}</Stack>
                        : <Chip size="small" label={t('upd.appr.waiting')} />}
                    </TableCell>
                    <TableCell align="right">
                      {u.approved
                        ? <Button size="small" color="warning" disabled={change.isPending} onClick={() => change.mutate({ item: u, approve: false })}>{t('upd.appr.revoke')}</Button>
                        : <Button size="small" variant="contained" disabled={change.isPending} onClick={() => setAsk(u)}>{t('upd.appr.approve')}</Button>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </CardContent>
      <ConfirmDialog open={!!ask} busy={change.isPending}
        title={ask ? t('upd.appr.confirmTitle', { kb: ask.kb }) : ''}
        text={ask ? t('upd.appr.confirmText', { title: ask.title, count: ask.devices }) : ''}
        onConfirm={() => ask && change.mutate({ item: ask, approve: true })} onClose={() => setAsk(null)} />
    </Card>
  )
}

/** "Stop Windows Update on every computer": the agents stop it on their computers and confirm each one here. */
function BlockCard({ d }: { d: UpdatesOverview }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [ask, setAsk] = useState<boolean | null>(null)
  const on = !!d.block?.enabled
  const set = useMutation({
    mutationFn: (enabled: boolean) => api.post('/api/updates/block', { enabled }),
    onSuccess: (_, enabled) => {
      notify(t(enabled ? 'upd.block.doneOn' : 'upd.block.doneOff')); setAsk(null)
      void qc.invalidateQueries({ queryKey: ['updates'] })
    },
    onError: e => { setAsk(null); notify(e.message, 'error') },
  })
  const all = d.devices > 0 && d.blockConfirmed === d.devices
  return (
    <Card sx={{ borderColor: on ? (all ? 'success.main' : 'warning.main') : undefined }}>
      <CardContent>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }} justifyContent="space-between">
          <Box>
            <Typography variant="h6" fontWeight={700}>{t('upd.block.title')}</Typography>
            <Typography variant="body2" color="text.secondary">{t('upd.block.help')}</Typography>
          </Box>
          <FormControlLabel sx={{ flexShrink: 0, m: 0 }}
            control={<Switch checked={on} disabled={set.isPending} onChange={(_, v) => setAsk(v)} />}
            label={<Typography fontWeight={600}>{t(on ? 'upd.block.on' : 'upd.block.off')}</Typography>} />
        </Stack>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mt: 1.5 }}>
          <Chip color={all ? 'success' : on ? 'warning' : 'default'}
            label={t('upd.block.confirmed', { n: d.blockConfirmed, total: d.devices })} />
          {d.block?.changedBy && d.block.changedUtc && (
            <Typography variant="caption" color="text.secondary">
              {t('upd.block.changed', { who: d.block.changedBy, when: fmtDate(d.block.changedUtc, i18n.language) })}
            </Typography>
          )}
        </Stack>
        {on && d.rows.some(r => r.blockStatus === 'unknown') && <Alert severity="warning" sx={{ mt: 1.5 }}>{t('upd.block.needAgent')}</Alert>}
      </CardContent>
      <ConfirmDialog open={ask !== null} danger={ask === false} busy={set.isPending}
        title={ask === null ? '' : t(ask ? 'upd.block.confirmOn.title' : 'upd.block.confirmOff.title')}
        text={ask === null ? '' : t(ask ? 'upd.block.confirmOn.text' : 'upd.block.confirmOff.text')}
        onConfirm={() => ask !== null && set.mutate(ask)} onClose={() => setAsk(null)} />
    </Card>
  )
}
