import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress, MenuItem, Stack, Table,
  TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { api, ouPath, type LapsPassword, type LapsStatus, type Me } from '../api'
import { can } from '../perm'
import { ConfirmDialog, CopyField, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

export function Laps({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const st = useQuery({ queryKey: ['laps'], queryFn: () => api.get<LapsStatus>('/api/laps') })
  const [search, setSearch] = useState('')
  const [shown, setShown] = useState<LapsPassword | null>(null)
  const [viewFor, setViewFor] = useState<string | null>(null)
  const view = useMutation({
    mutationFn: (pc: string) => api.post<LapsPassword>(`/api/laps/password/${encodeURIComponent(pc)}`),
    onSuccess: p => { setShown(p); setViewFor(null) }, onError: e => { setViewFor(null); notify(e.message, 'error') },
  })
  const rotate = useMutation({
    mutationFn: (pc: string) => api.post<{ pushed: boolean }>(`/api/laps/rotate/${encodeURIComponent(pc)}`),
    onSuccess: r => notify(r.pushed ? t('laps.rotatedNow') : t('laps.rotatedLater')), onError: e => notify(e.message, 'error'),
  })
  const list = useMemo(() => (st.data?.list ?? []).filter(c => !search || c.name.toLowerCase().includes(search.toLowerCase())), [st.data, search])
  if (st.isError) return <QueryError error={st.error} />
  if (!st.data) return <LinearProgress />
  const s = st.data
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.laps')}</Typography>
      <Alert severity="info">{t('laps.help')}</Alert>
      {s.error && <Alert severity="warning">{s.error}</Alert>}
      {can(me.roles, 'manageDomain') && <Setup s={s} />}
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('laps.coverage', { managed: s.managed, total: s.computers })}</Typography>
        <LinearProgress variant="determinate" value={s.computers ? (100 * s.managed) / s.computers : 0} sx={{ height: 8, borderRadius: 4 }} />
        <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)} sx={{ maxWidth: 320 }} />
        <TableContainer sx={{ maxHeight: 520 }}>
          <Table size="small" stickyHeader>
            <TableHead><TableRow>
              <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('sc.rollout.os')}</TableCell>
              <TableCell>{t('laps.state')}</TableCell><TableCell>{t('laps.expires')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {list.map(c => (
                <TableRow key={c.distinguishedName}>
                  <TableCell>{c.name}</TableCell><TableCell>{c.os ?? '—'}</TableCell>
                  <TableCell><Chip size="small" color={c.managed ? 'success' : 'default'} label={c.managed ? t('laps.managed') : t('laps.notYet')} /></TableCell>
                  <TableCell>{fmtDate(c.expires, i18n.language)}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    <Button size="small" disabled={!c.managed} onClick={() => setViewFor(c.name)}>{t('laps.show')}</Button>
                    <Button size="small" disabled={!c.managed || rotate.isPending} onClick={() => rotate.mutate(c.name)}>{t('laps.rotate')}</Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Stack></CardContent></Card>

      <ConfirmDialog open={!!viewFor} title={t('laps.showTitle', { pc: viewFor ?? '' })} text={t('laps.showAudit')} busy={view.isPending}
        onConfirm={() => viewFor && view.mutate(viewFor)} onClose={() => setViewFor(null)} />
      <Dialog open={!!shown} onClose={() => setShown(null)} fullWidth maxWidth="xs">
        <DialogTitle>{shown?.computer}</DialogTitle>
        <DialogContent><Stack spacing={1}>
          <Typography variant="body2">{t('laps.account')}: <b dir="ltr">{shown?.account ?? 'Administrator'}</b></Typography>
          {shown && <CopyField value={shown.password} />}
          <Typography variant="caption" color="text.secondary">{t('laps.expires')}: {fmtDate(shown?.expires, i18n.language)}</Typography>
          <Alert severity="warning">{t('laps.afterUse')}</Alert>
        </Stack></DialogContent>
        <DialogActions><Button onClick={() => setShown(null)}>{t('common.close')}</Button></DialogActions>
      </Dialog>
    </Stack>
  )
}

function Setup({ s }: { s: LapsStatus }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [targets, setTargets] = useState<string[]>([])
  const [ou, setOu] = useState('')
  const [cfg, setCfg] = useState(s.settings)
  const [confirm, setConfirm] = useState(false)
  const enable = useMutation({
    mutationFn: () => api.post<LapsStatus>('/api/laps/enable', { targetDns: targets.length ? targets : s.linkedTo, settings: cfg }),
    onSuccess: d => { qc.setQueryData(['laps'], d); setConfirm(false); setTargets([]); notify(t('laps.enabled')) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const add = (dn: string) => { if (dn && !targets.includes(dn)) setTargets([...targets, dn]); setOu('') }
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
        <Typography fontWeight={600}>{t('sc.rollout.state')}</Typography>
        <Chip size="small" color={s.enabled ? 'success' : 'default'} label={s.enabled ? t('sc.rollout.active') : t('sc.rollout.notDeployed')} />
        <Chip size="small" variant="outlined" color={s.schemaReady ? 'success' : 'warning'} label={s.schemaReady ? t('laps.schemaOk') : t('laps.schemaMissing')} />
        {!s.moduleAvailable && <Chip size="small" color="error" label={t('laps.noModule')} />}
      </Stack>
      {s.linkedTo.length > 0 && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <Typography variant="body2">{t('sc.rollout.linkedTo')}</Typography>
          {s.linkedTo.map(dn => <Chip key={dn} size="small" variant="outlined" label={dn.toUpperCase().startsWith('OU=') ? ouPath(dn) : t('sc.rollout.domain')} />)}
        </Stack>
      )}
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <OuSelect size="small" label={t('sc.rollout.addTarget')} value={ou} onChange={add} emptyLabel={t('sc.rollout.pickOu')} sx={{ minWidth: 280 }} />
        <Button size="small" onClick={() => add('domain')}>{t('sc.rollout.wholeDomain')}</Button>
      </Stack>
      {targets.length > 0 && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          {targets.map(dn => <Chip key={dn} label={dn === 'domain' ? t('sc.rollout.domain') : ouPath(dn)} onDelete={() => setTargets(targets.filter(x => x !== dn))} />)}
        </Stack>
      )}
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
        <TextField size="small" type="number" label={t('laps.age')} value={cfg.passwordAgeDays} onChange={e => setCfg({ ...cfg, passwordAgeDays: +e.target.value })} />
        <TextField size="small" type="number" label={t('laps.length')} value={cfg.passwordLength} onChange={e => setCfg({ ...cfg, passwordLength: +e.target.value })} />
        <TextField size="small" select label={t('laps.complexity')} value={cfg.complexity} onChange={e => setCfg({ ...cfg, complexity: +e.target.value })} sx={{ minWidth: 220 }}>
          {[1, 2, 3, 4].map(n => <MenuItem key={n} value={n}>{t(`laps.cx${n}`)}</MenuItem>)}
        </TextField>
      </Stack>
      <Box>
        <Button variant="contained" disabled={!s.moduleAvailable || (targets.length === 0 && s.linkedTo.length === 0)} onClick={() => setConfirm(true)}>
          {s.enabled ? t('sc.rollout.update') : t('laps.enable')}
        </Button>
      </Box>
      <Typography variant="caption" color="text.secondary">{t('laps.schemaNote')}</Typography>
      <ConfirmDialog open={confirm} title={t('laps.enable')} text={t('laps.confirm')} busy={enable.isPending}
        onConfirm={() => enable.mutate()} onClose={() => setConfirm(false)} />
    </Stack></CardContent></Card>
  )
}
