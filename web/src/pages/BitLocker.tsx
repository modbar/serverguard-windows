import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Grid, LinearProgress,
  Stack, Switch, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, ToggleButton, ToggleButtonGroup, Typography,
} from '@mui/material'
import SearchIcon from '@mui/icons-material/Search'
import { api, ouPath, type BitLockerOverview, type BitLockerRow, type BitLockerSettings, type BitLockerStatus, type Me, type RecoveryKey } from '../api'
import { can } from '../perm'
import { ConfirmDialog, CopyField, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

const color: Record<BitLockerStatus, 'success' | 'warning' | 'error' | 'info' | 'default'> = {
  encrypted: 'success', encrypting: 'info', requested: 'info', suspended: 'warning', keyMissing: 'error', notEncrypted: 'warning', noTpm: 'default',
  error: 'error', unknown: 'default',
}

export function BitLocker({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['bitlocker'], queryFn: () => api.get<BitLockerOverview>('/api/bitlocker'), refetchInterval: 60_000 })
  const [filter, setFilter] = useState<'attention' | 'all'>('attention')
  const [picked, setPicked] = useState<string[]>([])
  const [confirm, setConfirm] = useState(false)
  const [keys, setKeys] = useState<RecoveryKey[] | null>(null)
  const [keysFor, setKeysFor] = useState<string | null>(null)
  const encrypt = useMutation({
    mutationFn: () => api.post<{ count: number }>('/api/bitlocker/encrypt', { agentIds: picked }),
    onSuccess: r => { setConfirm(false); setPicked([]); notify(t('bl.requested', { count: r.count })); void qc.invalidateQueries({ queryKey: ['bitlocker'] }) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const view = useMutation({
    mutationFn: (pc: string) => api.post<RecoveryKey[]>(`/api/bitlocker/keys/${encodeURIComponent(pc)}`),
    onSuccess: k => { setKeys(k); setKeysFor(null) }, onError: e => { setKeysFor(null); notify(e.message, 'error') },
  })
  const rows = useMemo(() => (ov.data?.rows ?? []).filter(r => filter === 'all' || r.status !== 'encrypted'), [ov.data, filter])
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const tiles: [string, number, string][] = [
    ['bl.tile.devices', d.devices, 'text.primary'], ['bl.tile.encrypted', d.encrypted, 'success.main'], ['bl.tile.encrypting', d.encrypting, 'info.main'],
    ['bl.tile.notEncrypted', d.notEncrypted, 'warning.main'], ['bl.tile.keyMissing', d.keyMissing, 'error.main'], ['bl.tile.noTpm', d.noTpm, 'text.secondary'],
  ]
  const toggle = (id: string) => setPicked(p => p.includes(id) ? p.filter(x => x !== id) : [...p, id])
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.bitlocker')}</Typography>
      <Alert severity="info">{t('bl.help')}</Alert>
      <FindKey />
      {can(me.roles, 'manageDomain') && <Setup d={d} />}
      {d.adError && <Alert severity="warning">{d.adError}</Alert>}
      <Grid container spacing={2}>
        {tiles.map(([k, v, c]) => (
          <Grid key={k} size={{ xs: 6, md: 2 }}>
            <Card><CardContent>
              <Typography variant="caption" color="text.secondary">{t(k)}</Typography>
              <Typography variant="h4" fontWeight={700} color={c}>{v}</Typography>
            </CardContent></Card>
          </Grid>
        ))}
      </Grid>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <ToggleButtonGroup exclusive size="small" value={filter} onChange={(_, v) => v && setFilter(v)}>
          <ToggleButton value="attention">{t('upd.filter.attention')}</ToggleButton>
          <ToggleButton value="all">{t('upd.filter.all')}</ToggleButton>
        </ToggleButtonGroup>
        <Box flexGrow={1} />
        <Button variant="contained" disabled={picked.length === 0 || !d.policyDeployed} onClick={() => setConfirm(true)}>{t('bl.encryptPicked', { count: picked.length })}</Button>
      </Stack>
      {rows.length === 0 ? <Alert severity="success">{t('bl.allGood')}</Alert> : (
        <TableContainer component={Card}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell padding="checkbox" />
              <TableCell>{t('sc.rollout.computer')}</TableCell><TableCell>{t('bl.status')}</TableCell><TableCell>{t('bl.system')}</TableCell>
              <TableCell>{t('bl.data')}</TableCell><TableCell>{t('bl.keyInAd')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {rows.map(r => <Row key={r.agentId} r={r} picked={picked.includes(r.agentId)} onPick={() => toggle(r.agentId)} onKey={() => setKeysFor(r.machine)} lng={i18n.language} />)}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      <ConfirmDialog open={confirm} title={t('bl.encryptTitle')} text={t('bl.encryptText', { count: picked.length })} busy={encrypt.isPending}
        onConfirm={() => encrypt.mutate()} onClose={() => setConfirm(false)} />
      <ConfirmDialog open={!!keysFor} title={t('bl.keyTitle', { pc: keysFor ?? '' })} text={t('bl.keyAudit')} busy={view.isPending}
        onConfirm={() => keysFor && view.mutate(keysFor)} onClose={() => setKeysFor(null)} />
      <KeysDialog keys={keys} onClose={() => setKeys(null)} />
    </Stack>
  )
}

function Row({ r, picked, onPick, onKey, lng }: { r: BitLockerRow; picked: boolean; onPick: () => void; onKey: () => void; lng: string }) {
  const { t } = useTranslation()
  const s = r.system
  return (
    <TableRow hover>
      <TableCell padding="checkbox">
        <Checkbox size="small" checked={picked} onChange={onPick} disabled={!(r.status === 'notEncrypted' || r.status === 'error' || r.status === 'unknown')} />
      </TableCell>
      <TableCell>
        <Stack direction="row" spacing={1} alignItems="center">
          <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: r.online ? 'success.main' : 'text.disabled' }} />
          <span>{r.machine}</span>
          {r.isServer && <Chip size="small" variant="outlined" label={t('bl.server')} />}
        </Stack>
        <Typography variant="caption" color="text.secondary">{r.os} {r.reportedUtc && `· ${fmtDate(r.reportedUtc, lng)}`}</Typography>
      </TableCell>
      <TableCell>
        <Chip size="small" color={color[r.status]} label={t(`bl.st.${r.status}`)} />
        {r.lastError && <Typography variant="caption" color="error" display="block" dir="ltr">{r.lastError}</Typography>}
      </TableCell>
      <TableCell>
        {s ? <Box>
          <Typography variant="body2" dir="ltr">{s.mountPoint} · {s.method ?? '—'}</Typography>
          {s.status === 'EncryptionInProgress' && <LinearProgress variant="determinate" value={s.percent} sx={{ mt: 0.5, height: 6, borderRadius: 3 }} />}
        </Box> : '—'}
      </TableCell>
      <TableCell>{r.dataTotal > 0 ? `${r.dataEncrypted} / ${r.dataTotal}` : '—'}</TableCell>
      <TableCell>
        {r.keysInAd === undefined || r.keysInAd === null ? '—'
          : <Chip size="small" variant="outlined" color={r.keysInAd ? 'success' : 'error'} label={r.keysInAd ? t('bl.yes') : t('bl.no')} />}
      </TableCell>
      <TableCell align="right"><Button size="small" disabled={r.keyIds.length === 0} onClick={onKey}>{t('bl.showKey')}</Button></TableCell>
    </TableRow>
  )
}

function KeysDialog({ keys, onClose }: { keys: RecoveryKey[] | null; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  return (
    <Dialog open={!!keys} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{t('bl.recoveryKey')}</DialogTitle>
      <DialogContent><Stack spacing={2}>
        {(keys ?? []).map(k => (
          <Box key={k.keyId}>
            <Typography variant="body2"><b>{k.computer}</b> · {t('bl.keyId')}: <b dir="ltr">{k.keyId.slice(0, 8)}</b>
              <Typography component="span" variant="caption" color="text.secondary" dir="ltr"> ({k.keyId}) {fmtDate(k.created, i18n.language)}</Typography></Typography>
            <CopyField value={k.password} />
          </Box>
        ))}
        <Alert severity="warning">{t('bl.afterUse')}</Alert>
      </Stack></DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

function FindKey() {
  const { t } = useTranslation()
  const notify = useNotify()
  const [id, setId] = useState('')
  const [keys, setKeys] = useState<RecoveryKey[] | null>(null)
  const find = useMutation({ mutationFn: () => api.post<RecoveryKey[]>('/api/bitlocker/find', { keyId: id }), onSuccess: setKeys, onError: e => notify(e.message, 'error') })
  return (
    <Card><CardContent><Stack spacing={1}>
      <Typography fontWeight={600}>{t('bl.findTitle')}</Typography>
      <Typography variant="caption" color="text.secondary">{t('bl.findHelp')}</Typography>
      <Stack direction="row" spacing={1}>
        <TextField size="small" placeholder="4B5C1D2E" value={id} onChange={e => setId(e.target.value.trim())} slotProps={{ htmlInput: { dir: 'ltr', maxLength: 38 } }} sx={{ maxWidth: 260 }}
          onKeyDown={e => { if (e.key === 'Enter' && id.length >= 8) find.mutate() }} />
        <Button variant="contained" startIcon={<SearchIcon />} disabled={id.replace(/[{}]/g, '').length < 8 || find.isPending} onClick={() => find.mutate()}>{t('bl.find')}</Button>
      </Stack>
      <KeysDialog keys={keys} onClose={() => setKeys(null)} />
    </Stack></CardContent></Card>
  )
}

function Setup({ d }: { d: BitLockerOverview }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [targets, setTargets] = useState<string[]>([])
  const [ou, setOu] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [cfg, setCfg] = useState<BitLockerSettings>(d.settings)
  const enable = useMutation({
    mutationFn: () => api.post<BitLockerOverview>('/api/bitlocker/enable', { targetDns: targets.length ? targets : d.linkedTo }),
    onSuccess: r => { qc.setQueryData(['bitlocker'], r); setConfirm(false); setTargets([]); notify(t('bl.policyDone')) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const save = useMutation({
    mutationFn: (s: BitLockerSettings) => api.put<BitLockerSettings>('/api/bitlocker/settings', s),
    onSuccess: s => { setCfg(s); notify(t('settings.saved')); void qc.invalidateQueries({ queryKey: ['bitlocker'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const add = (dn: string) => { if (dn && !targets.includes(dn)) setTargets([...targets, dn]); setOu('') }
  const set = (patch: Partial<BitLockerSettings>) => { const n = { ...cfg, ...patch }; setCfg(n); save.mutate(n) }
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography fontWeight={600}>{t('bl.policy')}</Typography>
        <Chip size="small" color={d.policyDeployed ? 'success' : 'default'} label={d.policyDeployed ? t('sc.rollout.active') : t('sc.rollout.notDeployed')} />
        {d.linkedTo.map(dn => <Chip key={dn} size="small" variant="outlined" label={dn.toUpperCase().startsWith('OU=') ? ouPath(dn) : t('sc.rollout.domain')} />)}
      </Stack>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <OuSelect size="small" label={t('sc.rollout.addTarget')} value={ou} onChange={add} emptyLabel={t('sc.rollout.pickOu')} sx={{ minWidth: 280 }} />
        <Button size="small" onClick={() => add('domain')}>{t('sc.rollout.wholeDomain')}</Button>
        {targets.map(dn => <Chip key={dn} label={dn === 'domain' ? t('sc.rollout.domain') : ouPath(dn)} onDelete={() => setTargets(targets.filter(x => x !== dn))} />)}
        <Box flexGrow={1} />
        <Button variant="contained" disabled={targets.length === 0 && d.linkedTo.length === 0} onClick={() => setConfirm(true)}>
          {d.policyDeployed ? t('sc.rollout.update') : t('bl.deploy')}
        </Button>
      </Stack>
      <Typography variant="caption" color="text.secondary">{t('bl.policyHelp')}</Typography>
      <FormControlLabel disabled={!d.policyDeployed || save.isPending} control={<Switch checked={cfg.autoEncrypt} onChange={e => set({ autoEncrypt: e.target.checked })} />}
        label={<Box><Typography variant="body2">{t('bl.auto')}</Typography><Typography variant="caption" color="text.secondary">{t('bl.autoHelp')}</Typography></Box>} />
      <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap sx={{ ps: 6 }}>
        <FormControlLabel disabled={!d.policyDeployed || save.isPending} control={<Checkbox checked={cfg.encryptDataDrives} onChange={e => set({ encryptDataDrives: e.target.checked })} />} label={t('bl.dataDrives')} />
        <FormControlLabel disabled={!d.policyDeployed || save.isPending} control={<Checkbox checked={cfg.includeServers} onChange={e => set({ includeServers: e.target.checked })} />} label={t('bl.servers')} />
      </Stack>
      <ConfirmDialog open={confirm} title={t('bl.deploy')} text={t('bl.deployConfirm')} busy={enable.isPending} onConfirm={() => enable.mutate()} onClose={() => setConfirm(false)} />
    </Stack></CardContent></Card>
  )
}
