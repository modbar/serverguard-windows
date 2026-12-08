import { useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Divider, FormControlLabel, Grid,
  LinearProgress, MenuItem, Stack, Switch, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import WarningIcon from '@mui/icons-material/WarningAmber'
import {
  api, type Asset, type AssetImportResult, type AssetLookup, type AssetOverview, type AssetRequest, type AssetSettings, type AssetView, type Me,
} from '../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../components/common'
import { can } from '../perm'

const KINDS = ['laptop', 'desktop', 'server', 'vm', 'printer', 'network', 'phone', 'monitor', 'other']
const STATUSES = ['in-use', 'in-stock', 'repair', 'retired', 'lost']
const statusColor: Record<string, 'success' | 'info' | 'warning' | 'default' | 'error'> =
  { 'in-use': 'success', 'in-stock': 'info', repair: 'warning', retired: 'default', lost: 'error' }
const gb = (b: number) => `${Math.round(b / 1024 ** 3)} GB`

const toRequest = (a: Asset): AssetRequest => ({
  tag: a.tag, name: a.name, kind: a.kind, status: a.status, manufacturer: a.manufacturer, model: a.model, serialNumber: a.serialNumber,
  computerName: a.computerName, holder: a.holder, holderName: a.holderName, department: a.department, location: a.location,
  supplier: a.supplier, invoiceNumber: a.invoiceNumber, purchaseDate: a.purchaseDate, cost: a.cost, warrantyEnds: a.warrantyEnds, notes: a.notes,
})

function WarrantyChip({ v }: { v: Pick<AssetView, 'warranty' | 'warrantyDaysLeft'> }) {
  const { t } = useTranslation()
  if (v.warranty === 'none') return <Chip size="small" variant="outlined" label={t('cmdb.w.none')} />
  const days = v.warrantyDaysLeft ?? 0
  const color = v.warranty === 'expired' ? 'default' : v.warranty === 'expiring' ? 'warning' : 'success'
  return <Chip size="small" color={color} label={v.warranty === 'expired' ? t('cmdb.w.expired') : t('cmdb.w.left', { count: days })} />
}

/** Create or edit an asset; for an existing one also hand it over / take it back and show its history and live hardware. */
function AssetDialog({ view, initial, currency, manage, onClose }: {
  view?: AssetView; initial: AssetRequest; currency: string; manage: boolean; onClose: () => void
}) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [f, setF] = useState<AssetRequest>(initial)
  const [months, setMonths] = useState('')
  const [assignTo, setAssignTo] = useState('')
  const [note, setNote] = useState('')
  const [returnTo, setReturnTo] = useState('in-stock')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const id = view?.asset.id
  const set = (k: keyof AssetRequest) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value === '' ? null : e.target.value })
  const done = (msg?: string) => { if (msg) notify(msg); void qc.invalidateQueries({ queryKey: ['assets'] }); onClose() }
  const save = useMutation({
    mutationFn: () => {
      const body: AssetRequest = { ...f, cost: f.cost === null || f.cost === undefined || `${f.cost}` === '' ? null : Number(f.cost), warrantyMonths: months ? Number(months) : null }
      return id ? api.put<Asset>(`/api/assets/${id}`, body) : api.post<Asset>('/api/assets', body)
    },
    onSuccess: a => done(t('cmdb.saved', { tag: a.tag })), onError: e => notify(e.message, 'error'),
  })
  const assign = useMutation({
    mutationFn: () => api.post<Asset>(`/api/assets/${id}/assign`, { holder: assignTo, note: note || null }),
    onSuccess: a => done(t('cmdb.assigned', { tag: a.tag, user: a.holderName ?? a.holder })), onError: e => notify(e.message, 'error'),
  })
  const ret = useMutation({
    mutationFn: () => api.post<Asset>(`/api/assets/${id}/return`, { status: returnTo, note: note || null }),
    onSuccess: a => done(t('cmdb.returned', { tag: a.tag })), onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({
    mutationFn: () => api.del(`/api/assets/${id}`),
    onSuccess: () => done(), onError: e => notify(e.message, 'error'),
  })
  const a = view?.asset
  const live = view?.live
  const hw = live?.hardware
  const field = (k: keyof AssetRequest, label: string, extra?: object) => (
    <TextField size="small" fullWidth label={label} value={(f[k] as string | number | null | undefined) ?? ''} onChange={set(k)} {...extra} />
  )
  const busy = save.isPending || assign.isPending || ret.isPending
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{a ? `${a.tag} · ${a.name}` : t('cmdb.new')}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2}>
          {view?.collectFrom && <Alert severity="warning">{t('cmdb.collectOne', { user: a?.holderName ?? view.collectFrom })}</Alert>}
          {live?.serialMismatch && <Alert severity="warning">{t('cmdb.mismatch', { reg: a?.serialNumber, live: hw?.serialNumber })}</Alert>}
          {live && (
            <Card variant="outlined"><CardContent sx={{ py: 1, '&:last-child': { pb: 1 } }}>
              <Typography variant="subtitle2">{t('cmdb.liveTitle', { pc: live.machineName })}</Typography>
              <Typography variant="body2" color="text.secondary">
                <Chip size="small" color={live.online ? 'success' : 'default'} label={live.online ? t('cmdb.online') : t('cmdb.offline')} sx={{ mr: 1 }} />
                {[hw?.manufacturer, hw?.model].filter(Boolean).join(' ')}{hw?.serialNumber ? ` · ${t('cmdb.serial')}: ${hw.serialNumber}` : ''}
                {hw?.cpu ? ` · ${hw.cpu}` : ''}{hw?.memoryBytes ? ` · ${gb(hw.memoryBytes)}` : ''}{live.os ? ` · ${live.os}` : ''}
                {live.loggedOnUsers.length > 0 ? ` · ${t('cmdb.loggedOn')}: ${live.loggedOnUsers.join(', ')}` : ''}
              </Typography>
            </CardContent></Card>
          )}
          <Grid container spacing={1.5}>
            <Grid size={{ xs: 12, sm: 3 }}>{field('tag', t('cmdb.tag'), { placeholder: t('cmdb.tagAuto') })}</Grid>
            <Grid size={{ xs: 12, sm: 5 }}>{field('name', t('cmdb.name'), { required: true })}</Grid>
            <Grid size={{ xs: 6, sm: 2 }}>
              <TextField select size="small" fullWidth label={t('cmdb.kind')} value={f.kind ?? 'other'} onChange={set('kind')}>
                {KINDS.map(k => <MenuItem key={k} value={k}>{t(`cmdb.k.${k}`)}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={{ xs: 6, sm: 2 }}>
              <TextField select size="small" fullWidth label={t('cmdb.status')} value={f.status ?? 'in-stock'} onChange={set('status')}>
                {STATUSES.map(s => <MenuItem key={s} value={s}>{t(`cmdb.s.${s}`)}</MenuItem>)}
              </TextField>
            </Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('manufacturer', t('cmdb.maker'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('model', t('cmdb.model'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('serialNumber', t('cmdb.serial'), { slotProps: { htmlInput: { dir: 'ltr' } } })}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('computerName', t('cmdb.computer'), { helperText: t('cmdb.computerHelp'), slotProps: { htmlInput: { dir: 'ltr' } } })}</Grid>
            {!id && <Grid size={{ xs: 12, sm: 4 }}>{field('holder', t('cmdb.holder'), { helperText: t('cmdb.holderHelp'), slotProps: { htmlInput: { dir: 'ltr' } } })}</Grid>}
            <Grid size={{ xs: 12, sm: 4 }}>{field('department', t('cmdb.department'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('location', t('cmdb.location'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('supplier', t('cmdb.supplier'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('invoiceNumber', t('cmdb.invoice'))}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('cost', t('cmdb.cost', { currency }), { type: 'number' })}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>{field('purchaseDate', t('cmdb.purchased'), { type: 'date', slotProps: { inputLabel: { shrink: true } } })}</Grid>
            <Grid size={{ xs: 12, sm: 4 }}>
              {field('warrantyEnds', t('cmdb.warrantyEnds'), { type: 'date', slotProps: { inputLabel: { shrink: true } }, disabled: !!months })}
            </Grid>
            <Grid size={{ xs: 12, sm: 4 }}>
              <TextField size="small" fullWidth type="number" label={t('cmdb.warrantyMonths')} value={months} onChange={e => setMonths(e.target.value)}
                helperText={t('cmdb.warrantyMonthsHelp')} disabled={!f.purchaseDate} />
            </Grid>
            <Grid size={12}>{field('notes', t('cmdb.notes'), { multiline: true, minRows: 2 })}</Grid>
          </Grid>

          {a && (
            <>
              <Divider />
              {a.holder
                ? (
                  <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ sm: 'center' }}>
                    <Typography variant="body2" sx={{ flexGrow: 1 }}>
                      {t('cmdb.heldBy', { user: a.holderName ? `${a.holderName} (${a.holder})` : a.holder })}
                      {a.assignedUtc ? ` · ${t('cmdb.since')} ${fmtDate(a.assignedUtc, i18n.language)}` : ''}
                    </Typography>
                    <TextField select size="small" label={t('cmdb.returnTo')} value={returnTo} onChange={e => setReturnTo(e.target.value)} sx={{ minWidth: 150 }}>
                      {STATUSES.filter(s => s !== 'in-use').map(s => <MenuItem key={s} value={s}>{t(`cmdb.s.${s}`)}</MenuItem>)}
                    </TextField>
                    <TextField size="small" label={t('cmdb.note')} value={note} onChange={e => setNote(e.target.value)} />
                    <Button variant="outlined" disabled={busy} onClick={() => ret.mutate()}>{t('cmdb.takeBack')}</Button>
                  </Stack>
                )
                : (
                  <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ sm: 'center' }}>
                    <TextField size="small" label={t('cmdb.holder')} value={assignTo} onChange={e => setAssignTo(e.target.value)}
                      helperText={t('cmdb.holderHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} sx={{ flexGrow: 1 }} />
                    <TextField size="small" label={t('cmdb.note')} value={note} onChange={e => setNote(e.target.value)} />
                    <Button variant="outlined" disabled={busy || !assignTo.trim()} onClick={() => assign.mutate()}>{t('cmdb.handOver')}</Button>
                  </Stack>
                )}
              <Typography variant="subtitle2">{t('cmdb.history')}</Typography>
              <Box sx={{ maxHeight: 200, overflowY: 'auto' }}>
                {[...a.history].reverse().map((h, i) => (
                  <Typography key={i} variant="body2" color="text.secondary">
                    {fmtDate(h.at, i18n.language)} · {h.by} · <b>{t(`cmdb.ev.${h.what}`, { defaultValue: h.what })}</b>{h.detail ? ` — ${h.detail}` : ''}
                  </Typography>
                ))}
              </Box>
            </>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        {a && manage && <Button color="error" onClick={() => setConfirmDelete(true)} sx={{ mr: 'auto' }}>{t('common.delete')}</Button>}
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={busy || !f.name?.trim()} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
      <ConfirmDialog open={confirmDelete} danger title={t('common.delete')} text={t('cmdb.deleteConfirm', { tag: a?.tag })} busy={del.isPending}
        onConfirm={() => del.mutate()} onClose={() => setConfirmDelete(false)} />
    </Dialog>
  )
}

/** One line in the helpdesk ticket: the asset record of the ticket's computer (tag, warranty, holder). */
export function TicketAsset({ computer }: { computer: string }) {
  const { t } = useTranslation()
  const q = useQuery({
    queryKey: ['assets', 'lookup', computer], retry: false,
    queryFn: () => api.get<AssetLookup[]>(`/api/assets/lookup?computer=${encodeURIComponent(computer)}`),
  })
  const hit = q.data?.[0]
  const a = hit?.asset
  if (!a) return null
  return (
    <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
      <Typography variant="body2"><b>{t('cmdb.assetLine')}:</b> <span dir="ltr">{a.tag}</span> · {a.name}{a.serialNumber ? ` · ${a.serialNumber}` : ''}</Typography>
      <WarrantyChip v={{ warranty: (hit.warranty ?? 'none') as AssetView['warranty'], warrantyDaysLeft: hit.warrantyDaysLeft }} />
      {a.holder && <Typography variant="caption" color="text.secondary">{t('cmdb.heldBy', { user: a.holderName ?? a.holder })}</Typography>}
    </Stack>
  )
}

function SettingsDialog({ initial, onClose }: { initial: AssetSettings; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [s, setS] = useState(initial)
  const save = useMutation({
    mutationFn: () => api.put<AssetSettings>('/api/assets/settings', { ...s, warnDays: Number(s.warnDays) }),
    onSuccess: () => { notify(t('settings.saved')); void qc.invalidateQueries({ queryKey: ['assets'] }); onClose() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{t('cmdb.settings')}</DialogTitle>
      <DialogContent dividers><Stack spacing={2}>
        <FormControlLabel control={<Switch checked={s.alerts} onChange={e => setS({ ...s, alerts: e.target.checked })} />} label={t('cmdb.alerts')} />
        <TextField size="small" type="number" label={t('cmdb.warnDays')} value={s.warnDays} onChange={e => setS({ ...s, warnDays: Number(e.target.value) })} />
        <TextField size="small" label={t('cmdb.tagPrefix')} value={s.tagPrefix} onChange={e => setS({ ...s, tagPrefix: e.target.value })} helperText={t('cmdb.tagPrefixHelp')} />
        <TextField size="small" label={t('cmdb.currency')} value={s.currency} onChange={e => setS({ ...s, currency: e.target.value })} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

export function Assets({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const manage = can(me.roles, 'manageDirectory')
  const q = useQuery({ queryKey: ['assets'], queryFn: () => api.get<AssetOverview>('/api/assets') })
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('active')
  const [kind, setKind] = useState('')
  const [warranty, setWarranty] = useState('')
  const [edit, setEdit] = useState<{ view?: AssetView; initial: AssetRequest } | null>(null)
  const [settings, setSettings] = useState(false)
  const [imported, setImported] = useState<AssetImportResult | null>(null)
  const file = useRef<HTMLInputElement>(null)
  const add = useMutation({
    mutationFn: ({ agentId, holder }: { agentId: string; holder?: string | null }) =>
      api.post<Asset>(`/api/assets/discovered/${agentId}${holder ? `?holder=${encodeURIComponent(holder)}` : ''}`),
    onSuccess: a => { notify(t('cmdb.saved', { tag: a.tag })); void qc.invalidateQueries({ queryKey: ['assets'] }) }, onError: e => notify(e.message, 'error'),
  })
  const upload = useMutation({
    mutationFn: async (f: File) => api.post<AssetImportResult>('/api/assets/import', await f.text()),
    onSuccess: r => { setImported(r); void qc.invalidateQueries({ queryKey: ['assets'] }) }, onError: e => notify(e.message, 'error'),
  })

  const rows = useMemo(() => {
    const s = search.trim().toLowerCase()
    return (q.data?.assets ?? []).filter(v => {
      const a = v.asset
      if (status === 'active' ? a.status === 'retired' || a.status === 'lost' : status && a.status !== status) return false
      if (kind && a.kind !== kind) return false
      if (warranty === 'attention' ? v.warranty !== 'expiring' && !v.collectFrom && !v.live?.serialMismatch : warranty && v.warranty !== warranty) return false
      return !s || [a.tag, a.name, a.serialNumber, a.computerName, a.holder, a.holderName, a.model, a.location, a.department, a.supplier]
        .some(x => x?.toLowerCase().includes(s))
    })
  }, [q.data, search, status, kind, warranty])

  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  const sum = d.summary
  const money = (n: number) => `${n.toLocaleString(i18n.language)} ${d.settings.currency}`
  const blank: AssetRequest = { name: '', kind: 'laptop', status: 'in-stock' }
  const stat = (label: string, value: string | number, color?: string, onClick?: () => void) => (
    <Card variant="outlined" sx={{ flex: '1 1 130px', cursor: onClick ? 'pointer' : undefined }} onClick={onClick}>
      <CardContent sx={{ py: 1, '&:last-child': { pb: 1 } }}>
        <Typography variant="h6" color={color}>{value}</Typography>
        <Typography variant="caption" color="text.secondary">{label}</Typography>
      </CardContent>
    </Card>
  )
  const collect = d.assets.filter(v => v.collectFrom)

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.assets')}</Typography>
      <Alert severity="info">{t('cmdb.help')}</Alert>

      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        {stat(t('cmdb.total'), sum.total, undefined, () => { setStatus(''); setWarranty('') })}
        {stat(t('cmdb.s.in-use'), sum.byStatus['in-use'] ?? 0, undefined, () => { setStatus('in-use'); setWarranty('') })}
        {stat(t('cmdb.s.in-stock'), sum.byStatus['in-stock'] ?? 0, undefined, () => { setStatus('in-stock'); setWarranty('') })}
        {stat(t('cmdb.s.repair'), sum.byStatus.repair ?? 0, undefined, () => { setStatus('repair'); setWarranty('') })}
        {stat(t('cmdb.expiringCount', { days: d.settings.warnDays }), sum.warrantyExpiring, sum.warrantyExpiring ? 'warning.main' : undefined, () => { setStatus('active'); setWarranty('expiring') })}
        {stat(t('cmdb.expiredCount'), sum.warrantyExpired, undefined, () => { setStatus('active'); setWarranty('expired') })}
        {stat(t('cmdb.noWarranty'), sum.noWarrantyDate, undefined, () => { setStatus('active'); setWarranty('none') })}
        {stat(t('cmdb.value'), money(sum.totalCost))}
      </Stack>

      {collect.map(v => (
        <Alert key={v.asset.id} severity="warning" action={<Button size="small" onClick={() => setEdit({ view: v, initial: toRequest(v.asset) })}>{t('cmdb.open')}</Button>}>
          {t('cmdb.collect', { tag: v.asset.tag, name: v.asset.name, user: v.asset.holderName ?? v.collectFrom })}
        </Alert>
      ))}
      {sum.serialMismatches > 0 && (
        <Alert severity="warning" action={<Button size="small" onClick={() => { setStatus(''); setWarranty('attention') }}>{t('cmdb.show')}</Button>}>
          {t('cmdb.mismatchCount', { count: sum.serialMismatches })}
        </Alert>
      )}
      {sum.inUseWithoutHolder > 0 && <Alert severity="info">{t('cmdb.noHolder', { count: sum.inUseWithoutHolder })}</Alert>}

      {d.discovered.length > 0 && (
        <Card variant="outlined"><CardContent>
          <Typography variant="h6">{t('cmdb.discovered', { count: d.discovered.length })}</Typography>
          <Typography variant="body2" color="text.secondary" gutterBottom>{t('cmdb.discoveredHelp')}</Typography>
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('cmdb.computer')}</TableCell><TableCell>{t('cmdb.model')}</TableCell><TableCell>{t('cmdb.serial')}</TableCell>
              <TableCell>{t('cmdb.loggedOn')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>{d.discovered.map(x => (
              <TableRow key={x.agentId}>
                <TableCell dir="ltr">
                  <Chip size="small" color={x.online ? 'success' : 'default'} label=" " sx={{ width: 10, height: 10, mr: 1, '& .MuiChip-label': { p: 0 } }} />
                  {x.machineName}
                </TableCell>
                <TableCell>
                  {x.hardware ? `${[x.hardware.manufacturer, x.hardware.model].filter(Boolean).join(' ')} · ${t(`cmdb.k.${x.hardware.kind}`, { defaultValue: x.hardware.kind })}` : <Typography variant="caption" color="text.secondary">{t('cmdb.noHw')}</Typography>}
                </TableCell>
                <TableCell dir="ltr">{x.hardware?.serialNumber ?? '—'}</TableCell>
                <TableCell dir="ltr">{x.loggedOnUser ?? '—'}</TableCell>
                <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                  {x.loggedOnUser && (
                    <Button size="small" disabled={add.isPending} onClick={() => add.mutate({ agentId: x.agentId, holder: x.loggedOnUser })}>
                      {t('cmdb.addTo', { user: x.loggedOnUser.split('\\').pop() })}
                    </Button>
                  )}
                  <Button size="small" disabled={add.isPending} onClick={() => add.mutate({ agentId: x.agentId })}>{t('cmdb.addStock')}</Button>
                </TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></Box>
        </CardContent></Card>
      )}

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1}>
          <TextField size="small" label={t('common.search')} value={search} onChange={e => setSearch(e.target.value)} sx={{ flexGrow: 1 }} />
          <TextField select size="small" label={t('cmdb.status')} value={status} onChange={e => setStatus(e.target.value)} sx={{ minWidth: 140 }}>
            <MenuItem value="active">{t('cmdb.active')}</MenuItem><MenuItem value="">{t('cmdb.all')}</MenuItem>
            {STATUSES.map(s => <MenuItem key={s} value={s}>{t(`cmdb.s.${s}`)}</MenuItem>)}
          </TextField>
          <TextField select size="small" label={t('cmdb.kind')} value={kind} onChange={e => setKind(e.target.value)} sx={{ minWidth: 130 }}>
            <MenuItem value="">{t('cmdb.all')}</MenuItem>
            {KINDS.map(k => <MenuItem key={k} value={k}>{t(`cmdb.k.${k}`)}</MenuItem>)}
          </TextField>
          <TextField select size="small" label={t('cmdb.warranty')} value={warranty} onChange={e => setWarranty(e.target.value)} sx={{ minWidth: 150 }}>
            <MenuItem value="">{t('cmdb.all')}</MenuItem><MenuItem value="attention">{t('cmdb.attention')}</MenuItem>
            {['expiring', 'expired', 'ok', 'none'].map(w => <MenuItem key={w} value={w}>{t(`cmdb.wf.${w}`)}</MenuItem>)}
          </TextField>
          <Button variant="contained" onClick={() => setEdit({ initial: blank })} sx={{ whiteSpace: 'nowrap' }}>{t('cmdb.new')}</Button>
        </Stack>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <Button size="small" href="/api/assets/export.csv">{t('cmdb.export')}</Button>
          {manage && (
            <>
              <Button size="small" disabled={upload.isPending} onClick={() => file.current?.click()}>{t('cmdb.import')}</Button>
              <input ref={file} type="file" accept=".csv,text/csv" hidden onChange={e => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = '' }} />
              <Button size="small" onClick={() => setSettings(true)}>{t('cmdb.settings')}</Button>
            </>
          )}
        </Stack>
        {manage && <Typography variant="caption" color="text.secondary">{t('cmdb.importHelp')}</Typography>}
        {upload.isPending && <LinearProgress />}
        {imported && (
          <Alert severity={imported.errors.length ? 'warning' : 'success'} onClose={() => setImported(null)}>
            {t('cmdb.importDone', { added: imported.added, updated: imported.updated })}
            {imported.errors.slice(0, 10).map(e => <div key={e}>{e}</div>)}
          </Alert>
        )}

        {rows.length === 0 ? <Typography color="text.secondary">{sum.total === 0 ? t('cmdb.empty') : t('cmdb.noMatch')}</Typography> : (
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('cmdb.tag')}</TableCell><TableCell>{t('cmdb.name')}</TableCell><TableCell>{t('cmdb.serial')}</TableCell>
              <TableCell>{t('cmdb.holder')}</TableCell><TableCell>{t('cmdb.location')}</TableCell><TableCell>{t('cmdb.warranty')}</TableCell>
              <TableCell>{t('cmdb.status')}</TableCell><TableCell>{t('cmdb.device')}</TableCell>
            </TableRow></TableHead>
            <TableBody>{rows.map(v => {
              const a = v.asset
              return (
                <TableRow key={a.id} hover sx={{ cursor: 'pointer' }} onClick={() => setEdit({ view: v, initial: toRequest(a) })}>
                  <TableCell dir="ltr" sx={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{a.tag}</TableCell>
                  <TableCell>
                    <Typography variant="body2">{a.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{t(`cmdb.k.${a.kind}`, { defaultValue: a.kind })}{a.model && a.model !== a.name ? ` · ${a.model}` : ''}</Typography>
                  </TableCell>
                  <TableCell dir="ltr">{a.serialNumber ?? '—'}</TableCell>
                  <TableCell>
                    {a.holder ? <>{a.holderName ?? a.holder}{a.department ? <Typography variant="caption" color="text.secondary" display="block">{a.department}</Typography> : null}</> : '—'}
                    {v.collectFrom && <Chip size="small" color="warning" label={t('cmdb.collectChip')} sx={{ ml: 0.5 }} />}
                  </TableCell>
                  <TableCell>{a.location ?? '—'}</TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>
                    <Tooltip title={a.warrantyEnds ? fmtDate(a.warrantyEnds, i18n.language).split(',')[0] : ''}><span><WarrantyChip v={v} /></span></Tooltip>
                  </TableCell>
                  <TableCell><Chip size="small" color={statusColor[a.status] ?? 'default'} label={t(`cmdb.s.${a.status}`, { defaultValue: a.status })} /></TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>
                    {v.live
                      ? (
                        <Stack direction="row" spacing={0.5} alignItems="center">
                          <Chip size="small" variant="outlined" color={v.live.online ? 'success' : 'default'} label={v.live.machineName} />
                          {v.live.serialMismatch && <Tooltip title={t('cmdb.mismatchShort')}><WarningIcon color="warning" fontSize="small" /></Tooltip>}
                        </Stack>
                      )
                      : <Typography variant="caption" color="text.secondary">{a.computerName ?? '—'}</Typography>}
                  </TableCell>
                </TableRow>
              )
            })}</TableBody>
          </Table></Box>
        )}
      </Stack></CardContent></Card>

      {edit && <AssetDialog view={edit.view} initial={edit.initial} currency={d.settings.currency} manage={manage} onClose={() => setEdit(null)} />}
      {settings && <SettingsDialog initial={d.settings} onClose={() => setSettings(false)} />}
    </Stack>
  )
}
