import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, IconButton, LinearProgress,
  Stack, Switch, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import { api, type HoneyAccount, type HoneyCreateRequest, type HoneyHitKind, type HoneyOverview, type HoneySettings } from '../api'
import { ConfirmDialog, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

const kindColor: Record<HoneyHitKind, 'error' | 'warning'> = { kerberoast: 'error', 'asrep-roast': 'error', 'logon-attempt': 'warning', 'logon-success': 'error' }

export function HoneyAccounts() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['honey'], queryFn: () => api.get<HoneyOverview>('/api/honey'), refetchInterval: 30_000 })
  const [create, setCreate] = useState(false)
  const [del, setDel] = useState<HoneyAccount | null>(null)
  const [clear, setClear] = useState(false)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['honey'] })
  const settings = useMutation({
    mutationFn: (s: HoneySettings) => api.put<HoneySettings>('/api/honey/settings', s),
    onSuccess: () => { notify(t('hp.saved')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const auditing = useMutation({
    mutationFn: () => api.post('/api/honey/auditing'),
    onSuccess: () => { notify(t('hp.auditOn')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const check = useMutation({
    mutationFn: () => api.post<unknown[]>('/api/honey/check'),
    onSuccess: r => { notify(t('hp.checked', { count: r.length })); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: ({ id, ad }: { id: string; ad: boolean }) => api.del(`/api/honey/accounts/${id}?removeFromAd=${ad}`),
    onSuccess: () => { setDel(null); notify(t('hp.removed')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const wipe = useMutation({
    mutationFn: () => api.del('/api/honey/hits'),
    onSuccess: () => { setClear(false); refresh() }, onError: e => notify(e.message, 'error'),
  })
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const d = ov.data
  const auditGaps = d.audit.filter(a => !a.success || !a.failure)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.honey')}</Typography>
      <Alert severity="info">{t('hp.help')}</Alert>
      {d.watchError && <Alert severity="error" dir="ltr">{d.watchError}</Alert>}

      <Card><CardContent><Stack spacing={1}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <Typography fontWeight={600} flex={1}>{t('hp.audit')}</Typography>
          <Button disabled={auditing.isPending} onClick={() => auditing.mutate()}>{t('hp.turnOnAudit')}</Button>
        </Stack>
        {d.auditError ? <Alert severity="warning" dir="ltr">{d.auditError}</Alert> : (
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            {d.audit.map(a => (
              <Chip key={a.subcategory} size="small" color={a.success && a.failure ? 'success' : 'warning'}
                label={`${a.subcategory}: ${a.success ? '✓' : '✗'} ${t('hp.success')} · ${a.failure ? '✓' : '✗'} ${t('hp.failure')}`} />
            ))}
          </Stack>
        )}
        {!d.auditError && auditGaps.length > 0 && <Alert severity="warning">{t('hp.auditGap')}</Alert>}
        <Typography variant="body2" color="text.secondary">{t('hp.auditHelp')}</Typography>
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('hp.response')}</Typography>
        <FormControlLabel control={<Switch checked={d.settings.blockSource} onChange={e => settings.mutate({ ...d.settings, blockSource: e.target.checked })} />} label={t('hp.blockSource')} />
        <FormControlLabel control={<Switch checked={d.settings.disableRequester} onChange={e => settings.mutate({ ...d.settings, disableRequester: e.target.checked })} />} label={t('hp.disableRequester')} />
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Stack direction="row" spacing={1} alignItems="center">
          <Typography fontWeight={600} flex={1}>{t('hp.accounts', { count: d.accounts.length })}</Typography>
          <Typography variant="caption" color="text.secondary">{d.lastPoll ? t('hp.lastPoll', { date: fmtDate(d.lastPoll, i18n.language) }) : ''}</Typography>
          <Button disabled={check.isPending || d.accounts.length === 0} onClick={() => check.mutate()}>{t('hp.checkNow')}</Button>
          <Button variant="contained" onClick={() => setCreate(true)}>{t('hp.add')}</Button>
        </Stack>
        {d.accounts.length === 0 ? <Alert severity="warning">{t('hp.none')}</Alert> : (
          <TableContainer><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('hp.col.account')}</TableCell><TableCell>{t('hp.col.bait')}</TableCell><TableCell>{t('hp.col.hits')}</TableCell>
              <TableCell>{t('hp.col.created')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>{d.accounts.map(a => (
              <TableRow key={a.id}>
                <TableCell>
                  <Typography variant="body2" fontWeight={600} dir="ltr">{a.sam}</Typography>
                  <Typography variant="caption" color="text.secondary" dir="ltr">{a.dn}</Typography>
                </TableCell>
                <TableCell><Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                  {a.spn && <Tooltip title={<span dir="ltr">{a.spn}</span>}><Chip size="small" label={t('hp.bait.spn')} /></Tooltip>}
                  {a.asRep && <Chip size="small" label={t('hp.bait.asrep')} />}
                  {a.looksAdmin && <Chip size="small" label={t('hp.bait.admin')} />}
                </Stack></TableCell>
                <TableCell>{a.hits > 0
                  ? <Chip size="small" color="error" label={t('hp.hitCount', { count: a.hits, date: a.lastHitUtc ? fmtDate(a.lastHitUtc, i18n.language) : '' })} />
                  : <Chip size="small" variant="outlined" color="success" label={t('hp.quiet')} />}</TableCell>
                <TableCell><Typography variant="caption">{fmtDate(a.createdUtc, i18n.language)} · {a.createdBy}</Typography></TableCell>
                <TableCell align="right"><IconButton size="small" onClick={() => setDel(a)}><DeleteIcon fontSize="small" /></IconButton></TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></TableContainer>
        )}
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Stack direction="row" alignItems="center">
          <Typography fontWeight={600} flex={1}>{t('hp.hits', { count: d.hits.length })}</Typography>
          {d.hits.length > 0 && <Button size="small" color="error" onClick={() => setClear(true)}>{t('ac.clearEvents')}</Button>}
        </Stack>
        {d.hits.length === 0 ? <Typography variant="body2" color="text.secondary">{t('hp.noHits')}</Typography> : (
          <TableContainer sx={{ maxHeight: 480 }}><Table size="small" stickyHeader>
            <TableHead><TableRow>
              <TableCell>{t('hp.col.time')}</TableCell><TableCell>{t('hp.col.account')}</TableCell><TableCell>{t('hp.col.kind')}</TableCell>
              <TableCell>{t('hp.col.source')}</TableCell><TableCell>{t('hp.col.requester')}</TableCell>
            </TableRow></TableHead>
            <TableBody>{d.hits.slice(0, 300).map((h, i) => (
              <TableRow key={i}>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(h.at, i18n.language)}</TableCell>
                <TableCell dir="ltr">{h.account}</TableCell>
                <TableCell><Tooltip title={`${t(`hp.kindHelp.${h.kind}`)} (${h.eventId})`}><Chip size="small" color={kindColor[h.kind]} label={t(`hp.kind.${h.kind}`)} /></Tooltip></TableCell>
                <TableCell dir="ltr">{h.sourceIp ?? '—'}{h.workstation ? ` (${h.workstation})` : ''}</TableCell>
                <TableCell dir="ltr">{h.requester ?? '—'}</TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></TableContainer>
        )}
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('hp.testTitle')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('hp.testHelp')}</Typography>
        <Typography component="pre" dir="ltr" sx={{ fontFamily: 'monospace', fontSize: 12, bgcolor: 'action.hover', p: 1, borderRadius: 1, whiteSpace: 'pre-wrap', m: 0 }}>
          {`runas /user:DOMAIN\\${d.accounts[0]?.sam ?? 'decoy'} cmd    (any wrong password)\n` +
            `Add-Type -AssemblyName System.IdentityModel; New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList '${d.accounts.find(a => a.spn)?.spn ?? 'MSSQLSvc/...'}'`}
        </Typography>
      </Stack></CardContent></Card>

      {create && <CreateDialog onClose={() => setCreate(false)} onDone={() => { setCreate(false); refresh() }} />}
      <Dialog open={!!del} onClose={() => setDel(null)} maxWidth="xs" fullWidth>
        <DialogTitle>{t('hp.removeTitle', { name: del?.sam })}</DialogTitle>
        <DialogContent><Typography variant="body2">{t('hp.removeText')}</Typography></DialogContent>
        <DialogActions>
          <Button onClick={() => setDel(null)}>{t('common.cancel')}</Button>
          <Button disabled={remove.isPending} onClick={() => del && remove.mutate({ id: del.id, ad: false })}>{t('hp.stopWatching')}</Button>
          <Button color="error" variant="contained" disabled={remove.isPending} onClick={() => del && remove.mutate({ id: del.id, ad: true })}>{t('hp.deleteFromAd')}</Button>
        </DialogActions>
      </Dialog>
      <ConfirmDialog open={clear} title={t('ac.clearEvents')} text={t('hp.clearText')} busy={wipe.isPending} onConfirm={() => wipe.mutate()} onClose={() => setClear(false)} />
    </Stack>
  )
}

function CreateDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [r, setR] = useState<HoneyCreateRequest>({ sam: '', displayName: '', ouDn: '', description: '', kerberoast: true, asRep: false, looksAdmin: true })
  const save = useMutation({
    mutationFn: () => api.post('/api/honey/accounts', { ...r, ouDn: r.ouDn || undefined }),
    onSuccess: () => { notify(t('hp.created')); onDone() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('hp.add')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <Alert severity="info">{t('hp.nameTip')}</Alert>
        <TextField label={t('hp.f.sam')} value={r.sam} onChange={e => setR({ ...r, sam: e.target.value })} required slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <TextField label={t('hp.f.display')} value={r.displayName} onChange={e => setR({ ...r, displayName: e.target.value })} />
        <TextField label={t('hp.f.description')} value={r.description} onChange={e => setR({ ...r, description: e.target.value })} helperText={t('hp.f.descriptionHelp')} />
        <OuSelect label={t('hp.f.ou')} value={r.ouDn ?? ''} onChange={dn => setR({ ...r, ouDn: dn })} emptyLabel={t('hp.f.ouDefault')} />
        <FormControlLabel control={<Checkbox checked={r.kerberoast} onChange={e => setR({ ...r, kerberoast: e.target.checked })} />} label={t('hp.f.kerberoast')} />
        <FormControlLabel control={<Checkbox checked={r.looksAdmin} onChange={e => setR({ ...r, looksAdmin: e.target.checked })} />} label={t('hp.f.admin')} />
        <FormControlLabel control={<Checkbox checked={r.asRep} onChange={e => setR({ ...r, asRep: e.target.checked })} />} label={t('hp.f.asrep')} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!r.sam.trim() || save.isPending} onClick={() => save.mutate()}>{t('hp.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}
