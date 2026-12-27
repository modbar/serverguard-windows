import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  LinearProgress, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import RestoreIcon from '@mui/icons-material/SettingsBackupRestore'
import { api, formatBytes, type FolderScan, type RansomCase, type RecoveryJob } from '../../api'
import { ConfirmDialog, fmtDate, useNotify } from '../../components/common'

/** An ISO time as the local "yyyy-MM-ddTHH:mm" a datetime-local field shows. */
const toLocalInput = (iso: string) => {
  const d = new Date(iso)
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

/** A path or address, kept left-to-right inside Arabic text. */
const Ltr = ({ children }: { children: React.ReactNode }) => <bdi style={{ direction: 'ltr', unicodeBidi: 'isolate' }}>{children}</bdi>

/**
 * Security → Ransomware → Recover files: one card per attack, the shared folders it touched, the last backup from
 * before it, and an in-place restore that moves what it replaces to a quarantine folder.
 */
export function RecoverFiles({ roles }: { roles: string[] }) {
  const { t } = useTranslation()
  const restoreRole = roles.some(r => r === 'SuperAdmin' || r === 'BackupOperator')
  const securityRole = roles.some(r => r === 'SuperAdmin' || r === 'SecurityOperator')
  const list = useQuery({
    queryKey: ['ransom-cases'], refetchInterval: 15_000,
    queryFn: () => api.get<{ cases: RansomCase[]; job?: RecoveryJob | null }>('/api/ransom-recovery/cases'),
  })
  const cases = list.data?.cases ?? []
  const shown = [...cases.filter(c => c.open), ...cases.filter(c => !c.open).slice(0, 3)]
  return (
    <Card><CardContent>
      <Stack direction="row" spacing={1} alignItems="center" mb={1}>
        <RestoreIcon color="primary" />
        <Typography variant="h6">{t('rec.title')}</Typography>
      </Stack>
      <Typography variant="body2" color="text.secondary" mb={2}>{t('rec.intro')}</Typography>
      {list.isError && <Alert severity="error">{list.error.message}</Alert>}
      {list.isSuccess && shown.length === 0 && <Alert severity="success">{t('rec.none')}</Alert>}
      <Stack spacing={2}>
        {shown.map(c => <CaseCard key={c.id} c={c} restoreRole={restoreRole} securityRole={securityRole} running={list.data?.job?.phase === 'restoring'} />)}
      </Stack>
    </CardContent></Card>
  )
}

function CaseCard({ c, restoreRole, securityRole, running }: { c: RansomCase; restoreRole: boolean; securityRole: boolean; running: boolean }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [folder, setFolder] = useState('')
  const [ask, setAsk] = useState<'disconnect' | 'close' | null>(null)
  const [restore, setRestore] = useState<FolderScan | null>(null)
  const [missing, setMissing] = useState(true)
  const [start, setStart] = useState<string | null>(null)
  const detail = useQuery({
    queryKey: ['ransom-case', c.id],
    queryFn: () => api.get<{ case: RansomCase; scans: FolderScan[]; job?: RecoveryJob | null }>(`/api/ransom-recovery/cases/${c.id}`),
    refetchInterval: q => (q.state.data?.job?.phase === 'restoring' ? 3000 : 30_000),
  })
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['ransom-case', c.id] }); void qc.invalidateQueries({ queryKey: ['ransom-cases'] }) }
  const fail = (e: Error) => notify(e.message, 'error')
  const scan = useMutation({ mutationFn: () => api.post(`/api/ransom-recovery/cases/${c.id}/scan`), onSuccess: refresh, onError: fail })
  const add = useMutation({ mutationFn: (path: string) => api.post(`/api/ransom-recovery/cases/${c.id}/folders`, { path }), onSuccess: () => { setFolder(''); refresh() }, onError: fail })
  const setStarted = useMutation({
    mutationFn: (at: string) => api.post(`/api/ransom-recovery/cases/${c.id}/start`, { startedUtc: new Date(at).toISOString() }),
    onSuccess: () => { setStart(null); refresh() }, onError: fail,
  })
  const run = useMutation({
    mutationFn: (a: 'disconnect' | 'close') => api.post(`/api/ransom-recovery/cases/${c.id}/${a}`),
    onSuccess: (_, a) => { setAsk(null); notify(t(a === 'disconnect' ? 'rec.disconnected' : 'rec.closed')); refresh() },
    onError: e => { setAsk(null); fail(e) },
  })
  const go = useMutation({
    mutationFn: (s: FolderScan) => api.post<RecoveryJob>(`/api/ransom-recovery/cases/${c.id}/restore`, { folder: s.folder, includeMissing: missing }),
    onSuccess: () => { setRestore(null); notify(t('rec.startedToast')); refresh() },
    onError: e => { setRestore(null); fail(e) },
  })
  const scans = detail.data?.scans ?? []
  const job = detail.data?.job
  const busy = job?.phase === 'restoring' || running // one restore at a time, of any case
  const who = c.device ?? c.user ?? t('rec.unknownDevice')
  return (
    <Box sx={{ border: 1, borderColor: c.open ? 'error.main' : 'divider', borderRadius: 1, p: 2 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap mb={1}>
        <Typography variant="subtitle1" fontWeight={700}><bdi>{who}</bdi></Typography>
        {c.user && c.device && <Chip size="small" label={<bdi>{c.user}</bdi>} />}
        {c.ips.map(ip => <Chip key={ip} size="small" variant="outlined" label={<Ltr>{ip}</Ltr>} />)}
        {c.sources.map(s => <Chip key={s} size="small" color="error" variant="outlined" label={t(`rec.source.${s}`, { defaultValue: s })} />)}
        {!c.open && <Chip size="small" label={t('rec.closedBy', { by: c.closedBy ?? '—' })} />}
      </Stack>
      <Typography variant="body2" mb={1}>
        {t('rec.started', { date: fmtDate(c.startedUtc, i18n.language) })}{' '}
        {restoreRole && c.open && <Button size="small" onClick={() => setStart(toLocalInput(c.startedUtc))}>{t('rec.changeStart')}</Button>}
      </Typography>
      <Typography variant="caption" color="text.secondary" display="block" mb={1}>{t('rec.thresholdHint')}</Typography>

      {c.folders.length === 0 && <Alert severity="info" sx={{ mb: 1 }}>{t('rec.noFolders')}</Alert>}
      {c.folders.length > 0 && (
        <TableContainer><Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('rec.folder')}</TableCell><TableCell>{t('rec.backup')}</TableCell>
            <TableCell>{t('rec.changed')}</TableCell><TableCell>{t('rec.missing')}</TableCell><TableCell>{t('rec.new')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>
            {c.folders.map(f => {
              const s = scans.find(x => x.folder.toLowerCase() === f.toLowerCase())
              const todo = s && !s.error && s.changed + s.missing + s.new > 0
              return (
                <TableRow key={f}>
                  <TableCell><Ltr>{f}</Ltr></TableCell>
                  <TableCell>
                    {!s ? <Typography variant="caption" color="text.secondary">{t('rec.notScanned')}</Typography>
                      : s.error ? <Typography variant="caption" color="error">{s.error}</Typography>
                        : <><Ltr>{s.archive}</Ltr><Typography variant="caption" display="block" color="text.secondary">{fmtDate(s.backupUtc ?? undefined, i18n.language)}</Typography></>}
                  </TableCell>
                  <TableCell>{s && !s.error ? <Examples n={s.changed} list={s.changedExamples} /> : '—'}</TableCell>
                  <TableCell>{s && !s.error ? <Examples n={s.missing} list={s.missingExamples} /> : '—'}</TableCell>
                  <TableCell>{s && !s.error ? <Examples n={s.new} list={s.newExamples} /> : '—'}</TableCell>
                  <TableCell align="right">
                    {restoreRole && c.open && (
                      <Button size="small" variant="contained" color="error" disabled={!todo || busy} onClick={() => { setMissing(true); setRestore(s!) }}>
                        {t('rec.restore')}
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table></TableContainer>
      )}

      {job?.phase === 'restoring' && <Box my={1}><Typography variant="body2">{t('rec.restoring', { folder: job.folder })}</Typography><LinearProgress /></Box>}
      {job?.phase === 'done' && job.result && (
        <Alert severity={job.result.skipped.length ? 'warning' : 'success'} sx={{ my: 1 }}>
          {t('rec.doneText', { restored: job.result.restored, quarantined: job.result.quarantined, skipped: job.result.skipped.length })}
          <Box>{t('rec.quarantineAt')}: <Ltr>{job.result.quarantineFolder}</Ltr></Box>
          {job.result.skipped.slice(0, 5).map(x => <Box key={x} component="div" sx={{ fontSize: 12 }}><Ltr>{x}</Ltr></Box>)}
        </Alert>
      )}
      {job?.phase === 'failed' && <Alert severity="error" sx={{ my: 1 }}>{job.error}</Alert>}

      {c.open && (
        <Stack direction="row" spacing={1} mt={1} flexWrap="wrap" useFlexGap alignItems="center">
          {restoreRole && <Button size="small" variant="outlined" disabled={scan.isPending || busy || c.folders.length === 0} onClick={() => scan.mutate()}>{scan.isPending ? t('rec.scanning') : t('rec.scan')}</Button>}
          {securityRole && <Button size="small" variant="outlined" color="warning" disabled={c.ips.length === 0} onClick={() => setAsk('disconnect')}>{t('rec.disconnect')}</Button>}
          {restoreRole && <>
            <TextField size="small" placeholder="D:\Shares\Finance" value={folder} onChange={e => setFolder(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} sx={{ minWidth: 220 }} />
            <Button size="small" disabled={!folder.trim() || add.isPending} onClick={() => add.mutate(folder.trim())}>{t('rec.addFolder')}</Button>
            <Box flexGrow={1} />
            <Button size="small" onClick={() => setAsk('close')}>{t('rec.closeCase')}</Button>
          </>}
        </Stack>
      )}

      <Dialog open={!!restore} onClose={() => setRestore(null)} maxWidth="sm" fullWidth>
        <DialogTitle>{t('rec.restoreTitle')}</DialogTitle>
        <DialogContent>
          {restore && <Stack spacing={1}>
            <Typography><Ltr>{restore.folder}</Ltr></Typography>
            <Typography variant="body2">{t('rec.confirmText', { changed: restore.changed, missing: restore.missing, new: restore.new, archive: restore.archive, size: formatBytes(restore.restoreBytes) })}</Typography>
            <FormControlLabel control={<Checkbox checked={missing} onChange={e => setMissing(e.target.checked)} />} label={t('rec.includeMissing', { n: restore.missing })} />
            <Typography variant="caption" color="text.secondary">{t('rec.missingHint')}</Typography>
            {c.ips.length > 0 && <Alert severity="warning">{t('rec.disconnectFirst')}</Alert>}
          </Stack>}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRestore(null)}>{t('common.cancel')}</Button>
          <Button variant="contained" color="error" disabled={go.isPending} onClick={() => restore && go.mutate(restore)}>{t('rec.restore')}</Button>
        </DialogActions>
      </Dialog>
      <Dialog open={start !== null} onClose={() => setStart(null)} maxWidth="xs" fullWidth>
        <DialogTitle>{t('rec.changeStart')}</DialogTitle>
        <DialogContent>
          <TextField type="datetime-local" fullWidth sx={{ mt: 1 }} value={start ?? ''} onChange={e => setStart(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <Typography variant="caption" color="text.secondary">{t('rec.thresholdHint')}</Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setStart(null)}>{t('common.cancel')}</Button>
          <Button variant="contained" disabled={!start || setStarted.isPending} onClick={() => start && setStarted.mutate(start)}>{t('common.save')}</Button>
        </DialogActions>
      </Dialog>
      <ConfirmDialog open={!!ask} danger={ask === 'disconnect'} busy={run.isPending}
        title={ask ? t(ask === 'disconnect' ? 'rec.disconnect' : 'rec.closeCase') : ''}
        text={ask === 'disconnect' ? t('rec.confirmDisconnect', { who, ips: c.ips.join(', ') }) : t('rec.confirmClose')}
        onConfirm={() => ask && run.mutate(ask)} onClose={() => setAsk(null)} />
    </Box>
  )
}

/** A count; clicking it shows the first files of that kind. */
function Examples({ n, list }: { n: number; list: string[] }) {
  const [open, setOpen] = useState(false)
  if (n === 0) return <>0</>
  return (
    <Box>
      <Button size="small" onClick={() => setOpen(o => !o)}>{n}</Button>
      {open && list.map(x => <Box key={x} sx={{ fontSize: 12 }}><Ltr>{x}</Ltr></Box>)}
    </Box>
  )
}
