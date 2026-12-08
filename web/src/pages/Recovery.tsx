import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, CircularProgress, FormControlLabel, Grid, LinearProgress, Stack, Switch, Table, TableBody,
  TableCell, TableRow, TextField, Typography,
} from '@mui/material'
import CheckIcon from '@mui/icons-material/CheckCircle'
import ErrorIcon from '@mui/icons-material/Cancel'
import { api, type Operation, type Readiness, type RestoreTestResult } from '../api'
import { fmtDate, useNotify } from '../components/common'
import { OperationDialog } from '../components/OperationDialog'

export function Recovery() {
  const { t, i18n } = useTranslation()
  const q = useQuery({ queryKey: ['readiness'], queryFn: () => api.get<{ readiness: Readiness; tests: RestoreTestResult[] }>('/api/recovery/readiness') })
  const [op, setOp] = useState<string | null>(null)
  const notify = useNotify()
  const test = useMutation({ mutationFn: () => api.post<Operation>('/api/recovery/restore-test'), onSuccess: o => setOp(o.id), onError: e => notify(e.message, 'error') })
  const r = q.data?.readiness

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.recovery')}</Typography>
      {q.isError && <Alert severity="error">{q.error.message}</Alert>}
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, md: 5 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Typography fontWeight={600}>{t('dr.readiness')}</Typography>
            {!r ? <LinearProgress /> : (
              <Stack direction="row" spacing={3} alignItems="center" sx={{ my: 2 }}>
                <Box sx={{ position: 'relative', display: 'inline-flex' }}>
                  <CircularProgress variant="determinate" value={r.score} size={96} thickness={5}
                    color={r.score >= 80 ? 'success' : r.score >= 50 ? 'warning' : 'error'} />
                  <Box sx={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <Typography variant="h5" fontWeight={700}>{r.score}%</Typography>
                  </Box>
                </Box>
                <Typography variant="body2" color="text.secondary">{t('dr.rule')}</Typography>
              </Stack>
            )}
            <Button variant="contained" disabled={test.isPending} onClick={() => test.mutate()}>{t('dr.runTest')}</Button>
            <Typography variant="caption" display="block" color="text.secondary" sx={{ mt: 1 }}>{t('dr.testHelp')}</Typography>
          </CardContent></Card>
        </Grid>
        <Grid size={{ xs: 12, md: 7 }}>
          <Card sx={{ height: '100%' }}><CardContent>
            <Stack spacing={1}>
              {r?.checks.map(c => (
                <Stack key={c.key} direction="row" spacing={1} alignItems="flex-start">
                  {c.ok ? <CheckIcon color="success" /> : <ErrorIcon color="error" />}
                  <Box>
                    <Typography variant="body2">{t(`dr.check.${c.key}`)}</Typography>
                    {!c.ok && <Typography variant="caption" color="text.secondary">{t(`dr.fix.${c.key}`)}</Typography>}
                  </Box>
                </Stack>
              ))}
            </Stack>
          </CardContent></Card>
        </Grid>
      </Grid>

      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('dr.tests')}</Typography>
        <Table size="small"><TableBody>
          {q.data?.tests.map((x, i) => (
            <TableRow key={i}>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(x.testedUtc, i18n.language)}</TableCell>
              <TableCell>{x.jobName}</TableCell>
              <TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{x.archive}</TableCell>
              <TableCell><Chip size="small" color={x.passed ? 'success' : 'error'} label={x.passed ? t('dr.pass') : t('dr.fail')} /></TableCell>
              <TableCell>{x.error ?? `${x.files} ${t('sec.files')}`}</TableCell>
            </TableRow>
          ))}
          {q.data?.tests.length === 0 && <TableRow><TableCell>{t('dr.noTests')}</TableCell></TableRow>}
        </TableBody></Table>
      </CardContent></Card>

      <RebindCard onDone={() => void q.refetch()} />

      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('dr.runbookTitle')}</Typography>
        <Box component="ol" sx={{ pl: 3, m: 0, '& li': { mb: 1 } }}>
          {[1, 2, 3, 4, 5, 6, 7].map(n => <li key={n}><Typography variant="body2">{t(`dr.step${n}`)}</Typography></li>)}
        </Box>
        <Typography variant="subtitle2" sx={{ mt: 2 }}>{t('dr.systemStateTitle')}</Typography>
        <Box component="pre" sx={{ p: 1.5, bgcolor: 'action.hover', borderRadius: 1, fontSize: 12, direction: 'ltr', textAlign: 'left', whiteSpace: 'pre-wrap' }}>
{`ServerGuard.exe dr restore <archive> X:\\WindowsImageBackup\\<OLD-SERVER> --prefix systemstate/ --strip
bcdedit /set {default} safeboot dsrepair        (restart into Directory Services Restore Mode)
wbadmin get versions -backupTarget:X:
wbadmin start systemstaterecovery -version:<version> -backupTarget:X: -machine:<OLD-SERVER> -authsysvol -quiet
bcdedit /deletevalue {default} safeboot          (restart normally)`}
        </Box>
        <Typography variant="caption" color="text.secondary">{t('dr.cliHint')}</Typography>
      </CardContent></Card>
      <OperationDialog id={op} title={t('dr.runTest')} onClose={() => { setOp(null); void q.refetch() }} />
    </Stack>
  )
}

function RebindCard({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [f, setF] = useState({ folder: '', recoveryKey: '', force: false })
  const rebind = useMutation({
    mutationFn: () => api.post('/api/recovery/rebind', f),
    onSuccess: () => { notify(t('dr.rebound')); void qc.invalidateQueries({ queryKey: ['vault'] }); onDone() },
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Card><CardContent>
      <Typography fontWeight={600}>{t('dr.rebindTitle')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('dr.rebindHelp')}</Typography>
      <Stack spacing={2}>
        <TextField label={t('dr.backupFolder')} placeholder="E:\ServerGuardBackups" value={f.folder} onChange={e => setF({ ...f, folder: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <TextField label={t('backup.recoveryKey')} value={f.recoveryKey} onChange={e => setF({ ...f, recoveryKey: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <FormControlLabel control={<Switch checked={f.force} onChange={e => setF({ ...f, force: e.target.checked })} />} label={t('dr.force')} />
        <Box><Button variant="contained" disabled={!f.folder || !f.recoveryKey || rebind.isPending} onClick={() => rebind.mutate()}>{t('dr.rebind')}</Button></Box>
      </Stack>
    </CardContent></Card>
  )
}
