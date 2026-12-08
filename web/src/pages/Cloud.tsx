import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardActions, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  Grid, LinearProgress, Link, MenuItem, Stack, Switch, Table, TableBody, TableCell, TableRow, TextField, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddCircleOutline'
import LockIcon from '@mui/icons-material/Lock'
import { api, formatBytes, type CloudKind, type CloudTarget, type JobView, type Operation, type RemoteFile } from '../api'
import { ConfirmDialog, CopyField, fmtDate, useNotify } from '../components/common'
import { OperationDialog } from '../components/OperationDialog'

const kinds: CloudKind[] = ['s3', 'googleDrive', 'dropbox', 'oneDrive']
const empty = (kind: CloudKind): CloudTarget => ({
  name: '', kind, enabled: true, objectLockDays: kind === 's3' ? 30 : 0, objectLockMode: 'COMPLIANCE', pathStyle: true, folder: 'ServerGuard Backups', keepLast: 14,
})

export function Cloud() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const targets = useQuery({ queryKey: ['cloud'], queryFn: () => api.get<CloudTarget[]>('/api/cloud/targets') })
  const [edit, setEdit] = useState<CloudTarget | null>(null)
  const [connect, setConnect] = useState<CloudTarget | null>(null)
  const [files, setFiles] = useState<CloudTarget | null>(null)
  const [del, setDel] = useState<CloudTarget | null>(null)
  const test = useMutation({
    mutationFn: (x: CloudTarget) => api.post(`/api/cloud/targets/${x.id}/test`),
    onSuccess: () => notify(t('cloud.testOk')), onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({ mutationFn: (x: CloudTarget) => api.del(`/api/cloud/targets/${x.id}`), onSuccess: () => { setDel(null); void qc.invalidateQueries({ queryKey: ['cloud'] }) } })

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.cloud')}</Typography>
      <Alert severity="info">{t('cloud.help')}</Alert>
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        {kinds.map(k => <Button key={k} variant="outlined" startIcon={<AddIcon />} onClick={() => setEdit(empty(k))}>{t(`cloud.kind.${k}`)}</Button>)}
      </Stack>
      {targets.isError && <Alert severity="error">{targets.error.message}</Alert>}
      <Grid container spacing={2}>
        {targets.data?.map(x => (
          <Grid key={x.id} size={{ xs: 12, md: 6 }}>
            <Card sx={{ height: '100%' }}>
              <CardContent>
                <Stack direction="row" justifyContent="space-between">
                  <Box>
                    <Typography fontWeight={700}>{x.name}</Typography>
                    <Typography variant="body2" color="text.secondary">{t(`cloud.kind.${x.kind}`)} · {x.kind === 's3' ? `${x.bucket}/${x.folder}` : x.folder}</Typography>
                  </Box>
                  <Stack direction="row" spacing={0.5} alignItems="flex-start">
                    {x.objectLockDays > 0 && <Chip size="small" color="success" icon={<LockIcon />} label={t('cloud.locked', { n: x.objectLockDays })} />}
                    <Chip size="small" color={x.connected ? 'success' : 'warning'} label={x.connected ? t('cloud.connected') : t('cloud.notConnected')} />
                  </Stack>
                </Stack>
                <Typography variant="caption" color="text.secondary">{t('cloud.keepLast', { n: x.keepLast })}</Typography>
              </CardContent>
              <CardActions>
                {x.kind !== 's3' && <Button onClick={() => setConnect(x)}>{x.connected ? t('cloud.reconnect') : t('cloud.connect')}</Button>}
                <Button disabled={!x.connected || test.isPending} onClick={() => test.mutate(x)}>{t('cloud.test')}</Button>
                <Button disabled={!x.connected} onClick={() => setFiles(x)}>{t('cloud.files')}</Button>
                <Button onClick={() => setEdit(x)}>{t('users.action.edit')}</Button>
                <Button color="error" onClick={() => setDel(x)}>{t('common.delete')}</Button>
              </CardActions>
            </Card>
          </Grid>
        ))}
      </Grid>
      {targets.data?.length === 0 && <Typography color="text.secondary">{t('cloud.none')}</Typography>}
      {edit && <EditDialog target={edit} onClose={() => setEdit(null)} onSaved={x => { setEdit(null); if (x.kind !== 's3' && !x.connected) setConnect(x) }} />}
      {connect && <ConnectDialog target={connect} onClose={() => { setConnect(null); void qc.invalidateQueries({ queryKey: ['cloud'] }) }} />}
      {files && <FilesDialog target={files} onClose={() => setFiles(null)} />}
      <ConfirmDialog open={!!del} danger title={t('common.delete')} text={t('cloud.deleteConfirm', { name: del?.name })} busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del)} onClose={() => setDel(null)} />
    </Stack>
  )
}

function EditDialog({ target, onClose, onSaved }: { target: CloudTarget; onClose: () => void; onSaved: (t: CloudTarget) => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [f, setF] = useState<CloudTarget>({ ...target, secretKey: '', clientSecret: '' })
  const set = (patch: Partial<CloudTarget>) => setF({ ...f, ...patch })
  const save = useMutation({
    mutationFn: () => f.id ? api.put<{ id: string }>(`/api/cloud/targets/${f.id}`, f) : api.post<{ id: string }>('/api/cloud/targets', f),
    onSuccess: r => { void qc.invalidateQueries({ queryKey: ['cloud'] }); onSaved({ ...f, id: r?.id ?? f.id, connected: target.connected && !!target.id }) },
  })
  const s3 = f.kind === 's3'
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t(`cloud.kind.${f.kind}`)}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {save.isError && <Alert severity="error">{save.error.message}</Alert>}
          <Alert severity="info">{t(`cloud.setup.${f.kind}`)}</Alert>
          <TextField required label={t('cloud.name')} value={f.name} onChange={e => set({ name: e.target.value })} />
          {s3 ? (
            <>
              <TextField label={t('cloud.endpoint')} placeholder="https://s3.eu-central-1.wasabisys.com" value={f.endpoint ?? ''} onChange={e => set({ endpoint: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <Stack direction="row" spacing={2}>
                <TextField fullWidth label={t('cloud.region')} placeholder="eu-central-1" value={f.region ?? ''} onChange={e => set({ region: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
                <TextField fullWidth required label={t('cloud.bucket')} value={f.bucket ?? ''} onChange={e => set({ bucket: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              </Stack>
              <TextField required label={t('cloud.accessKey')} value={f.accessKey ?? ''} onChange={e => set({ accessKey: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <TextField type="password" label={t('cloud.secretKey')} value={f.secretKey ?? ''} placeholder={target.hasSecretKey ? '********' : ''}
                onChange={e => set({ secretKey: e.target.value })} helperText={target.hasSecretKey ? t('cloud.keepSecret') : undefined} />
              <Stack direction="row" spacing={2} alignItems="center">
                <TextField type="number" label={t('cloud.lockDays')} value={f.objectLockDays} sx={{ width: 180 }} onChange={e => set({ objectLockDays: Number(e.target.value) })} />
                <TextField select label={t('cloud.lockMode')} value={f.objectLockMode} sx={{ width: 180 }} onChange={e => set({ objectLockMode: e.target.value })}>
                  <MenuItem value="COMPLIANCE">COMPLIANCE</MenuItem><MenuItem value="GOVERNANCE">GOVERNANCE</MenuItem>
                </TextField>
                <FormControlLabel control={<Switch checked={f.pathStyle} onChange={e => set({ pathStyle: e.target.checked })} />} label={t('cloud.pathStyle')} />
              </Stack>
              <Typography variant="caption" color="text.secondary">{t('cloud.lockHelp')}</Typography>
            </>
          ) : (
            <>
              <TextField required label={t('cloud.clientId')} value={f.clientId ?? ''} onChange={e => set({ clientId: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              {f.kind === 'googleDrive' && <TextField type="password" label={t('cloud.clientSecret')} value={f.clientSecret ?? ''}
                placeholder={target.hasClientSecret ? '********' : ''} onChange={e => set({ clientSecret: e.target.value })} />}
            </>
          )}
          <Stack direction="row" spacing={2}>
            <TextField fullWidth label={t('cloud.folder')} value={f.folder} onChange={e => set({ folder: e.target.value })} />
            <TextField type="number" label={t('cloud.keep')} value={f.keepLast} sx={{ width: 160 }} onChange={e => set({ keepLast: Number(e.target.value) })} />
          </Stack>
          <FormControlLabel control={<Switch checked={f.enabled} onChange={e => set({ enabled: e.target.checked })} />} label={t('backup.enabled')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.name || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function ConnectDialog({ target, onClose }: { target: CloudTarget; onClose: () => void }) {
  const { t } = useTranslation()
  const [start, setStart] = useState<{ verificationUrl?: string; userCode?: string; authorizeUrl?: string; instructions: string } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [code, setCode] = useState('')

  useEffect(() => {
    api.post<{ verificationUrl?: string; userCode?: string; authorizeUrl?: string; instructions: string }>(`/api/cloud/targets/${target.id}/connect`)
      .then(setStart).catch(e => setError(e.message))
  }, [target.id])

  // Device-code providers: poll until the user approves on their device.
  useEffect(() => {
    if (!start?.userCode || done) return
    const timer = setInterval(() => {
      api.post<{ connected: boolean; pending: boolean; error?: string }>(`/api/cloud/targets/${target.id}/connect/complete`, { code: null })
        .then(r => { if (r.connected) setDone(true); else if (!r.pending && r.error) setError(r.error) })
        .catch(e => setError(e.message))
    }, 5000)
    return () => clearInterval(timer)
  }, [start, done, target.id])

  const finish = useMutation({
    mutationFn: () => api.post<{ connected: boolean; error?: string }>(`/api/cloud/targets/${target.id}/connect/complete`, { code }),
    onSuccess: r => (r.connected ? setDone(true) : setError(r.error ?? 'failed')),
  })

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('cloud.connect')}: {target.name}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          {done && <Alert severity="success">{t('cloud.connectedOk')}</Alert>}
          {!start && !error && <LinearProgress />}
          {start && !done && (
            <>
              <Typography>{start.instructions}</Typography>
              {start.verificationUrl && <Link href={start.verificationUrl} target="_blank" rel="noopener noreferrer" sx={{ direction: 'ltr' }}>{start.verificationUrl}</Link>}
              {start.userCode && <><Typography variant="caption">{t('cloud.code')}</Typography><CopyField value={start.userCode} /><LinearProgress /></>}
              {start.authorizeUrl && (
                <>
                  <Button variant="outlined" href={start.authorizeUrl} target="_blank" rel="noopener noreferrer">{t('cloud.openAuth')}</Button>
                  <TextField label={t('cloud.pasteCode')} value={code} onChange={e => setCode(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
                  <Button variant="contained" disabled={!code || finish.isPending} onClick={() => finish.mutate()}>{t('cloud.finish')}</Button>
                </>
              )}
            </>
          )}
        </Stack>
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{done ? t('common.done') : t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

function FilesDialog({ target, onClose }: { target: CloudTarget; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const files = useQuery({ queryKey: ['cloud-files', target.id], queryFn: () => api.get<RemoteFile[]>(`/api/cloud/targets/${target.id}/files`), retry: false })
  const jobs = useQuery({ queryKey: ['backup-jobs'], queryFn: () => api.get<JobView[]>('/api/backup/jobs') })
  const dests = [...new Set((jobs.data ?? []).flatMap(j => j.job.destinations))]
  const [dest, setDest] = useState('')
  const [op, setOp] = useState<string | null>(null)
  const download = useMutation({
    mutationFn: (f: RemoteFile) => api.post<Operation>(`/api/cloud/targets/${target.id}/download`, { fileId: f.id, name: f.name, destination: dest }),
    onSuccess: o => setOp(o.id), onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{t('cloud.files')}: {target.name}</DialogTitle>
      <DialogContent>
        {files.isFetching && <LinearProgress />}
        {files.isError && <Alert severity="error">{files.error.message}</Alert>}
        <TextField select fullWidth size="small" label={t('cloud.downloadTo')} value={dest} onChange={e => setDest(e.target.value)} sx={{ my: 1 }}
          helperText={t('cloud.downloadHelp')}>
          {dests.map(d => <MenuItem key={d} value={d} sx={{ direction: 'ltr' }}>{d}</MenuItem>)}
        </TextField>
        <Table size="small"><TableBody>
          {files.data?.map(f => (
            <TableRow key={f.id}>
              <TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{f.name}</TableCell>
              <TableCell>{formatBytes(f.size)}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(f.modified, i18n.language)}</TableCell>
              <TableCell><Button size="small" disabled={!dest || download.isPending} onClick={() => download.mutate(f)}>{t('cloud.download')}</Button></TableCell>
            </TableRow>
          ))}
          {files.data?.length === 0 && <TableRow><TableCell>{t('cloud.empty')}</TableCell></TableRow>}
        </TableBody></Table>
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
      <OperationDialog id={op} title={t('cloud.download')} onClose={() => setOp(null)} />
    </Dialog>
  )
}
