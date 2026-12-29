import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Box, Button, Card, CardContent, Chip, LinearProgress, MenuItem, Stack, TextField, Typography } from '@mui/material'
import UploadIcon from '@mui/icons-material/UploadFile'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import { api, formatBytes, uploadFile, type WindowsImageView } from '../../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../../components/common'

/** Join devices > Reset kit: the one Windows image for "Install fresh Windows and join" (ISO upload, edition, licence key). */
export function WindowsImageCard() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const image = useQuery({
    queryKey: ['windows-image'], queryFn: () => api.get<WindowsImageView>('/api/join/reset-kit/image'),
    refetchInterval: q => (q.state.data?.state === 'extracting' ? 5000 : false),
  })
  const v = image.data
  const refresh = () => void qc.invalidateQueries({ queryKey: ['windows-image'] })
  const [progress, setProgress] = useState<number | null>(null)
  const [index, setIndex] = useState<number | ''>('')
  const [key, setKey] = useState('')
  const [deleting, setDeleting] = useState(false)

  const upload = useMutation({
    mutationFn: (file: File) => uploadFile(`/api/join/reset-kit/image?fileName=${encodeURIComponent(file.name)}`, file, setProgress),
    onSuccess: () => { setProgress(null); setIndex(''); notify(t('image.uploaded')); refresh() },
    onError: e => { setProgress(null); notify(e.message, 'error') },
  })
  const choose = useMutation({
    mutationFn: () => api.post('/api/join/reset-kit/image/edition', { index }), onSuccess: refresh, onError: e => notify(e.message, 'error'),
  })
  const saveKey = useMutation({
    mutationFn: (k: string | null) => api.put('/api/join/reset-kit/image/key', { key: k }),
    onSuccess: () => { setKey(''); notify(t('image.keySaved')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: () => api.del('/api/join/reset-kit/image'),
    onSuccess: () => { setDeleting(false); notify(t('image.deleted')); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const size = (v?.files ?? []).reduce((n, f) => n + f.size, 0)
  const ready = !!v?.edition && (v.files ?? []).length > 0

  return (
    <Card variant="outlined">
      <CardContent>
        <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1, flexWrap: 'wrap' }}>
          <Typography fontWeight={600}>{t('image.title')}</Typography>
          {v && <Chip size="small" label={t(`image.state.${v.state}`)} color={v.state === 'ready' ? 'success' : v.state === 'failed' ? 'error' : v.state === 'none' ? 'default' : 'warning'} />}
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('image.intro')}</Typography>
        {image.isError && <QueryError error={image.error} />}

        {ready && v && (
          <Box sx={{ mb: 2 }}>
            <Typography variant="body2">
              <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{v.edition} {v.version}</Box> · {t('image.language')}{' '}
              <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{v.language}</Box> · {formatBytes(size)}
            </Typography>
            {v.updatedUtc && <Typography variant="caption" color="text.secondary">{t('image.by', { user: v.updatedBy, date: fmtDate(v.updatedUtc, i18n.language) })}</Typography>}
          </Box>
        )}

        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }} sx={{ mb: 2 }}>
          <Button component="label" variant={ready ? 'outlined' : 'contained'} startIcon={<UploadIcon />} disabled={upload.isPending || v?.state === 'extracting'}>
            {ready ? t('image.replace') : t('image.upload')}
            <input hidden type="file" accept=".iso" onChange={e => { const f = e.target.files?.[0]; e.target.value = ''; if (f) upload.mutate(f) }} />
          </Button>
          <Typography variant="caption" color="text.secondary">{t('image.uploadHint')}</Typography>
        </Stack>
        {progress !== null && <LinearProgress variant="determinate" value={progress} sx={{ mb: 2 }} />}

        {(v?.state === 'uploaded' || v?.state === 'failed') && v.editions.length > 0 && (
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }} sx={{ mb: 2 }}>
            <TextField select size="small" label={t('image.edition')} value={index} onChange={e => setIndex(Number(e.target.value))} sx={{ minWidth: 300 }}>
              {v.editions.map(e => (
                <MenuItem key={e.index} value={e.index} disabled={e.architecture.toLowerCase() !== 'x64'}>
                  <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{e.name} · {e.language} · {e.architecture}</Box>
                </MenuItem>
              ))}
            </TextField>
            <Button variant="contained" disabled={index === '' || choose.isPending} onClick={() => choose.mutate()}>{t('image.extract')}</Button>
          </Stack>
        )}
        {v?.state === 'extracting' && <Alert severity="info" sx={{ mb: 2 }}>{t('image.extracting')}</Alert>}
        {v?.state === 'failed' && v.error && <Alert severity="error" sx={{ mb: 2 }}><Box component="span" dir="auto">{v.error}</Box></Alert>}

        <Typography fontWeight={600} variant="body2" gutterBottom>{t('image.key')}</Typography>
        <Typography variant="body2" color={v?.hasKey ? 'text.primary' : 'warning.main'} sx={{ mb: 1 }}>{v?.hasKey ? t('image.keySet') : t('image.noKey')}</Typography>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems={{ sm: 'center' }}>
          <TextField size="small" label={t('image.keyLabel')} value={key} onChange={e => setKey(e.target.value)} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
            slotProps={{ htmlInput: { dir: 'ltr', autoComplete: 'off', spellCheck: false } }} sx={{ minWidth: 300 }} />
          <Button variant="outlined" disabled={!key.trim() || saveKey.isPending} onClick={() => saveKey.mutate(key.trim())}>{t('image.saveKey')}</Button>
          {v?.hasKey && <Button color="inherit" disabled={saveKey.isPending} onClick={() => saveKey.mutate(null)}>{t('image.clearKey')}</Button>}
        </Stack>
        <Typography variant="caption" color="text.secondary">{t('image.keyHint')}</Typography>

        {ready && (
          <Box sx={{ mt: 2 }}>
            <Button color="error" startIcon={<DeleteIcon />} onClick={() => setDeleting(true)} disabled={v?.state === 'extracting'}>{t('image.delete')}</Button>
          </Box>
        )}
        <ConfirmDialog open={deleting} title={t('image.delete')} text={t('image.deleteConfirm')} danger busy={remove.isPending}
          onConfirm={() => remove.mutate()} onClose={() => setDeleting(false)} />
      </CardContent>
    </Card>
  )
}
