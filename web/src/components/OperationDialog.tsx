import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress, Stack } from '@mui/material'
import { api, type Operation } from '../api'

/** Live log of a background operation (/api/operations/{id}). */
export function OperationDialog({ id, title, onClose }: { id: string | null; title: string; onClose: () => void }) {
  const { t } = useTranslation()
  const op = useQuery({
    queryKey: ['operation', id],
    queryFn: () => api.get<Operation>(`/api/operations/${id}`),
    enabled: !!id,
    refetchInterval: q => (q.state.data?.status === 'running' ? 2000 : false),
  })
  const d = op.data
  return (
    <Dialog open={!!id} onClose={d?.status === 'running' ? undefined : onClose} maxWidth="md" fullWidth>
      <DialogTitle>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          {title}
          {d && <Chip size="small" label={t(`domain.opStatus.${d.status}`)}
            color={d.status === 'succeeded' ? 'success' : d.status === 'failed' ? 'error' : 'primary'} />}
        </Stack>
      </DialogTitle>
      <DialogContent>
        {(!d || d.status === 'running') && <LinearProgress sx={{ mb: 1 }} />}
        <LogBox lines={d?.log ?? []} />
      </DialogContent>
      <DialogActions>
        <Button disabled={d?.status === 'running'} onClick={onClose}>{t('common.close')}</Button>
      </DialogActions>
    </Dialog>
  )
}

export function LogBox({ lines, height = 320 }: { lines: string[]; height?: number }) {
  return (
    <Box component="pre" sx={{
      m: 0, p: 1.5, maxHeight: height, overflow: 'auto', bgcolor: 'action.hover', borderRadius: 1,
      fontSize: 12, fontFamily: 'Consolas, monospace', direction: 'ltr', textAlign: 'left', whiteSpace: 'pre-wrap',
    }}>
      {lines.map((l, i) => (
        <Box key={i} component="span" sx={{ display: 'block', color: l.includes('ERROR') ? 'error.main' : l.includes('WARNING') ? 'warning.main' : undefined }}>
          {l}
        </Box>
      ))}
    </Box>
  )
}
