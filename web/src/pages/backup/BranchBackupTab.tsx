import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, FormControlLabel, IconButton, Stack, Switch, Table, TableBody, TableCell, TableContainer, TableHead,
  TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import { api, formatBytes, type BackupSetView, type Branch, type BranchBackupSettings, type DpStatus } from '../../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../../components/common'
import { backupStateColor } from './backupData'

const num = (v: string) => (v === '' ? 0 : Number(v))

/** Join devices → Branch backup: nightly backup of the branch PCs' users' folders, encrypted on the PC. */
export function BranchBackupTab() {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const settings = useQuery({ queryKey: ['bb-settings'], queryFn: () => api.get<BranchBackupSettings>('/api/branch-backup/settings') })
  const sets = useQuery({ queryKey: ['bb-sets'], queryFn: () => api.get<BackupSetView[]>('/api/branch-backup/sets'), refetchInterval: 60_000 })
  const branches = useQuery({ queryKey: ['join-branches'], queryFn: () => api.get<Branch[]>('/api/join/branches') })
  const dps = useQuery({ queryKey: ['dp'], queryFn: () => api.get<DpStatus[]>('/api/distribution-points') })
  const [f, setF] = useState<BranchBackupSettings | null>(null)
  const [skip, setSkip] = useState('')
  useEffect(() => {
    if (settings.data && !f) { setF(settings.data); setSkip((settings.data.skipExtensions ?? []).join(' ')) }
  }, [settings.data, f])
  const [del, setDel] = useState<BackupSetView | null>(null)
  const save = useMutation({
    mutationFn: () => api.put<BranchBackupSettings>('/api/branch-backup/settings', {
      ...f, skipExtensions: skip.split(/[\s,;]+/).filter(Boolean),
    }),
    onSuccess: d => { setF(d); qc.setQueryData(['bb-settings'], d); notify(t('bb.saved')) },
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.del(`/api/branch-backup/sets/${id}`),
    onSuccess: () => { setDel(null); void qc.invalidateQueries({ queryKey: ['bb-sets'] }) }, onError: e => notify(e.message, 'error'),
  })
  const hqBranches = (branches.data ?? []).filter(b => !dps.data?.some(d => d.branchId === b.id))
  const speed = (id: string) => f?.branchSpeedMbit?.[id] ?? 10

  return (
    <Stack spacing={2} sx={{ mt: 2 }}>
      {settings.isError && <QueryError error={settings.error} />}
      <Typography variant="body2" color="text.secondary">{t('bb.intro')}</Typography>
      {f && (
        <Card variant="outlined">
          <CardContent>
            <Stack spacing={2}>
              <FormControlLabel control={<Switch checked={f.enabled} onChange={e => setF({ ...f, enabled: e.target.checked })} />} label={t('bb.enabled')} />
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
                <TextField size="small" type="number" label={t('bb.retention')} value={f.retentionDays} onChange={e => setF({ ...f, retentionDays: num(e.target.value) })}
                  slotProps={{ htmlInput: { min: 1, max: 60 } }} fullWidth />
                <TextField size="small" type="time" label={t('bb.windowStart')} value={f.windowStart} onChange={e => setF({ ...f, windowStart: e.target.value })} fullWidth />
                <TextField size="small" type="time" label={t('bb.windowEnd')} value={f.windowEnd} onChange={e => setF({ ...f, windowEnd: e.target.value })} fullWidth />
              </Stack>
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
                <TextField size="small" type="number" label={t('bb.maxFile')} value={f.maxFileGb} onChange={e => setF({ ...f, maxFileGb: num(e.target.value) })}
                  slotProps={{ htmlInput: { min: 1, max: 100 } }} fullWidth />
                <TextField size="small" type="number" label={t('bb.hqQuota')} value={f.hqQuotaGb} onChange={e => setF({ ...f, hqQuotaGb: num(e.target.value) })}
                  slotProps={{ htmlInput: { min: 10 } }} fullWidth />
                <TextField size="small" label={t('bb.skip')} value={skip} onChange={e => setSkip(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} fullWidth />
              </Stack>
              {hqBranches.length > 0 && (
                <Box>
                  <Typography variant="body2" fontWeight={600}>{t('bb.hqSpeed')}</Typography>
                  <Typography variant="caption" color="text.secondary">{t('bb.hqSpeedHelp')}</Typography>
                  <Stack direction="row" spacing={2} sx={{ mt: 1, flexWrap: 'wrap', rowGap: 1 }}>
                    {hqBranches.map(b => (
                      <TextField key={b.id} size="small" type="number" label={b.name} value={speed(b.id)} sx={{ width: 180 }}
                        onChange={e => setF({ ...f, branchSpeedMbit: { ...(f.branchSpeedMbit ?? {}), [b.id]: num(e.target.value) } })}
                        slotProps={{ htmlInput: { min: 1 } }} />
                    ))}
                  </Stack>
                </Box>
              )}
              {(dps.data?.length ?? 0) > 0 && (
                <Box>
                  <Typography variant="body2" fontWeight={600}>{t('bb.dpSpace')}</Typography>
                  <Typography variant="caption" color="text.secondary">{t('bb.dpSpaceHelp')}</Typography>
                  <Stack direction="row" spacing={1} sx={{ mt: 1, flexWrap: 'wrap', rowGap: 1 }}>
                    {dps.data!.map(d => (
                      <Chip key={d.branchId} size="small" variant="outlined"
                        label={`${d.branch}: ${(d.backupQuotaGb ?? 100) > 0 ? `${d.backupQuotaGb ?? 100} GB` : t('bb.dpSpaceOff')}`} />
                    ))}
                  </Stack>
                </Box>
              )}
              {save.isError && <Alert severity="error">{save.error.message}</Alert>}
              <Box><Button variant="contained" onClick={() => save.mutate()} disabled={save.isPending}>{t('common.save')}</Button></Box>
            </Stack>
          </CardContent>
        </Card>
      )}

      {sets.isError && <QueryError error={sets.error} />}
      <TableContainer>
        <Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('bb.col.machine')}</TableCell><TableCell>{t('join.branch')}</TableCell><TableCell>{t('bb.col.home')}</TableCell>
            <TableCell>{t('bb.col.last')}</TableCell><TableCell>{t('bb.col.files')}</TableCell><TableCell>{t('bb.col.size')}</TableCell>
            <TableCell>{t('bb.col.state')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>
            {(sets.data ?? []).map(b => (
              <TableRow key={b.id} hover>
                <TableCell dir="ltr" sx={{ fontFamily: 'Consolas, monospace' }}>{b.machine}</TableCell>
                <TableCell>{b.branch}</TableCell>
                <TableCell>{t(`bb.home.${b.home}`)}</TableCell>
                <TableCell>{b.lastUtc ? fmtDate(b.lastUtc, i18n.language) : '—'}</TableCell>
                <TableCell>{b.files}</TableCell>
                <TableCell>{formatBytes(b.bytes)}{b.storeBytes > 0 && <Typography variant="caption" color="text.secondary" component="div">{t('bb.stored', { size: formatBytes(b.storeBytes) })}</Typography>}</TableCell>
                <TableCell>
                  <Tooltip title={b.lastError ?? ''}><Chip size="small" color={backupStateColor(b.state)} label={t(`bb.state.${b.state}`)} /></Tooltip>
                </TableCell>
                <TableCell align="right">
                  <IconButton size="small" onClick={() => setDel(b)} aria-label={t('bb.delete')}><DeleteIcon fontSize="small" /></IconButton>
                </TableCell>
              </TableRow>
            ))}
            {sets.data?.length === 0 && <TableRow><TableCell colSpan={8} align="center">{t('bb.noSets')}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </TableContainer>
      <ConfirmDialog open={!!del} title={t('bb.delete')} danger busy={remove.isPending} text={t('bb.deleteText', { machine: del?.machine ?? '' })}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}
