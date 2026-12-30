import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress, MenuItem, Stack, TextField, Tooltip, Typography,
} from '@mui/material'
import { api, formatBytes, type Branch, type DpCandidate, type DpRequest, type DpState, type DpStatus } from '../../api'
import { ConfirmDialog, QueryError, fmtDate, useNotify } from '../../components/common'

const MIN_AGENT = '1.26.0'

const chipColor = (s: DpState) => s === 'synced' ? 'success' : s === 'syncing' ? 'info' : s === 'doesNotFit' ? 'warning' : 'error'

/** The branch row's distribution point cell: status, space, last sync, and set / change / remove. */
export function DpCell({ branch, dp }: { branch: Branch; dp?: DpStatus }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const remove = useMutation({
    mutationFn: () => api.del(`/api/distribution-points/${branch.id}`),
    onSuccess: () => { setRemoving(false); notify(t('dp.removed')); void qc.invalidateQueries({ queryKey: ['dp'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const noSubnets = branch.subnets.length === 0
  return (
    <Box>
      {dp ? (
        <Stack spacing={0.25} alignItems="flex-start">
          <Stack direction="row" spacing={0.5} alignItems="center">
            <Typography variant="body2" fontWeight={600} sx={{ whiteSpace: 'nowrap' }}>{dp.device}</Typography>
            <Tooltip title={dp.lastError ?? ''}>
              <Chip size="small" color={chipColor(dp.state)} label={t(`dp.state.${dp.state}`, { held: dp.held, wanted: dp.wanted })} />
            </Tooltip>
          </Stack>
          <Typography variant="caption" color="text.secondary" dir="ltr">
            {t('dp.used', { used: formatBytes(dp.bytesUsed), quota: formatBytes(dp.quotaBytes) })} · {dp.drive}
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {dp.lastSyncUtc ? t('dp.lastSync', { date: fmtDate(dp.lastSyncUtc, i18n.language) }) : t('dp.never')}
          </Typography>
          {dp.fallbacks7d > 0 && <Typography variant="caption" color="warning.main">{t('dp.fallbacks', { n: dp.fallbacks7d })}</Typography>}
          {dp.waiting.length > 0 && <Typography variant="caption" color="text.secondary">{t('dp.waiting', { list: dp.waiting.join(', ') })}</Typography>}
          <Stack direction="row" spacing={0.5}>
            <Button size="small" onClick={() => setEditing(true)}>{t('dp.edit')}</Button>
            <Button size="small" color="error" onClick={() => setRemoving(true)}>{t('dp.remove')}</Button>
          </Stack>
        </Stack>
      ) : (
        <Tooltip title={noSubnets ? t('dp.needSubnets') : ''}>
          <span><Button size="small" disabled={noSubnets} onClick={() => setEditing(true)}>{t('dp.set')}</Button></span>
        </Tooltip>
      )}
      {editing && <DpDialog branch={branch} dp={dp} onClose={() => setEditing(false)} />}
      <ConfirmDialog open={removing} danger title={t('dp.removeTitle')} text={t('dp.removeText', { device: dp?.device ?? '' })} busy={remove.isPending}
        onConfirm={() => remove.mutate()} onClose={() => setRemoving(false)} />
    </Box>
  )
}

function DpDialog({ branch, dp, onClose }: { branch: Branch; dp?: DpStatus; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const candidates = useQuery({ queryKey: ['dp-candidates', branch.id], queryFn: () => api.get<DpCandidate[]>(`/api/distribution-points/${branch.id}/candidates`) })
  const [f, setF] = useState<DpRequest>({
    agentId: dp?.agentId ?? '', drive: dp?.drive ?? '', quotaGb: dp?.quotaGb ?? 100, windowStart: dp?.windowStart ?? '22:00',
    windowEnd: dp?.windowEnd ?? '06:00', speedMbit: dp?.speedMbit ?? 20, port: dp?.port ?? 8531, backupQuotaGb: dp?.backupQuotaGb ?? 100,
  })
  const save = useMutation({
    mutationFn: () => api.put(`/api/distribution-points/${branch.id}`, f),
    onSuccess: () => { notify(t('dp.saved')); void qc.invalidateQueries({ queryKey: ['dp'] }); onClose() },
    onError: e => notify(e.message, 'error'),
  })
  const chosen = candidates.data?.find(c => c.agentId === f.agentId)
  const drives = (chosen?.disks ?? []).map(d => ({ ...d, name: d.name.replace(/\\$/, '').toUpperCase() })).filter(d => /^[A-Z]:$/.test(d.name))
  const pick = (c: DpCandidate | undefined) => {
    const ds = (c?.disks ?? []).map(d => d.name.replace(/\\$/, '').toUpperCase())
    setF({ ...f, agentId: c?.agentId ?? '', drive: ds.includes(f.drive) ? f.drive : ds.find(d => d !== 'C:') ?? ds[0] ?? '' })
  }
  const num = (v: string) => Number.parseInt(v, 10) || 0
  return (
    <Dialog open fullWidth maxWidth="sm" onClose={onClose}>
      <DialogTitle>{t('dp.dialogTitle', { branch: branch.name })}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">{t('dp.help')}</Alert>
          {candidates.isError && <QueryError error={candidates.error} />}
          {!candidates.data ? <LinearProgress /> : candidates.data.length === 0 ? <Alert severity="warning">{t('dp.noCandidates')}</Alert> : (
            <TextField select label={t('dp.device')} value={f.agentId} onChange={e => pick(candidates.data.find(c => c.agentId === e.target.value))}>
              {candidates.data.map(c => (
                <MenuItem key={c.agentId} value={c.agentId} disabled={!c.supported}>
                  {c.machine} <Typography component="span" variant="caption" color="text.secondary" dir="ltr" sx={{ mx: 1 }}>{c.ip}</Typography>
                  {!c.supported && <Typography component="span" variant="caption" color="warning.main">{t('dp.oldAgent', { v: MIN_AGENT })}</Typography>}
                  {c.supported && !c.online && <Typography component="span" variant="caption" color="text.secondary">{t('dp.offline')}</Typography>}
                </MenuItem>
              ))}
            </TextField>
          )}
          <TextField select label={t('dp.drive')} value={f.drive} disabled={!chosen} onChange={e => setF({ ...f, drive: e.target.value })}>
            {drives.map(d => <MenuItem key={d.name} value={d.name} dir="ltr">{d.name} · {formatBytes(d.freeBytes)} / {formatBytes(d.totalBytes)}</MenuItem>)}
          </TextField>
          <Stack direction="row" spacing={2}>
            <TextField type="number" label={t('dp.quota')} value={f.quotaGb} onChange={e => setF({ ...f, quotaGb: num(e.target.value) })} slotProps={{ htmlInput: { min: 10 } }} fullWidth />
            <TextField type="number" label={t('dp.speed')} value={f.speedMbit} onChange={e => setF({ ...f, speedMbit: num(e.target.value) })} slotProps={{ htmlInput: { min: 0 } }} fullWidth />
          </Stack>
          <TextField type="number" label={t('bb.dpQuota')} helperText={t('bb.dpQuotaHelp')} value={f.backupQuotaGb}
            onChange={e => setF({ ...f, backupQuotaGb: num(e.target.value) })} slotProps={{ htmlInput: { min: 0 } }} />
          <Stack direction="row" spacing={2}>
            <TextField type="time" label={t('dp.windowStart')} value={f.windowStart} onChange={e => setF({ ...f, windowStart: e.target.value })} fullWidth />
            <TextField type="time" label={t('dp.windowEnd')} value={f.windowEnd} onChange={e => setF({ ...f, windowEnd: e.target.value })} fullWidth />
            <TextField type="number" label={t('dp.port')} value={f.port} onChange={e => setF({ ...f, port: num(e.target.value) })} fullWidth />
          </Stack>
          <Typography variant="caption" color="text.secondary">{t('dp.windowHelp')}</Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.agentId || !f.drive || save.isPending} onClick={() => save.mutate()}>{t('dp.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}
