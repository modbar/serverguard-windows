import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, MenuItem, Stack,
  TextField, Typography,
} from '@mui/material'
import RestoreIcon from '@mui/icons-material/Restore'
import { api, formatBytes, type AgentSummary, type BackupSetView } from '../../api'
import { fmtDate, useNotify } from '../../components/common'
import { atLeast } from '../resetJoin/helpers'
import { MIN_BACKUP_AGENT, backupStateColor, useDeviceBackups } from './backupData'

/** For the Reset / Install dialogs: "restore the last backup when the PC is back", on by default when nothing else keeps the files. */
export function RestoreAfterCheckbox({ own, checked, onChange }: { own?: BackupSetView; checked: boolean; onChange: (v: boolean) => void }) {
  const { t, i18n } = useTranslation()
  if (!own) return null
  return (
    <FormControlLabel control={<Checkbox checked={checked} onChange={e => onChange(e.target.checked)} />}
      label={t('bb.restoreAfter', { at: fmtDate(own.lastUtc ?? undefined, i18n.language) })} />
  )
}

export function DeviceBackupCard({ s, canRestore, isServer }: { s: AgentSummary; canRestore: boolean; isServer: boolean }) {
  const { t, i18n } = useTranslation()
  const backups = useDeviceBackups(s, !isServer)
  const [open, setOpen] = useState(false)
  if (isServer || !atLeast(s.agentVersion, MIN_BACKUP_AGENT) || !backups.data) return null
  const mine = (backups.data ?? []).find(b => b.machine.toUpperCase() === s.machineName.toUpperCase() && b.state !== 'old-home')
  if (!mine && backups.data.length === 0) return null
  return (
    <Card variant="outlined">
      <CardContent>
        <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: 'wrap' }}>
          <Typography fontWeight={600}>{t('bb.device.title')}</Typography>
          {mine && <Chip size="small" color={backupStateColor(mine.state)} label={t(`bb.state.${mine.state}`)} />}
          {mine && <Chip size="small" variant="outlined" label={t(`bb.home.${mine.home}`)} />}
          <Box flexGrow={1} />
          {canRestore && backups.data.some(b => b.snapshots.length > 0) &&
            <Button size="small" startIcon={<RestoreIcon />} onClick={() => setOpen(true)}>{t('bb.restore.button')}</Button>}
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
          {mine?.lastUtc
            ? t('bb.device.last', { at: fmtDate(mine.lastUtc, i18n.language), files: mine.files, size: formatBytes(mine.bytes) })
            : t('bb.device.none')}
        </Typography>
        {mine?.lastError && <Alert severity={mine.full ? 'error' : 'warning'} sx={{ mt: 1 }}>{mine.lastError}</Alert>}
      </CardContent>
      {open && <RestoreDialog s={s} sets={backups.data.filter(b => b.snapshots.length > 0)} onClose={() => setOpen(false)} />}
    </Card>
  )
}

function RestoreDialog({ s, sets, onClose }: { s: AgentSummary; sets: BackupSetView[]; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const first = sets.find(b => b.machine.toUpperCase() === s.machineName.toUpperCase()) ?? sets[0]
  const [setId, setSetId] = useState(first?.id ?? '')
  const set = sets.find(b => b.id === setId)
  const [snapshotId, setSnapshotId] = useState(first?.snapshots[0]?.id ?? '')
  const [user, setUser] = useState('')
  const restore = useMutation({
    mutationFn: () => api.post(`/api/agents/${s.id}/backup-restore`, { setId, snapshotId, user: user.trim() || null }),
    onSuccess: () => { notify(t('bb.restore.queued')); onClose() },
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('bb.restore.title', { machine: s.machineName })}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField select size="small" label={t('bb.restore.from')} value={setId}
            onChange={e => { setSetId(e.target.value); setSnapshotId(sets.find(b => b.id === e.target.value)?.snapshots[0]?.id ?? '') }}>
            {sets.map(b => (
              <MenuItem key={b.id} value={b.id}>
                <span dir="ltr">{b.machine}</span>&nbsp;· {t(`bb.home.${b.home}`)}{b.state === 'old-home' ? ` · ${t('bb.state.old-home')}` : ''}
              </MenuItem>
            ))}
          </TextField>
          <TextField select size="small" label={t('bb.restore.snapshot')} value={snapshotId} onChange={e => setSnapshotId(e.target.value)}>
            {(set?.snapshots ?? []).map(n => (
              <MenuItem key={n.id} value={n.id}>{fmtDate(n.at, i18n.language)} · {t('bb.files', { count: n.files })} · {formatBytes(n.bytes)}</MenuItem>
            ))}
          </TextField>
          <TextField size="small" label={t('bb.restore.user')} helperText={t('bb.restore.userHelp')} value={user} onChange={e => setUser(e.target.value)}
            slotProps={{ htmlInput: { dir: 'ltr', autoComplete: 'off' } }} />
          <Alert severity="info">{t('bb.restore.where')}</Alert>
          {restore.isError && <Alert severity="error">{restore.error.message}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!setId || !snapshotId || restore.isPending} onClick={() => restore.mutate()}>{t('bb.restore.start')}</Button>
      </DialogActions>
    </Dialog>
  )
}
