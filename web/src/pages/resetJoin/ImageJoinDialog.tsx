import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Box, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, MenuItem, Stack, TextField, Typography } from '@mui/material'
import { api, type AgentSummary, type Branch, type DpStatus, type ImageStartRequest, type ResetJob, type WindowsImageView } from '../../api'
import { QueryError } from '../../components/common'
import { dataDrive, inSubnet } from './helpers'
import { RestoreAfterCheckbox } from '../backup/DeviceBackup'
import { useDeviceBackups } from '../backup/backupData'

/** Windows 11 is build 22000 and later (its hardware rules: TPM 2.0 and Secure Boot). */
const isWindows11 = (version?: string | null) => Number((version ?? '').split('.')[2] ?? 0) >= 22000

/** "Install fresh Windows and join": the server's image on C:, then the PC comes back joined as after a reset. */
export function ImageJoinDialog({ s, disks, image, onClose, onStarted }: {
  s: AgentSummary; disks: { name: string }[]; image: WindowsImageView; onClose: () => void; onStarted: () => void
}) {
  const { t } = useTranslation()
  const branches = useQuery({ queryKey: ['join-branches'], queryFn: () => api.get<Branch[]>('/api/join/branches') })
  const dps = useQuery({ queryKey: ['dp'], queryFn: () => api.get<DpStatus[]>('/api/distribution-points') })
  const guess = useMemo(() => branches.data?.find(b => b.subnets.some(c => inSubnet(s.lastIp, c)))?.id ?? '', [branches.data, s.lastIp])
  const [branchId, setBranchId] = useState('')
  useEffect(() => { if (!branchId && guess) setBranchId(guess) }, [guess, branchId])
  const [noDrive, setNoDrive] = useState(false)
  const [hardware, setHardware] = useState(false)
  const [hqNow, setHqNow] = useState(false)
  const [typed, setTyped] = useState('')
  const drive = dataDrive(disks)
  const { own } = useDeviceBackups(s)
  const [restoreAfter, setRestoreAfter] = useState<boolean | null>(null)
  const restore = !!own && (restoreAfter ?? !drive) // on by default when no data drive keeps the files
  const member = !!s.domain && s.domain.toUpperCase() !== 'WORKGROUP'
  const win11 = isWindows11(image.version)
  const hasDp = (dps.data ?? []).some(d => d.branchId === branchId)
  const start = useMutation({
    mutationFn: () => api.post<ResetJob>(`/api/agents/${s.id}/image-and-join`, {
      branchId, confirmName: typed, noDataDriveOk: noDrive, unsupportedHardwareOk: hardware, fromHqNow: hasDp && hqNow, restoreBackup: restore,
    } satisfies ImageStartRequest),
    onSuccess: onStarted,
  })
  const ready = branchId && typed.trim().toUpperCase() === s.machineName.toUpperCase() && (drive || noDrive) && !start.isPending

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('image.dialog.title', { machine: s.machineName })}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {branches.isError && <QueryError error={branches.error} />}
          <TextField select label={t('resetJoin.branch')} value={branchId} onChange={e => setBranchId(e.target.value)} size="small">
            {(branches.data ?? []).map(b => <MenuItem key={b.id} value={b.id}>{b.name} ({b.prefix})</MenuItem>)}
          </TextField>
          <Box>
            <Typography fontWeight={600} gutterBottom>{t('resetJoin.what')}</Typography>
            <Typography variant="body2">1. {t('resetJoin.step1')}</Typography>
            <Typography variant="body2" color={drive ? 'text.primary' : 'error'}>2. {drive ? t('resetJoin.step2', { drive }) : t('resetJoin.step2none')}</Typography>
            <Typography variant="body2">
              3. {t('image.dialog.step3')}{' '}
              <Box component="span" dir="ltr" sx={{ unicodeBidi: 'isolate' }}>{image.edition} ({image.language})</Box>
            </Typography>
            <Typography variant="body2">4. {t('image.dialog.step4')}</Typography>
            <Typography variant="body2">5. {t('resetJoin.step4')} {member ? t('resetJoin.nameKeep', { name: s.machineName }) : t('resetJoin.nameNew')}</Typography>
          </Box>
          <Alert severity="info">{t('image.dialog.language', { language: image.language })}</Alert>
          {!image.hasKey && <Alert severity="warning">{t('image.noKey')}</Alert>}
          {/* Shown with a drive too: the agent may still refuse it (a USB disk, locked or too full), and then this is the way on. */}
          <FormControlLabel control={<Checkbox checked={noDrive} onChange={e => setNoDrive(e.target.checked)} />}
            label={drive ? t('resetJoin.noDriveIfNone', { drive }) : t('resetJoin.noDrive')} />
          <RestoreAfterCheckbox own={own} checked={restore} onChange={setRestoreAfter} />
          {win11 && (
            <FormControlLabel control={<Checkbox checked={hardware} onChange={e => setHardware(e.target.checked)} />} label={t('image.dialog.hardware')} />
          )}
          {hasDp && <FormControlLabel control={<Checkbox checked={hqNow} onChange={e => setHqNow(e.target.checked)} />} label={t('image.dialog.hqNow')} />}
          <TextField size="small" label={t('resetJoin.confirm', { machine: s.machineName })} value={typed} onChange={e => setTyped(e.target.value)}
            slotProps={{ htmlInput: { dir: 'ltr', autoComplete: 'off' } }} />
          {start.isError && <Alert severity="error">{start.error.message}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" color="error" disabled={!ready} onClick={() => start.mutate()}>{t('image.dialog.start')}</Button>
      </DialogActions>
    </Dialog>
  )
}
