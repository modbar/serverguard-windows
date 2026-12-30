import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Box, Card, CardContent, Chip, Divider, LinearProgress, Stack, Tooltip, Typography } from '@mui/material'
import RouterIcon from '@mui/icons-material/Hub'
import { api, formatBytes, type BackupSetView, type Branch, type DpStatus } from '../../api'
import { QueryError, fmtDate } from '../../components/common'
import { DpCell } from './DistributionPoint'
import { BackupSetsTable, BackupSettingsCard } from '../backup/BranchBackupTab'
import { backupStateColor } from '../backup/backupData'

/** Join devices → Branch devices: per branch, the one PC that is both the branch's distribution point (software, updates and Windows
 * from the server, over the LAN) and the home of its PCs' nightly backups. */
export function BranchDevicesTab() {
  const { t } = useTranslation()
  const branches = useQuery({ queryKey: ['join-branches'], queryFn: () => api.get<Branch[]>('/api/join/branches') })
  const dps = useQuery({ queryKey: ['dp'], queryFn: () => api.get<DpStatus[]>('/api/distribution-points'), refetchInterval: 60_000 })
  const sets = useQuery({ queryKey: ['bb-sets'], queryFn: () => api.get<BackupSetView[]>('/api/branch-backup/sets'), refetchInterval: 60_000 })

  return (
    <Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">{t('bd.intro')}</Typography>
      {branches.isError && <QueryError error={branches.error} />}
      {dps.isError && <QueryError error={dps.error} />}
      {!branches.data && <LinearProgress />}
      {branches.data?.length === 0 && <Alert severity="info">{t('bd.noBranches')}</Alert>}
      <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', md: 'repeat(2, minmax(0, 1fr))' } }}>
        {(branches.data ?? []).map(b => (
          <BranchDeviceCard key={b.id} branch={b} dp={dps.data?.find(d => d.branchId === b.id)}
            sets={(sets.data ?? []).filter(s => s.branchId === b.id && s.state !== 'old-home')} />
        ))}
      </Box>
      <BackupSettingsCard />
      <BackupSetsTable />
    </Stack>
  )
}

function BranchDeviceCard({ branch, dp, sets }: { branch: Branch; dp?: DpStatus; sets: BackupSetView[] }) {
  const { t, i18n } = useTranslation()
  const onDp = sets.filter(s => s.home === 'dp')
  const stored = onDp.reduce((n, s) => n + s.storeBytes, 0)
  const quota = (dp?.backupQuotaGb ?? 100) * 1024 ** 3
  const last = sets.map(s => s.lastUtc).filter((x): x is string => !!x).sort().at(-1)
  return (
    <Card variant="outlined">
      <CardContent>
        <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
          <RouterIcon color={dp ? 'primary' : 'disabled'} />
          <Typography fontWeight={700} sx={{ flex: 1 }}>{branch.name}</Typography>
          <Chip size="small" variant="outlined" label={dp ? t('bd.hasDevice') : t('bd.noDevice')} color={dp ? 'success' : 'default'} />
        </Stack>
        {!dp && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('bd.noDeviceHelp')}</Typography>}

        <Typography variant="overline" color="text.secondary">{t('bd.deploy')}</Typography>
        <DpCell branch={branch} dp={dp} />

        <Divider sx={{ my: 1.5 }} />
        <Typography variant="overline" color="text.secondary">{t('bd.backup')}</Typography>
        <Typography variant="body2">
          {dp
            ? ((dp.backupQuotaGb ?? 100) > 0
              ? t('bd.backupOnDevice', { used: formatBytes(stored), quota: formatBytes(quota) })
              : t('bd.backupOff'))
            : t('bd.backupOnServer')}
        </Typography>
        {dp && (dp.backupQuotaGb ?? 100) > 0 && <LinearProgress variant="determinate" value={Math.min(100, (stored / quota) * 100)} sx={{ my: 0.5 }} />}
        <Typography variant="caption" color="text.secondary" display="block">
          {sets.length === 0 ? t('bd.noSets') : t('bd.sets', { count: sets.length, last: last ? fmtDate(last, i18n.language) : '—' })}
        </Typography>
        {sets.length > 0 && (
          <Stack direction="row" spacing={0.5} sx={{ mt: 1, flexWrap: 'wrap', rowGap: 0.5 }}>
            {sets.map(s => (
              <Tooltip key={s.id} title={s.lastError ?? (s.lastUtc ? fmtDate(s.lastUtc, i18n.language) : '')}>
                <Chip size="small" color={backupStateColor(s.state)} label={<span dir="ltr">{s.machine}</span>} />
              </Tooltip>
            ))}
          </Stack>
        )}
      </CardContent>
    </Card>
  )
}
