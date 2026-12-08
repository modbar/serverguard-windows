import type { ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link as RouterLink } from 'react-router-dom'
import {
  Alert, Box, Button, Card, CardContent, Chip, Grid, IconButton, LinearProgress, List, ListItem, ListItemText, Skeleton, Stack,
  Tooltip, Typography,
} from '@mui/material'
import DnsIcon from '@mui/icons-material/Dns'
import PeopleIcon from '@mui/icons-material/People'
import ComputerIcon from '@mui/icons-material/Computer'
import BackupIcon from '@mui/icons-material/Backup'
import WarningIcon from '@mui/icons-material/NotificationsActive'
import DoneIcon from '@mui/icons-material/DoneAll'
import { Area, AreaChart, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from 'recharts'
import { api, formatBytes, type Alert as AlertT, type DashboardData, type SystemInfo } from '../api'
import { fmtDate, useNotify } from '../components/common'

export function Dashboard() {
  const { t } = useTranslation()
  const info = useQuery({ queryKey: ['system-info'], queryFn: () => api.get<SystemInfo>('/api/system/info'), refetchInterval: 60_000 })
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api.get<DashboardData>('/api/dashboard'), refetchInterval: 15_000 })
  if (info.isError) return <Alert severity="error">{t('common.error')}: {info.error.message}</Alert>
  const d = dash.data
  const i = info.data
  const up = i ? { d: Math.floor(i.uptimeSeconds / 86400), h: Math.floor((i.uptimeSeconds % 86400) / 3600) } : null
  const last = d?.server.history.at(-1)

  return (
    <Stack spacing={3}>
      <Typography variant="h5" fontWeight={700}>{t('nav.dashboard')}</Typography>

      <Grid container spacing={2}>
        <Stat to="/" icon={<DnsIcon />} label={i?.machine ?? t('dashboard.server')}
          value={last ? `CPU ${last.cpu.toFixed(0)}% · RAM ${last.memoryPercent.toFixed(0)}%` : undefined}
          sub={i && `${i.os} · ${t('dashboard.uptime')}: ${up && t('dashboard.days', up)}`} />
        <Stat to="/users" icon={<PeopleIcon />} label={t('dash.users')}
          value={d?.ad ? `${d.ad.enabled} ${t('dash.active')}` : '—'}
          sub={d?.ad ? `${d.ad.locked} ${t('users.locked')} · ${d.ad.disabled} ${t('users.disabled')} · ${d.ad.passwordExpired} ${t('users.pwExpired')}` : t('dash.noDomain')}
          warn={!!d?.ad?.locked} />
        <Stat to="/devices" icon={<ComputerIcon />} label={t('dash.devices')}
          value={d ? `${d.agents.online} / ${d.agents.total} ${t('dash.online')}` : undefined}
          sub={d && `${d.agents.defenderIssues} ${t('dash.defenderIssues')} · ${d.agents.rebootPending} ${t('dash.reboot')} · ${d.ad?.computers ?? 0} ${t('dash.inAd')}`}
          warn={!!d && (d.agents.defenderIssues > 0 || d.agents.total - d.agents.online > 0)} />
        <Stat to="/backup" icon={<BackupIcon />} label={t('nav.backup')}
          value={d && (d.backups.length === 0 ? t('dash.noJobs') : `${d.backups.filter(b => b.last && b.last.status !== 'failed').length} / ${d.backups.length} OK`)}
          sub={d?.backups.map(b => `${b.name}: ${b.last ? t(`backup.status.${b.last.status}`) : '—'}`).join(' · ')}
          warn={!!d?.backups.some(b => b.last?.status === 'failed')} />
      </Grid>

      <Grid container spacing={2}>
        <Grid size={{ xs: 12, lg: 7 }}>
          <Card sx={{ height: '100%' }}>
            <CardContent>
              <Typography variant="subtitle1" fontWeight={600}>{t('dash.serverLoad')}</Typography>
              {!d ? <Skeleton height={220} /> : (
                <Box sx={{ height: 220, direction: 'ltr' }}>
                  <ResponsiveContainer>
                    <AreaChart data={d.server.history.map(p => ({ ...p, time: new Date(p.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }))}>
                      <XAxis dataKey="time" fontSize={11} minTickGap={30} />
                      <YAxis domain={[0, 100]} fontSize={11} unit="%" width={40} />
                      <ChartTooltip />
                      <Area type="monotone" dataKey="cpu" name="CPU" stroke="#1565c0" fill="#1565c0" fillOpacity={0.2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="memoryPercent" name="RAM" stroke="#00897b" fill="#00897b" fillOpacity={0.15} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </Box>
              )}
              <Stack spacing={1} sx={{ mt: 2 }}>
                {(d?.server.disks ?? i?.drives.map(x => ({ name: x.name, totalBytes: x.totalBytes, freeBytes: x.freeBytes })) ?? []).map(dr => {
                  const used = 1 - dr.freeBytes / dr.totalBytes
                  return (
                    <Box key={dr.name}>
                      <Stack direction="row" justifyContent="space-between">
                        <Typography variant="body2" sx={{ direction: 'ltr' }}>{dr.name}</Typography>
                        <Typography variant="body2" color="text.secondary">{formatBytes(dr.freeBytes)} {t('dashboard.free')} {t('dashboard.of')} {formatBytes(dr.totalBytes)}</Typography>
                      </Stack>
                      <LinearProgress variant="determinate" value={used * 100} color={used > 0.9 ? 'error' : used > 0.75 ? 'warning' : 'primary'}
                        sx={{ height: 8, borderRadius: 4, mt: 0.5 }} />
                    </Box>
                  )
                })}
              </Stack>
            </CardContent>
          </Card>
        </Grid>
        <Grid size={{ xs: 12, lg: 5 }}>
          <AlertsCard alerts={d?.alerts.recent} counts={d?.alerts} />
        </Grid>
      </Grid>
    </Stack>
  )
}

function Stat({ icon, label, value, sub, to, warn }: { icon: ReactNode; label: string; value?: ReactNode; sub?: ReactNode; to: string; warn?: boolean }) {
  return (
    <Grid size={{ xs: 12, sm: 6, lg: 3 }}>
      <Card sx={{ height: '100%', borderColor: warn ? 'warning.main' : undefined }}>
        <CardContent component={RouterLink} to={to} sx={{ display: 'block', color: 'inherit', textDecoration: 'none' }}>
          <Stack direction="row" spacing={1} alignItems="center" color={warn ? 'warning.main' : 'text.secondary'}>
            {icon}<Typography variant="body2" noWrap>{label}</Typography>
          </Stack>
          <Typography variant="h6" fontWeight={700} sx={{ mt: 1, wordBreak: 'break-word' }}>{value ?? <Skeleton width="60%" />}</Typography>
          {sub && <Typography variant="caption" color="text.secondary">{sub}</Typography>}
        </CardContent>
      </Card>
    </Grid>
  )
}

const sevColor = (s: AlertT['severity']) => (s === 'critical' ? 'error' : s === 'warning' ? 'warning' : 'info')

function AlertsCard({ alerts, counts }: { alerts?: AlertT[]; counts?: { critical: number; warning: number; info: number } }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const ack = useMutation({
    mutationFn: (key: string) => api.post(`/api/alerts/ack?key=${encodeURIComponent(key)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['dashboard'] }),
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Card sx={{ height: '100%' }}>
      <CardContent>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Stack direction="row" spacing={1} alignItems="center"><WarningIcon color="warning" /><Typography variant="subtitle1" fontWeight={600}>{t('dash.alerts')}</Typography></Stack>
          {counts && (
            <Stack direction="row" spacing={0.5}>
              <Chip size="small" color="error" label={counts.critical} />
              <Chip size="small" color="warning" label={counts.warning} />
              <Chip size="small" color="info" label={counts.info} />
            </Stack>
          )}
        </Stack>
        {!alerts ? <Skeleton height={120} /> : alerts.length === 0 ? (
          <Stack direction="row" spacing={1} alignItems="center" sx={{ mt: 2 }} color="success.main"><DoneIcon /><Typography>{t('dash.allGood')}</Typography></Stack>
        ) : (
          <List dense>
            {alerts.map(a => (
              <ListItem key={a.key} disableGutters secondaryAction={!a.acknowledgedBy && (
                <Tooltip title={t('dash.ack')}><IconButton size="small" onClick={() => ack.mutate(a.key)}><DoneIcon fontSize="small" /></IconButton></Tooltip>
              )}>
                <Chip size="small" color={sevColor(a.severity)} label={t(`dash.sev.${a.severity}`)} sx={{ mx: 1, minWidth: 64 }} />
                <ListItemText primary={a.title} secondary={`${fmtDate(a.lastSeenUtc, i18n.language)}${a.count > 1 ? ` · ×${a.count}` : ''}${a.acknowledgedBy ? ` · ✓ ${a.acknowledgedBy}` : ''}`} />
              </ListItem>
            ))}
          </List>
        )}
        <Button component={RouterLink} to="/security" size="small">{t('dash.openSecurity')}</Button>
      </CardContent>
    </Card>
  )
}
