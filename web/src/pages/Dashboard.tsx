import type { ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { Link as RouterLink } from 'react-router-dom'
import {
  Alert, Box, Button, Card, CardContent, Chip, Grid, IconButton, LinearProgress, List, ListItem, ListItemText, Skeleton, Stack,
  Tooltip, Typography, useTheme,
} from '@mui/material'
import { alpha } from '@mui/material/styles'
import DnsIcon from '@mui/icons-material/Dns'
import PeopleIcon from '@mui/icons-material/People'
import ComputerIcon from '@mui/icons-material/Computer'
import BackupIcon from '@mui/icons-material/Backup'
import WarningIcon from '@mui/icons-material/NotificationsActive'
import DoneIcon from '@mui/icons-material/DoneAll'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import ReportIcon from '@mui/icons-material/ReportProblem'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from 'recharts'
import { api, formatBytes, type Alert as AlertT, type DashboardData, type Me, type SystemInfo } from '../api'
import { LiveConsole } from './dashboard/LiveConsole'
import { fmtDate, useNotify } from '../components/common'

type Tone = 'success' | 'warning' | 'error' | 'info'
type Problem = { tone: Tone; text: string; to: string }

/** Everything the dashboard data says is wrong right now, worst first. */
function problemsOf(d: DashboardData, t: TFunction): Problem[] {
  const out: Problem[] = []
  if (d.alerts.critical) out.push({ tone: 'error', text: t('dash.pCritical', { n: d.alerts.critical }), to: '/security' })
  for (const b of d.backups.filter(x => x.last?.status === 'failed')) out.push({ tone: 'error', text: t('dash.pBackup', { name: b.name }), to: '/backup' })
  for (const dk of d.server.disks) {
    const p = dk.totalBytes ? Math.round((1 - dk.freeBytes / dk.totalBytes) * 100) : 0
    if (p >= 90) out.push({ tone: 'error', text: t('dash.pDisk', { name: dk.name, p }), to: '/' })
  }
  if (d.agents.defenderIssues) out.push({ tone: 'error', text: t('dash.pDefender', { n: d.agents.defenderIssues }), to: '/devices' })
  if (d.ad?.locked) out.push({ tone: 'warning', text: t('dash.pLocked', { n: d.ad.locked }), to: '/users' })
  const offline = d.agents.total - d.agents.online
  if (offline > 0) out.push({ tone: 'warning', text: t('dash.pOffline', { n: offline }), to: '/devices' })
  if (d.alerts.warning) out.push({ tone: 'warning', text: t('dash.pWarning', { n: d.alerts.warning }), to: '/security' })
  if (d.agents.rebootPending) out.push({ tone: 'info', text: t('dash.pReboot', { n: d.agents.rebootPending }), to: '/devices' })
  return out
}

export function Dashboard({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const theme = useTheme()
  const info = useQuery({ queryKey: ['system-info'], queryFn: () => api.get<SystemInfo>('/api/system/info'), refetchInterval: 60_000 })
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api.get<DashboardData>('/api/dashboard'), refetchInterval: 15_000 })
  if (info.isError) return <Alert severity="error">{t('common.error')}: {info.error.message}</Alert>
  const d = dash.data
  const i = info.data
  const up = i ? { d: Math.floor(i.uptimeSeconds / 86400), h: Math.floor((i.uptimeSeconds % 86400) / 3600) } : null
  const last = d?.server.history.at(-1)
  const problems = d ? problemsOf(d, t) : undefined
  const okBackups = d ? d.backups.filter(b => b.last && b.last.status !== 'failed').length : 0
  const failedBackups = !!d?.backups.some(b => b.last?.status === 'failed')
  const cpuColor = theme.palette.primary.main
  const ramColor = theme.palette.secondary.main
  const disks = d?.server.disks ?? i?.drives.map(x => ({ name: x.name, totalBytes: x.totalBytes, freeBytes: x.freeBytes })) ?? []

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ xs: 'flex-start', sm: 'flex-end' }} spacing={1}>
        <Box>
          <Typography variant="h5" fontWeight={700}>{t('nav.dashboard')}</Typography>
          <Typography variant="body2" color="text.secondary">
            {i ? <><Box component="span" sx={{ direction: 'ltr', unicodeBidi: 'isolate' }}>{i.machine}</Box>{` · ${i.os}`}</> : <Skeleton width={220} />}
          </Typography>
        </Box>
        {dash.dataUpdatedAt > 0 && (
          <Typography variant="caption" color="text.secondary">
            {t('dash.updated', { time: new Date(dash.dataUpdatedAt).toLocaleTimeString(i18n.language, { hour: '2-digit', minute: '2-digit', second: '2-digit' }) })}
          </Typography>
        )}
      </Stack>

      <Attention problems={problems} />

      <Grid container spacing={2}>
        <Kpi to="/" icon={<DnsIcon />} label={t('dashboard.server')}
          value={last ? `${last.cpu.toFixed(0)}%` : undefined} unit={t('dash.cpu')}
          sub={last && `${t('dash.ram')} ${last.memoryPercent.toFixed(0)}%${up ? ` · ${t('dashboard.uptime')}: ${t('dashboard.days', up)}` : ''}`}
          tone={last && (last.cpu > 90 || last.memoryPercent > 90) ? 'warning' : 'success'} />
        <Kpi to="/users" icon={<PeopleIcon />} label={t('dash.users')}
          value={d ? (d.ad ? d.ad.enabled : '—') : undefined} unit={d?.ad ? t('dash.active') : undefined}
          sub={d && (d.ad ? `${d.ad.locked} ${t('users.locked')} · ${d.ad.disabled} ${t('users.disabled')} · ${d.ad.passwordExpired} ${t('users.pwExpired')}` : t('dash.noDomain'))}
          tone={d?.ad?.locked ? 'warning' : d?.ad ? 'success' : 'info'} />
        <Kpi to="/devices" icon={<ComputerIcon />} label={t('dash.devices')}
          value={d ? `${d.agents.online}/${d.agents.total}` : undefined} unit={t('dash.online')}
          sub={d && `${d.agents.defenderIssues} ${t('dash.defenderIssues')} · ${d.agents.rebootPending} ${t('dash.reboot')} · ${d.ad?.computers ?? 0} ${t('dash.inAd')}`}
          tone={!d ? undefined : d.agents.defenderIssues ? 'error' : d.agents.total > d.agents.online ? 'warning' : 'success'} />
        <Kpi to="/backup" icon={<BackupIcon />} label={t('nav.backup')}
          value={d ? (d.backups.length ? `${okBackups}/${d.backups.length}` : '—') : undefined} unit={d?.backups.length ? 'OK' : undefined}
          sub={d && (d.backups.length ? d.backups.map(b => `${b.name}: ${b.last ? t(`backup.status.${b.last.status}`) : '—'}`).join(' · ') : t('dash.noJobs'))}
          tone={!d ? undefined : failedBackups ? 'error' : d.backups.length ? 'success' : 'info'} />
        <Kpi to="/security" icon={<WarningIcon />} label={t('dash.alerts')}
          value={d ? d.alerts.critical + d.alerts.warning + d.alerts.info : undefined} unit={t('dash.open')}
          sub={d && `${d.alerts.critical} ${t('dash.sev.critical')} · ${d.alerts.warning} ${t('dash.sev.warning')} · ${d.alerts.info} ${t('dash.sev.info')}`}
          tone={!d ? undefined : d.alerts.critical ? 'error' : d.alerts.warning ? 'warning' : 'success'} />
      </Grid>

      <LiveConsole roles={me.roles} />

      <Grid container spacing={2}>
        <Grid size={{ xs: 12, lg: 7 }}>
          <Card sx={{ height: '100%' }}>
            <CardContent>
              <Stack direction="row" justifyContent="space-between" alignItems="center">
                <Typography variant="subtitle1" fontWeight={600}>{t('dash.serverLoad')}</Typography>
                <Stack direction="row" spacing={1.5}>
                  <Legend color={cpuColor} label={t('dash.cpu')} />
                  <Legend color={ramColor} label={t('dash.ram')} />
                </Stack>
              </Stack>
              {!d ? <Skeleton height={220} /> : (
                <Box sx={{ height: 220, mt: 1, direction: 'ltr' }}>
                  <ResponsiveContainer>
                    <AreaChart data={d.server.history.map(p => ({ ...p, time: new Date(p.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }))}>
                      <CartesianGrid stroke={theme.palette.divider} vertical={false} />
                      <XAxis dataKey="time" fontSize={11} minTickGap={30} stroke={theme.palette.text.secondary} />
                      <YAxis domain={[0, 100]} fontSize={11} unit="%" width={40} stroke={theme.palette.text.secondary} />
                      <ChartTooltip contentStyle={{ background: theme.palette.background.paper, border: `1px solid ${theme.palette.divider}`, borderRadius: 8 }}
                        labelStyle={{ color: theme.palette.text.secondary }} />
                      <Area type="monotone" dataKey="cpu" name={t('dash.cpu')} stroke={cpuColor} fill={cpuColor} fillOpacity={0.2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="memoryPercent" name={t('dash.ram')} stroke={ramColor} fill={ramColor} fillOpacity={0.15} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </Box>
              )}
              {disks.length > 0 && (
                <>
                  <Typography variant="subtitle2" color="text.secondary" sx={{ mt: 2, mb: 1 }}>{t('dash.disks')}</Typography>
                  <Stack spacing={1.5}>
                    {disks.map(dr => {
                      const used = dr.totalBytes ? 1 - dr.freeBytes / dr.totalBytes : 0
                      return (
                        <Box key={dr.name}>
                          <Stack direction="row" justifyContent="space-between" spacing={1}>
                            <Typography variant="body2" fontWeight={600} sx={{ direction: 'ltr' }}>{dr.name}</Typography>
                            <Typography variant="body2" color="text.secondary">{formatBytes(dr.freeBytes)} {t('dashboard.free')} {t('dashboard.of')} {formatBytes(dr.totalBytes)}</Typography>
                          </Stack>
                          <LinearProgress variant="determinate" value={used * 100} color={used > 0.9 ? 'error' : used > 0.75 ? 'warning' : 'primary'}
                            sx={{ height: 8, borderRadius: 4, mt: 0.5 }} />
                        </Box>
                      )
                    })}
                  </Stack>
                </>
              )}
            </CardContent>
          </Card>
        </Grid>
        <Grid size={{ xs: 12, lg: 5 }}>
          <AlertsCard alerts={d?.alerts.recent} />
        </Grid>
      </Grid>
    </Stack>
  )
}

function Attention({ problems }: { problems?: Problem[] }) {
  const { t } = useTranslation()
  if (!problems) return <Skeleton variant="rounded" height={56} />
  if (problems.length === 0) {
    return (
      <Card sx={theme => ({ borderColor: 'success.main', bgcolor: alpha(theme.palette.success.main, 0.08) })}>
        <Stack direction="row" spacing={1.5} alignItems="center" sx={{ px: 2, py: 1.5 }} color="success.main">
          <CheckCircleIcon /><Typography fontWeight={600}>{t('dash.allClear')}</Typography>
        </Stack>
      </Card>
    )
  }
  const worst: Tone = problems.some(p => p.tone === 'error') ? 'error' : problems.some(p => p.tone === 'warning') ? 'warning' : 'info'
  return (
    <Card sx={theme => ({ borderColor: `${worst}.main`, bgcolor: alpha(theme.palette[worst].main, 0.06) })}>
      <CardContent sx={{ '&:last-child': { pb: 2 } }}>
        <Stack direction="row" spacing={1} alignItems="center" color={`${worst}.main`} sx={{ mb: 1.5 }}>
          <ReportIcon /><Typography variant="subtitle1" fontWeight={700}>{t('dash.attention')}</Typography>
          <Chip size="small" color={worst} label={problems.length} />
        </Stack>
        <Stack direction="row" flexWrap="wrap" useFlexGap spacing={1}>
          {problems.map(p => (
            <Chip key={p.text} component={RouterLink} to={p.to} clickable color={p.tone} variant="outlined"
              label={p.text} sx={{ bgcolor: 'background.paper', fontWeight: 500 }} />
          ))}
        </Stack>
      </CardContent>
    </Card>
  )
}

function Legend({ color, label }: { color: string; label: string }) {
  return (
    <Stack direction="row" spacing={0.5} alignItems="center">
      <Box sx={{ width: 10, height: 10, borderRadius: '50%', bgcolor: color }} />
      <Typography variant="caption" color="text.secondary">{label}</Typography>
    </Stack>
  )
}

function Kpi({ icon, label, value, unit, sub, to, tone }: {
  icon: ReactNode; label: string; value?: ReactNode; unit?: string; sub?: ReactNode; to: string; tone?: Tone
}) {
  return (
    <Grid size={{ xs: 12, sm: 6, md: 4, lg: 'grow' }}>
      <Card sx={{ height: '100%', transition: 'border-color .15s', '&:hover': { borderColor: 'primary.main' } }}>
        <CardContent component={RouterLink} to={to}
          sx={{ display: 'flex', flexDirection: 'column', height: '100%', color: 'inherit', textDecoration: 'none', '&:last-child': { pb: 2 } }}>
          <Stack direction="row" spacing={1} alignItems="center">
            <Box sx={theme => ({
              display: 'grid', placeItems: 'center', width: 36, height: 36, borderRadius: 2, flexShrink: 0,
              color: tone ? `${tone}.main` : 'text.secondary', bgcolor: alpha(tone ? theme.palette[tone].main : theme.palette.text.secondary, 0.12),
            })}>{icon}</Box>
            <Typography variant="body2" color="text.secondary" fontWeight={600} noWrap sx={{ flexGrow: 1 }}>{label}</Typography>
            {tone && <Box sx={{ width: 10, height: 10, borderRadius: '50%', bgcolor: `${tone}.main`, flexShrink: 0 }} />}
          </Stack>
          <Stack direction="row" spacing={0.75} alignItems="baseline" sx={{ mt: 1.5 }}>
            <Typography variant="h4" fontWeight={700} sx={{ lineHeight: 1.1, direction: 'ltr', unicodeBidi: 'isolate' }}>
              {value ?? <Skeleton width={80} />}
            </Typography>
            {unit && value !== undefined && <Typography variant="body2" color="text.secondary">{unit}</Typography>}
          </Stack>
          {sub && <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>{sub}</Typography>}
        </CardContent>
      </Card>
    </Grid>
  )
}

const sevColor = (s: AlertT['severity']) => (s === 'critical' ? 'error' : s === 'warning' ? 'warning' : 'info')

function AlertsCard({ alerts }: { alerts?: AlertT[] }) {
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
      <CardContent sx={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
        <Typography variant="subtitle1" fontWeight={600}>{t('dash.recentAlerts')}</Typography>
        <Box sx={{ flexGrow: 1, maxHeight: 420, overflowY: 'auto' }}>
          {!alerts ? <Skeleton height={120} /> : alerts.length === 0 ? (
            <Stack direction="row" spacing={1} alignItems="center" sx={{ mt: 2 }} color="success.main"><DoneIcon /><Typography>{t('dash.allGood')}</Typography></Stack>
          ) : (
            <List dense>
              {alerts.map(a => (
                <ListItem key={a.key} disableGutters divider secondaryAction={!a.acknowledgedBy && (
                  <Tooltip title={t('dash.ack')}><IconButton size="small" onClick={() => ack.mutate(a.key)} aria-label={t('dash.ack')}><DoneIcon fontSize="small" /></IconButton></Tooltip>
                )}>
                  <Chip size="small" color={sevColor(a.severity)} label={t(`dash.sev.${a.severity}`)} sx={{ mr: 1.5, minWidth: 64, flexShrink: 0 }} />
                  <ListItemText primary={a.title}
                    secondary={`${fmtDate(a.lastSeenUtc, i18n.language)}${a.count > 1 ? ` · ×${a.count}` : ''}${a.acknowledgedBy ? ` · ✓ ${a.acknowledgedBy}` : ''}`} />
                </ListItem>
              ))}
            </List>
          )}
        </Box>
        <Box sx={{ mt: 1 }}><Button component={RouterLink} to="/security" size="small">{t('dash.openSecurity')}</Button></Box>
      </CardContent>
    </Card>
  )
}
