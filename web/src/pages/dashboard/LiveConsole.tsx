import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link as RouterLink } from 'react-router-dom'
import {
  Box, Button, Card, CardContent, Chip, IconButton, MenuItem, Stack, TextField, Tooltip, Typography, useTheme,
} from '@mui/material'
import { alpha } from '@mui/material/styles'
import SecurityIcon from '@mui/icons-material/GppMaybe'
import PersonIcon from '@mui/icons-material/Person'
import ComputerIcon from '@mui/icons-material/Computer'
import AdminIcon from '@mui/icons-material/ManageAccounts'
import AutoIcon from '@mui/icons-material/SmartToy'
import PauseIcon from '@mui/icons-material/Pause'
import PlayIcon from '@mui/icons-material/PlayArrow'
import FullscreenIcon from '@mui/icons-material/Fullscreen'
import FullscreenExitIcon from '@mui/icons-material/FullscreenExit'
import OpenIcon from '@mui/icons-material/OpenInNew'
import { api, type LiveBranch, type LiveEvent } from '../../api'
import { can } from '../../perm'
import { ConfirmDialog, useNotify } from '../../components/common'

const MAX = 500
const KINDS = ['security', 'account', 'device', 'admin', 'system'] as const
const SEVS = ['critical', 'warning', 'info'] as const
type Tone = 'error' | 'warning' | 'info' | 'success'
const toneOf = (s: string): Tone => s === 'critical' ? 'error' : s === 'warning' ? 'warning' : 'info'
const KIND_ICON: Record<string, typeof SecurityIcon> = { security: SecurityIcon, account: PersonIcon, device: ComputerIcon, admin: AdminIcon, system: AutoIcon }
const ltr = { direction: 'ltr', unicodeBidi: 'isolate' } as const

type Action = { kind: 'scan' | 'remove' | 'isolate' | 'block'; e: LiveEvent }

const keyOf = (e: LiveEvent) => `${e.epoch}:${e.seq}`

/**
 * Keeps the stream open while the tab is visible (a hidden tab gives its connection back: browsers allow only a few per
 * server), resumes from the last event after a drop, and starts again after an error the browser does not retry itself.
 */
function useLiveStream(paused: boolean) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [held, setHeld] = useState<LiveEvent[]>([])
  const [connected, setConnected] = useState(false)
  const pausedRef = useRef(paused)
  useEffect(() => { pausedRef.current = paused }, [paused])
  useEffect(() => {
    let src: EventSource | null = null
    let retry: number | undefined
    let lastId: string | null = null
    const add = (e: LiveEvent) => (list: LiveEvent[]) => list.some(x => keyOf(x) === keyOf(e)) ? list : [e, ...list].slice(0, MAX)
    const open = () => {
      if (src || document.hidden) return
      src = new EventSource(lastId ? `/api/live/events?after=${encodeURIComponent(lastId)}` : '/api/live/events')
      src.onopen = () => setConnected(true)
      src.onerror = () => {
        setConnected(false)
        if (src?.readyState === EventSource.CLOSED) {
          src = null
          window.clearTimeout(retry)
          retry = window.setTimeout(open, 5000)
        }
      }
      src.onmessage = m => {
        lastId = m.lastEventId || lastId
        const e = JSON.parse(m.data as string) as LiveEvent
        if (pausedRef.current) setHeld(add(e))
        else setEvents(add(e))
      }
    }
    const close = () => { src?.close(); src = null; setConnected(false) }
    const onVisibility = () => document.hidden ? close() : open()
    open()
    document.addEventListener('visibilitychange', onVisibility)
    return () => { document.removeEventListener('visibilitychange', onVisibility); window.clearTimeout(retry); close() }
  }, [])
  // Resuming shows what came in while paused, on top (newest first).
  useEffect(() => {
    if (!paused && held.length) {
      setEvents(list => [...held, ...list.filter(x => !held.some(h => keyOf(h) === keyOf(x)))].slice(0, MAX))
      setHeld([])
    }
  }, [paused, held])
  return { events, held: held.length, connected }
}

export function LiveConsole({ roles }: { roles: string[] }) {
  const { t, i18n } = useTranslation()
  const theme = useTheme()
  const notify = useNotify()
  const box = useRef<HTMLDivElement>(null)
  const [paused, setPaused] = useState(false)
  const [full, setFull] = useState(false)
  const [branch, setBranch] = useState('')
  const [kind, setKind] = useState('')
  const [sev, setSev] = useState('')
  const [ask, setAsk] = useState<Action | null>(null)
  const { events, held, connected } = useLiveStream(paused)
  const branches = useQuery({ queryKey: ['live-branches'], queryFn: () => api.get<LiveBranch[]>('/api/live/branches'), refetchInterval: 30_000 })
  const manageDevices = can(roles, 'manageDirectory')
  const manageSecurity = can(roles, 'manageSecurity')

  // Full screen lays the console over the whole page (menus, dialogs and messages still open above it), and asks the
  // browser for real full screen when it allows it. Esc or the button leaves.
  useEffect(() => {
    if (!full) return
    const onChange = () => { if (!document.fullscreenElement) setFull(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !document.fullscreenElement) setFull(false) }
    document.addEventListener('fullscreenchange', onChange)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('fullscreenchange', onChange); document.removeEventListener('keydown', onKey) }
  }, [full])
  const toggleFull = () => {
    if (full) {
      setFull(false)
      if (document.fullscreenElement) void document.exitFullscreen()
    } else {
      setFull(true)
      void document.documentElement.requestFullscreen?.().catch(() => undefined)
    }
  }

  const shown = useMemo(() => events.filter(e =>
    (!branch || e.branch === branch) && (!kind || e.kind === kind) && (!sev || e.severity === sev)), [events, branch, kind, sev])
  const lastIn = (name: string) => events.find(e => e.branch === name)

  const run = useMutation({
    mutationFn: (a: Action) =>
      a.kind === 'block' ? api.post('/api/security/firewall/block', { ip: a.e.ip, reason: a.e.title, hours: null })
        : a.kind === 'isolate' ? api.post(`/api/agents/${a.e.agentId}/isolate`)
          : api.post(`/api/agents/${a.e.agentId}/commands`, { type: a.kind === 'remove' ? 'defender-remove-threats' : 'defender-full-scan', argument: null }),
    onSuccess: () => { setAsk(null); notify(t('live.done')) },
    onError: e => { setAsk(null); notify(e.message, 'error') },
  })

  const time = (at: string) => new Date(at).toLocaleTimeString(i18n.language, { hour: '2-digit', minute: '2-digit', second: '2-digit' })

  return (
    <Box ref={box} sx={full ? { position: 'fixed', inset: 0, zIndex: theme.zIndex.appBar + 1, bgcolor: 'background.default', p: 3, overflow: 'auto' } : undefined}>
      <Card>
        <CardContent>
          <Stack direction={{ xs: 'column', md: 'row' }} justifyContent="space-between" alignItems={{ xs: 'flex-start', md: 'center' }} spacing={1} sx={{ mb: 1.5 }}>
            <Stack direction="row" spacing={1} alignItems="center">
              <Typography variant="subtitle1" fontWeight={600}>{t('live.title')}</Typography>
              <Chip size="small" color={connected ? 'success' : 'warning'} variant="outlined"
                label={connected ? t('live.connected') : t('live.reconnecting')}
                icon={<Box component="span" sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: connected ? 'success.main' : 'warning.main', ml: 1 }} />} />
            </Stack>
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <TextField select size="small" label={t('live.branch')} value={branch} onChange={e => setBranch(e.target.value)} sx={{ minWidth: 130 }}>
                <MenuItem value="">{t('live.all')}</MenuItem>
                {(branches.data ?? []).map(b => <MenuItem key={b.branchId} value={b.name}>{b.name}</MenuItem>)}
              </TextField>
              <TextField select size="small" label={t('live.kind')} value={kind} onChange={e => setKind(e.target.value)} sx={{ minWidth: 130 }}>
                <MenuItem value="">{t('live.all')}</MenuItem>
                {KINDS.map(k => <MenuItem key={k} value={k}>{t(`live.kinds.${k}`)}</MenuItem>)}
              </TextField>
              <TextField select size="small" label={t('live.severity')} value={sev} onChange={e => setSev(e.target.value)} sx={{ minWidth: 120 }}>
                <MenuItem value="">{t('live.all')}</MenuItem>
                {SEVS.map(s => <MenuItem key={s} value={s}>{t(`dash.sev.${s}`)}</MenuItem>)}
              </TextField>
              <Tooltip title={paused ? t('live.resume') : t('live.pause')}>
                <IconButton onClick={() => setPaused(p => !p)} aria-label={paused ? t('live.resume') : t('live.pause')}>{paused ? <PlayIcon /> : <PauseIcon />}</IconButton>
              </Tooltip>
              <Tooltip title={full ? t('live.exitFull') : t('live.full')}>
                <IconButton onClick={toggleFull} aria-label={full ? t('live.exitFull') : t('live.full')}>{full ? <FullscreenExitIcon /> : <FullscreenIcon />}</IconButton>
              </Tooltip>
            </Stack>
          </Stack>

          {(branches.data?.length ?? 0) > 0 && (
            <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap" sx={{ mb: 1.5 }}>
              {branches.data!.map(b => {
                const tone: Tone = b.devices === 0 ? 'info' : b.online === 0 ? 'error' : b.online < b.devices ? 'warning' : 'success'
                const ev = lastIn(b.name)
                return (
                  <Tooltip key={b.branchId} title={ev ? `${time(ev.at)} · ${ev.title}` : t('live.noEvents')}>
                    <Chip clickable onClick={() => setBranch(x => x === b.name ? '' : b.name)} color={tone} variant={branch === b.name ? 'filled' : 'outlined'}
                      label={<span>{b.name} · <Box component="span" sx={ltr}>{b.online}/{b.devices}</Box>{ev ? ` · ${time(ev.at)}` : ''}</span>} />
                  </Tooltip>
                )
              })}
            </Stack>
          )}

          {paused && held > 0 && (
            <Button size="small" onClick={() => setPaused(false)} sx={{ mb: 1 }}>{t('live.newWhilePaused', { n: held })}</Button>
          )}

          <Box sx={{ maxHeight: full ? 'calc(100vh - 220px)' : 480, overflowY: 'auto' }}>
            {shown.length === 0 && (
              <Typography variant="body2" color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>
                {events.length ? t('live.noneMatch') : t('live.waiting')}
              </Typography>
            )}
            {shown.map(e => {
              const Icon = KIND_ICON[e.kind] ?? SecurityIcon
              const tone = toneOf(e.severity)
              const danger = e.severity !== 'info'
              return (
                <Box key={keyOf(e)} sx={{
                  display: 'flex', gap: 1.5, alignItems: 'flex-start', py: 1, px: 1, borderBottom: `1px solid ${theme.palette.divider}`,
                  borderInlineStart: `3px solid ${theme.palette[tone].main}`, bgcolor: e.severity === 'critical' ? alpha(theme.palette.error.main, 0.06) : undefined,
                }}>
                  <Typography variant="caption" color="text.secondary" sx={{ ...ltr, minWidth: 64, pt: 0.3, fontVariantNumeric: 'tabular-nums' }}>{time(e.at)}</Typography>
                  <Tooltip title={t(`live.kinds.${e.kind}`)}><Icon fontSize="small" color={tone} sx={{ mt: 0.2 }} /></Tooltip>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography variant="body2" sx={{ wordBreak: 'break-word' }}><bdi>{e.title}</bdi></Typography>
                    {e.detail && <Typography variant="caption" color="text.secondary" component="div" sx={{ wordBreak: 'break-word' }}><bdi>{e.detail}</bdi></Typography>}
                    <Stack direction="row" spacing={0.5} useFlexGap flexWrap="wrap" sx={{ mt: 0.5 }}>
                      {e.branch && <Chip size="small" label={e.branch} />}
                      {e.device && <Chip size="small" variant="outlined" icon={<ComputerIcon />} label={<Box component="span" sx={ltr}>{e.device}</Box>} />}
                      {e.user && <Chip size="small" variant="outlined" icon={<PersonIcon />} label={<Box component="span" sx={ltr}>{e.user}</Box>} />}
                      {e.ip && <Chip size="small" variant="outlined" label={<Box component="span" sx={ltr}>{e.ip}</Box>} />}
                      {danger && e.kind === 'security' && e.agentId && manageDevices && (<>
                        <Button size="small" onClick={() => setAsk({ kind: 'scan', e })}>{t('live.scan')}</Button>
                        <Button size="small" onClick={() => setAsk({ kind: 'remove', e })}>{t('live.remove')}</Button>
                        <Button size="small" color="error" onClick={() => setAsk({ kind: 'isolate', e })}>{t('live.isolate')}</Button>
                      </>)}
                      {danger && e.ip && manageSecurity && (
                        <Button size="small" color="error" onClick={() => setAsk({ kind: 'block', e })}>{t('live.block')}</Button>
                      )}
                    </Stack>
                  </Box>
                  {e.link && (
                    <Tooltip title={t('live.open')}>
                      <IconButton size="small" component={RouterLink} to={e.link} aria-label={t('live.open')}><OpenIcon fontSize="small" /></IconButton>
                    </Tooltip>
                  )}
                </Box>
              )
            })}
          </Box>
        </CardContent>
      </Card>
      <ConfirmDialog open={!!ask} danger={ask?.kind === 'isolate' || ask?.kind === 'block'} busy={run.isPending}
        title={ask ? t(`live.confirm.${ask.kind}`) : ''}
        text={ask ? <span><bdi>{ask.e.title}</bdi><br /><Box component="span" sx={ltr}>{ask.kind === 'block' ? ask.e.ip : ask.e.device ?? ''}</Box></span> : ''}
        onConfirm={() => ask && run.mutate(ask)} onClose={() => setAsk(null)} />
    </Box>
  )
}
