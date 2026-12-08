import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Badge, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, IconButton, LinearProgress, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow,
  Tabs, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import CheckIcon from '@mui/icons-material/Check'
import CloseIcon from '@mui/icons-material/Close'
import {
  api, type AdGroup, type SiteRequest, type WebFilterInfo, type WebGroupRule, type WebMode, type WebInsightsReport, type WouldBlockReport,
} from '../api'
import { CopyField, QueryError, fmtDate, useNotify } from '../components/common'

const durations = [{ k: '0', h: 0 }, { k: '2h', h: 2 }, { k: '1d', h: 24 }, { k: '7d', h: 168 }, { k: '30d', h: 720 }]

function useWebFilter() {
  return useQuery({ queryKey: ['webfilter'], queryFn: () => api.get<WebFilterInfo>('/api/webfilter') })
}

export function WebPolicy() {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const info = useWebFilter()
  if (info.isError) return <QueryError error={info.error} />
  if (!info.data) return <LinearProgress />
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.webpolicy')}</Typography>
      <ModeCard info={info.data} />
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab label={t('wp.tab.all')} />
        <Tab label={t('wp.tab.groups')} />
        <Tab label={t('wp.tab.users')} />
        <Tab label={<Badge color="warning" badgeContent={info.data.pending}>{t('wp.tab.requests')}&nbsp;&nbsp;</Badge>} />
        <Tab label={t('wp.tab.wouldBlock')} />
      </Tabs>
      {tab === 0 && <AllowAll info={info.data} />}
      {tab === 1 && <Groups info={info.data} />}
      {tab === 2 && <UsersTab info={info.data} />}
      {tab === 3 && <Requests info={info.data} />}
      {tab === 4 && <WouldBlock />}
    </Stack>
  )
}

function ModeCard({ info }: { info: WebFilterInfo }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const mode = useMutation({
    mutationFn: (m: WebMode) => api.put('/api/webfilter/mode', { mode: m }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['webfilter'] }), onError: e => notify(e.message, 'error'),
  })
  const m = info.settings.mode
  // The name employees can reach: how the admin opened the dashboard, unless that is localhost; then the server's own name.
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname)
  const serverName = info.serverHosts.find(h => h.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(h)) ?? info.serverHosts.find(h => !/^\d/.test(h)) ?? window.location.hostname
  const requestUrl = `https://${local ? serverName : window.location.hostname}${window.location.port ? ':' + window.location.port : ''}/request`
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
        <Typography fontWeight={600}>{t('wp.mode')}</Typography>
        <ToggleButtonGroup exclusive size="small" value={m} onChange={(_, v) => v && v !== m && mode.mutate(v)} disabled={mode.isPending} sx={{ flexWrap: 'wrap' }}>
          <ToggleButton value="off">{t('wp.modes.off')}</ToggleButton>
          <ToggleButton value="audit">{t('wp.modes.audit')}</ToggleButton>
          <ToggleButton value="enforce" color="error">{t('wp.modes.enforce')}</ToggleButton>
        </ToggleButtonGroup>
      </Stack>
      <Alert severity={m === 'enforce' ? 'warning' : 'info'}>{t(`wp.modeHelp.${m}`)}</Alert>
      {m !== 'off' && <Alert severity="warning">{t('wp.adminWarning')}</Alert>}
      <Box>
        <Typography variant="body2" fontWeight={600}>{t('wp.requestPage')}</Typography>
        <CopyField value={requestUrl} />
        <Typography variant="caption" color="text.secondary">{t('wp.requestPageHelp', { hosts: info.serverHosts.join(', ') })}</Typography>
      </Box>
    </Stack></CardContent></Card>
  )
}

function DomainEditor({ value, onChange, label }: { value: string[]; onChange: (v: string[]) => void; label?: string }) {
  return (
    <Autocomplete multiple freeSolo size="small" options={[] as string[]} value={value} onChange={(_, v) => onChange(v.map(x => x.trim().toLowerCase()).filter(Boolean))}
      renderInput={p => <TextField {...p} label={label} placeholder="company.com" slotProps={{ htmlInput: { ...p.inputProps, dir: 'ltr' } }} />} />
  )
}

function AllowAll({ info }: { info: WebFilterInfo }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [list, setList] = useState<string[] | null>(null)
  const v = list ?? info.settings.allowAll
  const save = useMutation({
    mutationFn: () => api.put('/api/webfilter/all', { domains: v }),
    onSuccess: () => { setList(null); void qc.invalidateQueries({ queryKey: ['webfilter'] }); notify(t('settings.saved')) }, onError: e => notify(e.message, 'error'),
  })
  const importSuggested = useMutation({
    mutationFn: async () => {
      const r = await api.get<WebInsightsReport>(`/api/insights/web?from=${new Date(Date.now() - 7 * 86_400_000).toISOString()}`)
      return api.post<{ added: number }>('/api/webfilter/all/add', { domains: r.suggestedAllowlist })
    },
    onSuccess: r => { setList(null); void qc.invalidateQueries({ queryKey: ['webfilter'] }); notify(t('wp.imported', { count: r.added })) },
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Card><CardContent><Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">{t('wp.allHelp')}</Typography>
      <DomainEditor value={v} onChange={setList} label={t('wp.allowedSites')} />
      <Stack direction="row" spacing={1}>
        <Button variant="contained" disabled={!list || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
        <Button variant="outlined" disabled={importSuggested.isPending} onClick={() => importSuggested.mutate()}>{t('wp.importSuggested')}</Button>
      </Stack>
    </Stack></CardContent></Card>
  )
}

function Groups({ info }: { info: WebFilterInfo }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const [rules, setRules] = useState<WebGroupRule[] | null>(null)
  const v = rules ?? info.settings.groups
  const save = useMutation({
    mutationFn: () => api.put('/api/webfilter/groups', v),
    onSuccess: () => { setRules(null); void qc.invalidateQueries({ queryKey: ['webfilter'] }); notify(t('settings.saved')) }, onError: e => notify(e.message, 'error'),
  })
  const available = (groups.data ?? []).filter(g => !v.some(r => r.groupDn === g.distinguishedName))
  return (
    <Card><CardContent><Stack spacing={2}>
      <Typography variant="body2" color="text.secondary">{t('wp.groupsHelp')}</Typography>
      {groups.isError && <QueryError error={groups.error} />}
      {v.map((r, i) => (
        <Box key={r.groupDn} sx={{ border: 1, borderColor: 'divider', borderRadius: 2, p: 1.5 }}>
          <Stack direction="row" alignItems="center" spacing={1}>
            <Typography fontWeight={600} sx={{ flexGrow: 1 }}>{r.groupName}</Typography>
            <FormControlLabel control={<Checkbox checked={r.unrestricted} onChange={e => setRules(v.map((x, j) => j === i ? { ...x, unrestricted: e.target.checked } : x))} />}
              label={t('wp.unrestrictedGroup')} />
            <IconButton color="error" onClick={() => setRules(v.filter((_, j) => j !== i))}><DeleteIcon /></IconButton>
          </Stack>
          {!r.unrestricted && <DomainEditor value={r.domains} onChange={d => setRules(v.map((x, j) => j === i ? { ...x, domains: d } : x))} label={t('wp.allowedSites')} />}
        </Box>
      ))}
      <Autocomplete size="small" options={available} getOptionLabel={g => g.name} value={null}
        onChange={(_, g) => g && setRules([...v, { groupDn: g.distinguishedName, groupName: g.name, unrestricted: false, domains: [] }])}
        renderInput={p => <TextField {...p} label={t('wp.addGroup')} />} />
      <Box><Button variant="contained" disabled={!rules || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>
    </Stack></CardContent></Card>
  )
}

function UsersTab({ info }: { info: WebFilterInfo }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [user, setUser] = useState('')
  const [domains, setDomains] = useState<string[]>([])
  const [hours, setHours] = useState('0')
  const [exUser, setExUser] = useState('')
  const [exHours, setExHours] = useState('2h')
  const [exReason, setExReason] = useState('')
  const refresh = () => void qc.invalidateQueries({ queryKey: ['webfilter'] })
  const add = useMutation({
    mutationFn: () => api.post('/api/webfilter/users', { user, domains, hours: durations.find(d => d.k === hours)?.h || null }),
    onSuccess: () => { setDomains([]); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({ mutationFn: (x: { user: string; domain: string }) => api.del(`/api/webfilter/users?user=${encodeURIComponent(x.user)}&domain=${encodeURIComponent(x.domain)}`), onSuccess: refresh })
  const addEx = useMutation({
    mutationFn: () => api.post('/api/webfilter/exceptions', { user: exUser, hours: durations.find(d => d.k === exHours)?.h ?? 2, reason: exReason }),
    onSuccess: () => { setExUser(''); setExReason(''); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const removeEx = useMutation({ mutationFn: (u: string) => api.del(`/api/webfilter/exceptions?user=${encodeURIComponent(u)}`), onSuccess: refresh })
  const s = info.settings
  return (
    <Stack spacing={2}>
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('wp.userSites')}</Typography>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1}>
          <TextField size="small" label={t('act.user')} value={user} onChange={e => setUser(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <Box sx={{ flexGrow: 1 }}><DomainEditor value={domains} onChange={setDomains} label={t('wp.allowedSites')} /></Box>
          <TextField select size="small" label={t('wp.duration')} value={hours} onChange={e => setHours(e.target.value)} sx={{ minWidth: 140 }}>
            {durations.map(d => <MenuItem key={d.k} value={d.k}>{t(`wp.dur.${d.k}`)}</MenuItem>)}
          </TextField>
          <Button variant="contained" disabled={!user.trim() || domains.length === 0 || add.isPending} onClick={() => add.mutate()}>{t('common.add')}</Button>
        </Stack>
        <Table size="small">
          <TableBody>
            {s.users.map(r => (
              <TableRow key={`${r.user}|${r.domain}`}>
                <TableCell dir="ltr">{r.user}</TableCell><TableCell dir="ltr"><b>{r.domain}</b></TableCell>
                <TableCell>{r.expiresUtc ? `${t('wp.until')} ${fmtDate(r.expiresUtc, i18n.language)}` : t('wp.dur.0')}</TableCell>
                <TableCell dir="ltr"><Typography variant="caption">{r.addedBy}</Typography></TableCell>
                <TableCell align="right"><IconButton size="small" color="error" onClick={() => remove.mutate(r)}><DeleteIcon fontSize="small" /></IconButton></TableCell>
              </TableRow>
            ))}
            {s.users.length === 0 && <TableRow><TableCell align="center">—</TableCell></TableRow>}
          </TableBody>
        </Table>
      </Stack></CardContent></Card>

      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('wp.exceptions')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('wp.exceptionsHelp')}</Typography>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1}>
          <TextField size="small" label={t('act.user')} value={exUser} onChange={e => setExUser(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField select size="small" label={t('wp.duration')} value={exHours} onChange={e => setExHours(e.target.value)} sx={{ minWidth: 140 }}>
            {durations.filter(d => d.h > 0).map(d => <MenuItem key={d.k} value={d.k}>{t(`wp.dur.${d.k}`)}</MenuItem>)}
          </TextField>
          <TextField size="small" label={t('wp.reason')} value={exReason} onChange={e => setExReason(e.target.value)} sx={{ flexGrow: 1 }} />
          <Button variant="contained" color="warning" disabled={!exUser.trim() || !exReason.trim() || addEx.isPending} onClick={() => addEx.mutate()}>{t('wp.openInternet')}</Button>
        </Stack>
        {s.exceptions.map(x => (
          <Stack key={x.user} direction="row" spacing={1} alignItems="center">
            <Chip color="warning" label={x.user} />
            <Typography variant="body2">{t('wp.until')} {fmtDate(x.expiresUtc, i18n.language)} · {x.reason} · <span dir="ltr">{x.by}</span></Typography>
            <Button size="small" onClick={() => removeEx.mutate(x.user)}>{t('wp.endNow')}</Button>
          </Stack>
        ))}
      </Stack></CardContent></Card>
    </Stack>
  )
}

function Requests({ info }: { info: WebFilterInfo }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const [status, setStatus] = useState('pending')
  const reqs = useQuery({ queryKey: ['webreq', status], queryFn: () => api.get<SiteRequest[]>(`/api/webfilter/requests${status ? `?status=${status}` : ''}`), refetchInterval: 20_000 })
  const [decide, setDecide] = useState<{ r: SiteRequest; approve: boolean } | null>(null)
  const color = (s: string) => (s === 'approved' ? 'success' : s === 'denied' ? 'error' : 'warning')
  return (
    <Card>
      <CardContent sx={{ pb: 0 }}>
        <TextField select size="small" value={status} onChange={e => setStatus(e.target.value)} sx={{ minWidth: 180 }}>
          <MenuItem value="pending">{t('wp.st.pending')}</MenuItem><MenuItem value="approved">{t('wp.st.approved')}</MenuItem>
          <MenuItem value="denied">{t('wp.st.denied')}</MenuItem><MenuItem value="">{t('act.allKinds')}</MenuItem>
        </TextField>
      </CardContent>
      {reqs.isError && <Box sx={{ p: 2 }}><QueryError error={reqs.error} /></Box>}
      <TableContainer>
        <Table size="small">
          <TableHead><TableRow>
            <TableCell>{t('act.time')}</TableCell><TableCell>{t('act.user')}</TableCell><TableCell>{t('ins.site')}</TableCell>
            <TableCell>{t('wp.reason')}</TableCell><TableCell>{t('join.status')}</TableCell><TableCell />
          </TableRow></TableHead>
          <TableBody>
            {(reqs.data ?? []).map(r => (
              <TableRow key={r.id} hover>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(r.createdUtc, i18n.language)}</TableCell>
                <TableCell dir="ltr">{r.user}</TableCell>
                <TableCell dir="ltr"><b>{r.domain}</b><Typography variant="caption" color="text.secondary" display="block">{r.url}</Typography></TableCell>
                <TableCell>{r.reason}</TableCell>
                <TableCell><Chip size="small" color={color(r.status)} label={t(`wp.st.${r.status}`)} />
                  {r.scope && <Typography variant="caption" display="block">{t(`wp.scope.${r.scope}`)}{r.groupName ? `: ${r.groupName}` : ''}</Typography>}</TableCell>
                <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                  {r.status === 'pending' && <>
                    <Tooltip title={t('wp.approve')}><IconButton color="success" onClick={() => setDecide({ r, approve: true })}><CheckIcon /></IconButton></Tooltip>
                    <Tooltip title={t('wp.deny')}><IconButton color="error" onClick={() => setDecide({ r, approve: false })}><CloseIcon /></IconButton></Tooltip>
                  </>}
                </TableCell>
              </TableRow>
            ))}
            {reqs.data?.length === 0 && <TableRow><TableCell colSpan={6} align="center">{t('wp.noRequests')}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </TableContainer>
      {decide && <DecideDialog r={decide.r} approve={decide.approve} groups={info.settings.groups} onClose={() => setDecide(null)}
        onDone={() => { setDecide(null); void qc.invalidateQueries({ queryKey: ['webreq'] }); void qc.invalidateQueries({ queryKey: ['webfilter'] }) }} />}
    </Card>
  )
}

function DecideDialog({ r, approve, groups, onClose, onDone }: { r: SiteRequest; approve: boolean; groups: WebGroupRule[]; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [scope, setScope] = useState('user')
  const [groupDn, setGroupDn] = useState(groups[0]?.groupDn ?? '')
  const [hours, setHours] = useState('0')
  const [note, setNote] = useState('')
  const go = useMutation({
    mutationFn: () => api.post(`/api/webfilter/requests/${r.id}/decide`, {
      approve, scope, groupDn: scope === 'group' ? groupDn : null, hours: scope === 'user' ? durations.find(d => d.k === hours)?.h || null : null, note,
    }),
    onSuccess: onDone, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{approve ? t('wp.approve') : t('wp.deny')}: <span dir="ltr">{r.domain}</span></DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Typography variant="body2"><b dir="ltr">{r.user}</b>: {r.reason}</Typography>
          {approve && <>
            <TextField select label={t('wp.scopeLabel')} value={scope} onChange={e => setScope(e.target.value)}>
              <MenuItem value="user">{t('wp.scope.user')}</MenuItem>
              <MenuItem value="group" disabled={groups.length === 0}>{t('wp.scope.group')}</MenuItem>
              <MenuItem value="all">{t('wp.scope.all')}</MenuItem>
            </TextField>
            {scope === 'group' && <TextField select label={t('wp.tab.groups')} value={groupDn} onChange={e => setGroupDn(e.target.value)}>
              {groups.map(g => <MenuItem key={g.groupDn} value={g.groupDn}>{g.groupName}</MenuItem>)}
            </TextField>}
            {scope === 'user' && <TextField select label={t('wp.duration')} value={hours} onChange={e => setHours(e.target.value)}>
              {durations.map(d => <MenuItem key={d.k} value={d.k}>{t(`wp.dur.${d.k}`)}</MenuItem>)}
            </TextField>}
          </>}
          <TextField label={t('wp.note')} value={note} onChange={e => setNote(e.target.value)} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" color={approve ? 'success' : 'error'} disabled={go.isPending} onClick={() => go.mutate()}>{approve ? t('wp.approve') : t('wp.deny')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function WouldBlock() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [days, setDays] = useState(7)
  const q = useQuery({ queryKey: ['wouldblock', days], queryFn: () => api.get<WouldBlockReport>(`/api/webfilter/would-block?days=${days}`) })
  const allow = useMutation({
    mutationFn: (domain: string) => api.post('/api/webfilter/all/add', { domains: [domain] }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['wouldblock'] }); void qc.invalidateQueries({ queryKey: ['webfilter'] }) }, onError: e => notify(e.message, 'error'),
  })
  const r = q.data
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('wp.wouldBlockHelp')}</Alert>
      <TextField select size="small" label={t('ins.period')} value={days} onChange={e => setDays(Number(e.target.value))} sx={{ width: 200 }}>
        {[1, 7, 14, 30].map(d => <MenuItem key={d} value={d}>{t('wp.lastDays', { days: d })}</MenuItem>)}
      </TextField>
      {q.isError && <QueryError error={q.error} />}
      {q.isFetching && <LinearProgress />}
      {r && <>
        <Typography>{t('wp.wouldBlockSummary', { blocked: r.blockedVisits, total: r.totalVisits, pct: r.totalVisits ? Math.round(100 * r.blockedVisits / r.totalVisits) : 0 })}</Typography>
        <Card>
          <TableContainer>
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>{t('ins.site')}</TableCell><TableCell>{t('ins.users')}</TableCell><TableCell>{t('ins.visits')}</TableCell><TableCell>{t('act.user')}</TableCell><TableCell />
              </TableRow></TableHead>
              <TableBody>
                {r.sites.map(s => (
                  <TableRow key={s.domain} hover>
                    <TableCell dir="ltr"><b>{s.domain}</b></TableCell><TableCell>{s.users}</TableCell><TableCell>{s.visits}</TableCell>
                    <TableCell dir="ltr"><Typography variant="caption">{s.userNames.join(', ')}</Typography></TableCell>
                    <TableCell align="right"><Button size="small" disabled={allow.isPending} onClick={() => allow.mutate(s.domain)}>{t('wp.allowForAll')}</Button></TableCell>
                  </TableRow>
                ))}
                {r.sites.length === 0 && <TableRow><TableCell colSpan={5} align="center">{t('wp.nothingBlocked')}</TableCell></TableRow>}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      </>}
    </Stack>
  )
}
