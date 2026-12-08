import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  IconButton, LinearProgress, MenuItem, Stack, Switch, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField,
  Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import EditIcon from '@mui/icons-material/Edit'
import {
  api, ouPath, type AdGroup, type AdUser, type EnrollStart, type LifecycleInfo, type LifecycleRecord, type LifecycleSettings, type Me,
  type OnboardResult, type ResetOverview, type RoleTemplate,
} from '../api'
import { can } from '../perm'
import { ConfirmDialog, CopyField, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

const useLifecycle = () => useQuery({ queryKey: ['lifecycle'], queryFn: () => api.get<LifecycleInfo>('/api/lifecycle') })
const useUsers = () => useQuery({ queryKey: ['users'], queryFn: () => api.get<AdUser[]>('/api/directory/users') })
const groupName = (dn: string) => dn.match(/^CN=([^,]+)/i)?.[1] ?? dn

export function Lifecycle({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const info = useLifecycle()
  const dir = can(me.roles, 'manageDirectory')
  if (info.isError && dir) return <QueryError error={info.error} />
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.lifecycle')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab label={t('lc.tab.join')} disabled={!dir} />
        <Tab label={t('lc.tab.leave')} disabled={!dir} />
        <Tab label={t('lc.tab.profiles')} disabled={!dir} />
        <Tab label={t('lc.tab.reset')} />
        <Tab label={t('lc.tab.history')} disabled={!dir} />
      </Tabs>
      {dir && !info.data && tab !== 3 && <LinearProgress />}
      {tab === 0 && dir && info.data && <Join info={info.data} />}
      {tab === 1 && dir && info.data && <Leave info={info.data} />}
      {tab === 2 && dir && info.data && <Profiles info={info.data} />}
      {tab === 3 && <ResetTab canToggle={dir} />}
      {tab === 4 && dir && info.data && <History list={info.data.history} />}
    </Stack>
  )
}

// ---------------- joiner ----------------

function Join({ info }: { info: LifecycleInfo }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const empty = { templateId: '', givenName: '', surname: '', samAccountName: '', email: '', phone: '', title: '' }
  const [f, setF] = useState(empty)
  const [enroll, setEnroll] = useState(true)
  const [result, setResult] = useState<OnboardResult | null>(null)
  const suggested = [f.givenName, f.surname].filter(Boolean).join('.').toLowerCase().replace(/[^a-z0-9.\-_]/g, '').slice(0, 20)
  const save = useMutation({
    mutationFn: () => api.post<OnboardResult>('/api/lifecycle/onboard', {
      templateId: f.templateId || null, givenName: f.givenName, surname: f.surname || null, samAccountName: f.samAccountName || suggested,
      email: f.email || null, phone: f.phone || null, title: f.title || null, enrollReset: enroll,
    }),
    onSuccess: r => { setResult(r); setF(empty); void qc.invalidateQueries({ queryKey: ['lifecycle'] }); void qc.invalidateQueries({ queryKey: ['users'] }) },
    onError: e => notify(e.message, 'error'),
  })
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value })
  const tpl = info.templates.find(x => x.id === f.templateId)
  return (
    <Card><CardContent><Stack spacing={2}>
      <Alert severity="info">{t('lc.join.help')}</Alert>
      {info.templates.length === 0 && <Alert severity="warning">{t('lc.join.noProfiles')}</Alert>}
      <TextField select label={t('lc.profile')} value={f.templateId} onChange={set('templateId')}>
        <MenuItem value="">{t('lc.noProfile')}</MenuItem>
        {info.templates.map(x => <MenuItem key={x.id} value={x.id}>{x.name}</MenuItem>)}
      </TextField>
      {tpl && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          {tpl.ouDn && <Chip size="small" variant="outlined" label={ouPath(tpl.ouDn)} />}
          {tpl.groups.map(g => <Chip key={g} size="small" label={groupName(g)} />)}
        </Stack>
      )}
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
        <TextField fullWidth required label={t('lc.givenName')} value={f.givenName} onChange={set('givenName')} />
        <TextField fullWidth label={t('lc.surname')} value={f.surname} onChange={set('surname')} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
        <TextField fullWidth label={t('lc.username')} value={f.samAccountName} onChange={set('samAccountName')} placeholder={suggested}
          slotProps={{ htmlInput: { dir: 'ltr', maxLength: 20 } }} />
        <TextField fullWidth label={t('lc.title')} value={f.title} onChange={set('title')} placeholder={tpl?.title} />
      </Stack>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
        <TextField fullWidth label={t('lc.email')} value={f.email} onChange={set('email')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <TextField fullWidth label={t('lc.phone')} value={f.phone} onChange={set('phone')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
      </Stack>
      <FormControlLabel control={<Checkbox checked={enroll} onChange={e => setEnroll(e.target.checked)} />} label={t('lc.join.enroll')} />
      <Box><Button variant="contained" disabled={!f.givenName || !(f.samAccountName || suggested) || save.isPending} onClick={() => save.mutate()}>{t('lc.join.create')}</Button></Box>
      <Dialog open={!!result} onClose={() => setResult(null)} fullWidth maxWidth="sm">
        <DialogTitle>{t('lc.join.done', { user: result?.samAccountName ?? '' })}</DialogTitle>
        <DialogContent><Stack spacing={1.5}>
          {result?.password && <><Alert severity="warning">{t('users.generatedHelp')}</Alert><CopyField value={result.password} /></>}
          {result && result.groups.length > 0 && <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{result.groups.map(g => <Chip key={g} size="small" label={groupName(g)} />)}</Stack>}
          {result?.reset && <EnrollQr e={result.reset} />}
          <Typography variant="body2" color="text.secondary">{t('lc.join.follows')}</Typography>
        </Stack></DialogContent>
        <DialogActions><Button variant="contained" onClick={() => setResult(null)}>{t('common.done')}</Button></DialogActions>
      </Dialog>
    </Stack></CardContent></Card>
  )
}

function EnrollQr({ e }: { e: EnrollStart }) {
  const { t } = useTranslation()
  return (
    <Stack spacing={1} alignItems="center">
      <Typography variant="body2" fontWeight={600}>{t('lc.reset.scan', { user: e.user })}</Typography>
      <Box component="img" src={e.qrPng} alt="QR" sx={{ width: 220, height: 220, bgcolor: '#fff', p: 1, borderRadius: 1 }} />
      <Typography variant="caption" color="text.secondary" dir="ltr">{e.secret}</Typography>
    </Stack>
  )
}

// ---------------- leaver ----------------

function Leave({ info }: { info: LifecycleInfo }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const users = useUsers()
  const [user, setUser] = useState<AdUser | null>(null)
  const [removeGroups, setRemoveGroups] = useState(true)
  const [archive, setArchive] = useState(!!(info.settings.redirectedRoot && info.settings.archiveRoot))
  const [ou, setOu] = useState(info.settings.disabledOuDn ?? '')
  const [note, setNote] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [result, setResult] = useState<LifecycleRecord | null>(null)
  const run = useMutation({
    mutationFn: () => api.post<LifecycleRecord>('/api/lifecycle/offboard', {
      samAccountName: user!.samAccountName, removeGroups, moveToOuDn: ou || null, archiveFolders: archive, note: note || null,
    }),
    onSuccess: r => { setResult(r); setConfirm(false); setUser(null); setNote(''); void qc.invalidateQueries({ queryKey: ['lifecycle'] }); void qc.invalidateQueries({ queryKey: ['users'] }) },
    onError: e => { setConfirm(false); notify(e.message, 'error') },
  })
  const canArchive = !!(info.settings.redirectedRoot && info.settings.archiveRoot)
  return (
    <Card><CardContent><Stack spacing={2}>
      <Alert severity="warning">{t('lc.leave.help')}</Alert>
      <Autocomplete options={(users.data ?? []).filter(u => u.enabled)} loading={users.isLoading} value={user} onChange={(_, v) => setUser(v)}
        getOptionLabel={u => `${u.displayName ?? u.name} (${u.samAccountName})`} isOptionEqualToValue={(a, b) => a.samAccountName === b.samAccountName}
        renderInput={p => <TextField {...p} label={t('lc.leave.user')} />} />
      {user && user.memberOf.length > 0 && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{user.memberOf.map(g => <Chip key={g} size="small" label={groupName(g)} />)}</Stack>
      )}
      <FormControlLabel control={<Checkbox checked={removeGroups} onChange={e => setRemoveGroups(e.target.checked)} />} label={t('lc.leave.groups')} />
      <OuSelect label={t('lc.leave.move')} value={ou} onChange={setOu} emptyLabel={t('lc.leave.noMove')} />
      <FormControlLabel disabled={!canArchive} control={<Checkbox checked={archive && canArchive} onChange={e => setArchive(e.target.checked)} />}
        label={canArchive ? t('lc.leave.archive', { path: info.settings.archiveRoot }) : t('lc.leave.archiveSetup')} />
      <TextField label={t('lc.leave.note')} value={note} onChange={e => setNote(e.target.value)} />
      <Box><Button variant="contained" color="error" disabled={!user} onClick={() => setConfirm(true)}>{t('lc.leave.run')}</Button></Box>
      <ConfirmDialog open={confirm} danger busy={run.isPending} title={t('lc.leave.run')} text={t('lc.leave.confirm', { user: user?.samAccountName ?? '' })}
        onConfirm={() => run.mutate()} onClose={() => setConfirm(false)} />
      <Dialog open={!!result} onClose={() => setResult(null)} fullWidth maxWidth="sm">
        <DialogTitle>{t('lc.leave.done', { user: result?.user ?? '' })}</DialogTitle>
        <DialogContent>{result && <Steps r={result} />}</DialogContent>
        <DialogActions><Button variant="contained" onClick={() => setResult(null)}>{t('common.done')}</Button></DialogActions>
      </Dialog>
    </Stack></CardContent></Card>
  )
}

function Steps({ r }: { r: LifecycleRecord }) {
  const { t } = useTranslation()
  return (
    <Stack spacing={0.5}>
      {r.steps.map((s, i) => (
        <Stack key={i} direction="row" spacing={1} alignItems="baseline">
          <Chip size="small" color={s.ok ? 'success' : 'error'} label={s.ok ? '✓' : '✗'} />
          <Typography variant="body2">{t(`lc.step.${s.step}`)}</Typography>
          {s.detail && <Typography variant="caption" color="text.secondary" dir="ltr" sx={{ wordBreak: 'break-all' }}>{s.detail}</Typography>}
        </Stack>
      ))}
      {r.archivePath && <Typography variant="caption">{t('lc.archiveState', { state: r.archiveState ?? '' })}: <span dir="ltr">{r.archivePath}</span></Typography>}
    </Stack>
  )
}

// ---------------- profiles + settings ----------------

function Profiles({ info }: { info: LifecycleInfo }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [edit, setEdit] = useState<RoleTemplate | 'new' | null>(null)
  const del = useMutation({
    mutationFn: (id: string) => api.del(`/api/lifecycle/templates/${id}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['lifecycle'] }), onError: e => notify(e.message, 'error'),
  })
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('lc.profiles.help')}</Alert>
      <Box><Button variant="contained" onClick={() => setEdit('new')}>{t('lc.profiles.add')}</Button></Box>
      {info.templates.map(x => (
        <Card key={x.id}><CardContent><Stack spacing={1}>
          <Stack direction="row" alignItems="center" spacing={1}>
            <Typography fontWeight={700}>{x.name}</Typography>
            {x.department && <Chip size="small" label={x.department} />}
            <Box flexGrow={1} />
            <IconButton size="small" onClick={() => setEdit(x)}><EditIcon fontSize="small" /></IconButton>
            <IconButton size="small" onClick={() => del.mutate(x.id)}><DeleteIcon fontSize="small" /></IconButton>
          </Stack>
          <Typography variant="body2" color="text.secondary">{x.ouDn ? ouPath(x.ouDn) : t('ous.defaultContainer')}</Typography>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>{x.groups.map(g => <Chip key={g} size="small" label={groupName(g)} />)}</Stack>
        </Stack></CardContent></Card>
      ))}
      <SettingsCard s={info.settings} />
      {edit && <ProfileDialog t0={edit === 'new' ? null : edit} onClose={() => setEdit(null)} />}
    </Stack>
  )
}

function ProfileDialog({ t0, onClose }: { t0: RoleTemplate | null; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const [f, setF] = useState({ name: t0?.name ?? '', ouDn: t0?.ouDn ?? '', department: t0?.department ?? '', title: t0?.title ?? '' })
  const [picked, setPicked] = useState<string[]>(t0?.groups ?? [])
  const save = useMutation({
    mutationFn: () => {
      const body = { ...f, ouDn: f.ouDn || null, groups: picked }
      return t0 ? api.put(`/api/lifecycle/templates/${t0.id}`, body) : api.post('/api/lifecycle/templates', body)
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['lifecycle'] }); onClose() }, onError: e => notify(e.message, 'error'),
  })
  const options = (groups.data ?? []).filter(g => !g.isCritical).map(g => g.distinguishedName)
  return (
    <Dialog open fullWidth maxWidth="sm" onClose={onClose}>
      <DialogTitle>{t0 ? t0.name : t('lc.profiles.add')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField label={t('lc.profiles.name')} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="Accounting" />
        <OuSelect label={t('lc.profiles.ou')} value={f.ouDn} onChange={v => setF({ ...f, ouDn: v })} />
        <Autocomplete multiple options={options} value={picked} onChange={(_, v) => setPicked(v)} getOptionLabel={groupName} loading={groups.isLoading}
          renderInput={p => <TextField {...p} label={t('lc.profiles.groups')} helperText={t('lc.profiles.groupsHelp')} />} />
        <Stack direction="row" spacing={2}>
          <TextField fullWidth label={t('lc.profiles.department')} value={f.department} onChange={e => setF({ ...f, department: e.target.value })} />
          <TextField fullWidth label={t('lc.title')} value={f.title} onChange={e => setF({ ...f, title: e.target.value })} />
        </Stack>
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.name || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function SettingsCard({ s }: { s: LifecycleSettings }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [f, setF] = useState({ redirectedRoot: s.redirectedRoot ?? '', archiveRoot: s.archiveRoot ?? '', disabledOuDn: s.disabledOuDn ?? '' })
  const save = useMutation({
    mutationFn: () => api.put('/api/lifecycle/settings', { redirectedRoot: f.redirectedRoot || null, archiveRoot: f.archiveRoot || null, disabledOuDn: f.disabledOuDn || null }),
    onSuccess: () => { notify(t('lc.settings.saved')); void qc.invalidateQueries({ queryKey: ['lifecycle'] }) }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography fontWeight={600}>{t('lc.settings.title')}</Typography>
      <TextField size="small" label={t('lc.settings.folders')} value={f.redirectedRoot} onChange={e => setF({ ...f, redirectedRoot: e.target.value })}
        placeholder="C:\Shares\UserFolders" helperText={t('lc.settings.foldersHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
      <TextField size="small" label={t('lc.settings.archive')} value={f.archiveRoot} onChange={e => setF({ ...f, archiveRoot: e.target.value })}
        placeholder="D:\Archive\Leavers" slotProps={{ htmlInput: { dir: 'ltr' } }} />
      <OuSelect size="small" label={t('lc.settings.ou')} value={f.disabledOuDn} onChange={v => setF({ ...f, disabledOuDn: v })} emptyLabel={t('lc.leave.noMove')} />
      <Box><Button variant="outlined" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button></Box>
    </Stack></CardContent></Card>
  )
}

// ---------------- self-service password reset ----------------

function ResetTab({ canToggle }: { canToggle: boolean }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['sspr'], queryFn: () => api.get<ResetOverview>('/api/sspr') })
  const users = useUsers()
  const [user, setUser] = useState<AdUser | null>(null)
  const [qr, setQr] = useState<EnrollStart | null>(null)
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.put('/api/sspr/enabled', { enabled }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['sspr'] }), onError: e => notify(e.message, 'error'),
  })
  const enroll = useMutation({
    mutationFn: (u: string) => api.post<EnrollStart>(`/api/sspr/enroll/${encodeURIComponent(u)}`),
    onSuccess: r => { setQr(r); setUser(null); void qc.invalidateQueries({ queryKey: ['sspr'] }) }, onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: (u: string) => api.del(`/api/sspr/enroll/${encodeURIComponent(u)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['sspr'] }), onError: e => notify(e.message, 'error'),
  })
  if (ov.isError) return <QueryError error={ov.error} />
  if (!ov.data) return <LinearProgress />
  const base = `${window.location.protocol}//${window.location.host}`
  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('lc.reset.help')}</Alert>
      <Card><CardContent><Stack spacing={1.5}>
        <FormControlLabel disabled={!canToggle || toggle.isPending} control={<Switch checked={ov.data.enabled} onChange={e => toggle.mutate(e.target.checked)} />}
          label={ov.data.enabled ? t('lc.reset.on') : t('lc.reset.off')} />
        <Typography variant="body2" fontWeight={600}>{t('lc.reset.pageReset')}</Typography>
        <CopyField value={`${base}/reset`} />
        <Typography variant="body2" fontWeight={600}>{t('lc.reset.pageEnroll')}</Typography>
        <CopyField value={`${base}/reset/enroll`} />
        <Typography variant="caption" color="text.secondary">{t('lc.reset.adminNote')}</Typography>
      </Stack></CardContent></Card>
      <Card><CardContent><Stack spacing={1.5}>
        <Typography fontWeight={600}>{t('lc.reset.enrollFor')}</Typography>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <Autocomplete sx={{ flexGrow: 1 }} options={users.data ?? []} value={user} onChange={(_, v) => setUser(v)} loading={users.isLoading}
            getOptionLabel={u => `${u.displayName ?? u.name} (${u.samAccountName})`} isOptionEqualToValue={(a, b) => a.samAccountName === b.samAccountName}
            renderInput={p => <TextField {...p} size="small" label={t('lc.leave.user')} />} />
          <Button variant="contained" disabled={!user || enroll.isPending} onClick={() => user && enroll.mutate(user.samAccountName)}>{t('lc.reset.register')}</Button>
        </Stack>
        <TableContainer>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('lc.leave.user')}</TableCell><TableCell>{t('lc.reset.registered')}</TableCell><TableCell>{t('lc.reset.by')}</TableCell>
              <TableCell>{t('lc.reset.lastReset')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {ov.data.enrollments.map(e => (
                <TableRow key={e.user}>
                  <TableCell>{e.user} {!e.confirmed && <Chip size="small" color="warning" label={t('lc.reset.unconfirmed')} />}</TableCell>
                  <TableCell>{fmtDate(e.enrolledUtc, i18n.language)}</TableCell><TableCell>{e.by}</TableCell>
                  <TableCell>{fmtDate(e.lastResetUtc, i18n.language)}</TableCell>
                  <TableCell padding="checkbox"><IconButton size="small" onClick={() => remove.mutate(e.user)}><DeleteIcon fontSize="small" /></IconButton></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Stack></CardContent></Card>
      <Dialog open={!!qr} onClose={() => setQr(null)}>
        <DialogContent>{qr && <EnrollQr e={qr} />}</DialogContent>
        <DialogActions><Button variant="contained" onClick={() => setQr(null)}>{t('common.done')}</Button></DialogActions>
      </Dialog>
    </Stack>
  )
}

// ---------------- history ----------------

function History({ list }: { list: LifecycleRecord[] }) {
  const { t, i18n } = useTranslation()
  if (list.length === 0) return <Alert severity="info">{t('common.noResults')}</Alert>
  return (
    <Stack spacing={1}>
      {list.map(r => (
        <Card key={r.id}><CardContent><Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center">
            <Chip size="small" color={r.kind === 'onboard' ? 'success' : 'error'} label={t(`lc.kind.${r.kind}`)} />
            <Typography fontWeight={600}>{r.user}</Typography>
            <Typography variant="caption" color="text.secondary">{fmtDate(r.at, i18n.language)} · {r.by}</Typography>
          </Stack>
          <Steps r={r} />
        </Stack></CardContent></Card>
      ))}
    </Stack>
  )
}
