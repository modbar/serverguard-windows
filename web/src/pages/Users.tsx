import { useMemo, useState, type ChangeEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, IconButton, InputAdornment, LinearProgress, ListItemIcon, Menu, MenuItem, Stack, Tab, Table,
  TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, Tooltip, Typography,
} from '@mui/material'
import PersonAddIcon from '@mui/icons-material/PersonAdd'
import UploadIcon from '@mui/icons-material/UploadFile'
import MoreIcon from '@mui/icons-material/MoreVert'
import SearchIcon from '@mui/icons-material/Search'
import KeyIcon from '@mui/icons-material/Key'
import LockOpenIcon from '@mui/icons-material/LockOpen'
import BlockIcon from '@mui/icons-material/Block'
import CheckIcon from '@mui/icons-material/CheckCircleOutline'
import MoveIcon from '@mui/icons-material/DriveFileMove'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import RefreshIcon from '@mui/icons-material/Refresh'
import type { Me } from '../api'
import { api, ouPath, parentDn, withId, type AdGroup, type AdUser, type ImportRowResult, type NewUser } from '../api'
import { can } from '../perm'
import { ConfirmDialog, OuSelect, QueryError, SecretDialog, fmtDate, useNotify } from '../components/common'
import { Groups } from './Groups'

export function Users({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.users')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)}>
        <Tab label={t('users.tab')} />
        <Tab label={t('groups.tab')} />
      </Tabs>
      {tab === 0 ? <UserList me={me} /> : <Groups me={me} />}
    </Stack>
  )
}

const useUsers = () => useQuery({ queryKey: ['users'], queryFn: () => api.get<AdUser[]>('/api/directory/users') })

function UserList({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const users = useUsers()
  const [search, setSearch] = useState('')
  const [ou, setOu] = useState('')
  const [onlyProblems, setOnlyProblems] = useState(false)
  const [dialog, setDialog] = useState<'create' | 'import' | null>(null)
  const [menu, setMenu] = useState<{ el: HTMLElement; user: AdUser } | null>(null)
  const manage = can(me.roles, 'manageDirectory')

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (users.data ?? []).filter(u =>
      (!q || [u.samAccountName, u.name, u.email, u.department, u.title].some(v => v?.toLowerCase().includes(q))) &&
      (!ou || u.distinguishedName.toLowerCase().endsWith(ou.toLowerCase())) &&
      (!onlyProblems || u.lockedOut || !u.enabled || u.passwordExpired))
  }, [users.data, search, ou, onlyProblems])

  const stats = useMemo(() => {
    const all = users.data ?? []
    return { total: all.length, disabled: all.filter(u => !u.enabled).length, locked: all.filter(u => u.lockedOut).length }
  }, [users.data])

  return (
    <Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)}
          slotProps={{ input: { startAdornment: <InputAdornment position="start"><SearchIcon /></InputAdornment> } }} />
        <OuSelect size="small" sx={{ minWidth: 220 }} value={ou} onChange={setOu} emptyLabel={t('users.allOus')} />
        <FormControlLabel control={<Checkbox checked={onlyProblems} onChange={e => setOnlyProblems(e.target.checked)} />}
          label={t('users.onlyProblems')} />
        <Box sx={{ flexGrow: 1 }} />
        <Tooltip title={t('common.refresh')}><IconButton onClick={() => users.refetch()}><RefreshIcon /></IconButton></Tooltip>
        {manage && <Button variant="outlined" startIcon={<UploadIcon />} onClick={() => setDialog('import')}>{t('users.import')}</Button>}
        {manage && <Button variant="contained" startIcon={<PersonAddIcon />} onClick={() => setDialog('create')}>{t('users.add')}</Button>}
      </Stack>

      {users.data && (
        <Stack direction="row" spacing={1}>
          <Chip label={`${t('users.total')}: ${stats.total}`} />
          <Chip color="warning" variant="outlined" label={`${t('users.disabled')}: ${stats.disabled}`} />
          <Chip color="error" variant="outlined" label={`${t('users.locked')}: ${stats.locked}`} />
        </Stack>
      )}
      {users.isFetching && <LinearProgress />}
      {users.isError && <QueryError error={users.error} />}

      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('users.name')}</TableCell>
                <TableCell>{t('users.logon')}</TableCell>
                <TableCell>{t('users.department')}</TableCell>
                <TableCell>{t('users.ou')}</TableCell>
                <TableCell>{t('users.status')}</TableCell>
                <TableCell>{t('users.lastLogon')}</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(u => (
                <TableRow key={u.distinguishedName} hover>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>{u.displayName ?? u.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{u.title}</Typography>
                  </TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{u.samAccountName}</TableCell>
                  <TableCell>{u.department}</TableCell>
                  <TableCell>{ouPath(parentDn(u.distinguishedName))}</TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5}>
                      {u.enabled ? <Chip size="small" color="success" variant="outlined" label={t('users.active')} />
                        : <Chip size="small" color="default" label={t('users.disabledOne')} />}
                      {u.lockedOut && <Chip size="small" color="error" label={t('users.lockedOne')} />}
                      {u.passwordExpired && <Chip size="small" color="warning" label={t('users.pwExpired')} />}
                    </Stack>
                  </TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(u.lastLogon, i18n.language)}</TableCell>
                  <TableCell align="right">
                    <IconButton size="small" onClick={e => setMenu({ el: e.currentTarget, user: u })}><MoreIcon /></IconButton>
                  </TableCell>
                </TableRow>
              ))}
              {users.data && rows.length === 0 && (
                <TableRow><TableCell colSpan={7} align="center">{t('common.noResults')}</TableCell></TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <UserActions me={me} anchor={menu} onClose={() => setMenu(null)} />
      <CreateUserDialog open={dialog === 'create'} onClose={() => setDialog(null)} />
      <ImportDialog open={dialog === 'import'} onClose={() => setDialog(null)} />
    </Stack>
  )
}

// ---------------- Row actions ----------------

type Action = 'reset' | 'unlock' | 'enable' | 'disable' | 'move' | 'edit' | 'delete'

function UserActions({ me, anchor, onClose }: { me: Me; anchor: { el: HTMLElement; user: AdUser } | null; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [action, setAction] = useState<{ kind: Action; user: AdUser } | null>(null)
  const [secret, setSecret] = useState<{ value: string; account: string } | null>(null)
  const manage = can(me.roles, 'manageDirectory')
  const helpdesk = can(me.roles, 'resetPasswords')
  const u = anchor?.user

  const done = (msg: string) => {
    notify(msg)
    setAction(null)
    void qc.invalidateQueries({ queryKey: ['users'] })
  }
  const simple = useMutation({
    mutationFn: ({ kind, user }: { kind: 'unlock' | 'enable' | 'disable' | 'delete'; user: AdUser }) =>
      kind === 'unlock' ? api.post(withId('/api/directory/user/unlock', user.samAccountName))
        : kind === 'delete' ? api.del(withId('/api/directory/user', user.samAccountName))
          : api.post(withId(`/api/directory/account/${kind}`, user.samAccountName)),
    onSuccess: (_, v) => done(t(`users.done.${v.kind}`, { name: v.user.samAccountName })),
    onError: e => { notify(e.message, 'error'); setAction(null) },
  })

  const pick = (kind: Action) => {
    if (!u) return
    onClose()
    if (kind === 'unlock' || kind === 'enable') simple.mutate({ kind, user: u })
    else setAction({ kind, user: u })
  }

  const items: { kind: Action; icon: ReactNode; show: boolean }[] = [
    { kind: 'reset', icon: <KeyIcon />, show: helpdesk },
    { kind: 'unlock', icon: <LockOpenIcon />, show: helpdesk && !!u?.lockedOut },
    { kind: 'enable', icon: <CheckIcon />, show: manage && !u?.enabled },
    { kind: 'disable', icon: <BlockIcon />, show: manage && !!u?.enabled },
    { kind: 'edit', icon: <EditIcon />, show: manage },
    { kind: 'move', icon: <MoveIcon />, show: manage },
    { kind: 'delete', icon: <DeleteIcon />, show: manage },
  ]

  return (
    <>
      <Menu anchorEl={anchor?.el} open={!!anchor} onClose={onClose}>
        {items.filter(i => i.show).map(i => (
          <MenuItem key={i.kind} onClick={() => pick(i.kind)} sx={i.kind === 'delete' ? { color: 'error.main' } : undefined}>
            <ListItemIcon sx={i.kind === 'delete' ? { color: 'error.main' } : undefined}>{i.icon}</ListItemIcon>
            {t(`users.action.${i.kind}`)}
          </MenuItem>
        ))}
        {!items.some(i => i.show) && <MenuItem disabled>{t('users.noActions')}</MenuItem>}
      </Menu>

      <ResetPasswordDialog user={action?.kind === 'reset' ? action.user : null} onClose={() => setAction(null)}
        onDone={(user, generated) => {
          done(t('users.done.reset', { name: user.samAccountName }))
          if (generated) setSecret({ value: generated, account: user.samAccountName })
        }} />
      <MoveDialog user={action?.kind === 'move' ? action.user : null} onClose={() => setAction(null)}
        onDone={user => done(t('users.done.move', { name: user.samAccountName }))} />
      <EditUserDialog user={action?.kind === 'edit' ? action.user : null} onClose={() => setAction(null)}
        onDone={user => done(t('users.done.edit', { name: user.samAccountName }))} />
      <ConfirmDialog open={action?.kind === 'disable' || action?.kind === 'delete'} danger busy={simple.isPending}
        title={action ? t(`users.action.${action.kind}`) : ''}
        text={action ? t(`users.confirm.${action.kind}`, { name: action.user.displayName ?? action.user.samAccountName }) : ''}
        onConfirm={() => action && simple.mutate({ kind: action.kind as 'disable' | 'delete', user: action.user })}
        onClose={() => setAction(null)} />
      <SecretDialog secret={secret?.value ?? null} account={secret?.account} onClose={() => setSecret(null)} />
    </>
  )
}

function ResetPasswordDialog({ user, onClose, onDone }: { user: AdUser | null; onClose: () => void; onDone: (u: AdUser, generated?: string) => void }) {
  const { t } = useTranslation()
  const [pw, setPw] = useState('')
  const [mustChange, setMustChange] = useState(true)
  const reset = useMutation({
    mutationFn: (u: AdUser) => api.post<{ generatedPassword?: string }>(withId('/api/directory/user/reset-password', u.samAccountName),
      { newPassword: pw || null, changePasswordAtLogon: mustChange, unlock: true }),
    onSuccess: (r, u) => { setPw(''); onDone(u, r.generatedPassword) },
  })
  return (
    <Dialog open={!!user} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{t('users.action.reset')}: {user?.samAccountName}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {reset.isError && <Alert severity="error">{reset.error.message}</Alert>}
          <TextField type="password" label={t('users.newPassword')} value={pw} onChange={e => setPw(e.target.value)}
            helperText={t('users.passwordAutoHelp')} />
          <FormControlLabel control={<Checkbox checked={mustChange} onChange={e => setMustChange(e.target.checked)} />}
            label={t('users.mustChange')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={reset.isPending} onClick={() => user && reset.mutate(user)}>{t('users.action.reset')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function MoveDialog({ user, onClose, onDone }: { user: AdUser | null; onClose: () => void; onDone: (u: AdUser) => void }) {
  const { t } = useTranslation()
  const [target, setTarget] = useState('')
  const move = useMutation({
    mutationFn: (u: AdUser) => api.post('/api/directory/move', { dn: u.distinguishedName, targetDn: target }),
    onSuccess: (_, u) => { setTarget(''); onDone(u) },
  })
  return (
    <Dialog open={!!user} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{t('users.action.move')}: {user?.samAccountName}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {move.isError && <Alert severity="error">{move.error.message}</Alert>}
          <OuSelect fullWidth label={t('users.targetOu')} value={target} onChange={setTarget} emptyLabel="—" />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!target || move.isPending} onClick={() => user && move.mutate(user)}>{t('users.action.move')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function EditUserDialog({ user, onClose, onDone }: { user: AdUser | null; onClose: () => void; onDone: (u: AdUser) => void }) {
  const { t } = useTranslation()
  return user ? <EditUserForm key={user.distinguishedName} user={user} onClose={onClose} onDone={onDone} t={t} /> : null
}

function EditUserForm({ user, onClose, onDone, t }: {
  user: AdUser; onClose: () => void; onDone: (u: AdUser) => void; t: (k: string) => string
}) {
  const [f, setF] = useState({
    givenName: user.givenName ?? '', surname: user.surname ?? '', displayName: user.displayName ?? '', email: user.email ?? '',
    department: user.department ?? '', title: user.title ?? '', phone: user.phone ?? '', description: user.description ?? '',
  })
  const set = (k: keyof typeof f) => (e: ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value })
  const save = useMutation({
    mutationFn: () => api.put(withId('/api/directory/user', user.samAccountName), f),
    onSuccess: () => onDone(user),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('users.action.edit')}: {user.samAccountName}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {save.isError && <Alert severity="error">{save.error.message}</Alert>}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField fullWidth label={t('users.givenName')} value={f.givenName} onChange={set('givenName')} />
            <TextField fullWidth label={t('users.surname')} value={f.surname} onChange={set('surname')} />
          </Stack>
          <TextField label={t('users.displayName')} value={f.displayName} onChange={set('displayName')} />
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField fullWidth label={t('users.department')} value={f.department} onChange={set('department')} />
            <TextField fullWidth label={t('users.jobTitle')} value={f.title} onChange={set('title')} />
          </Stack>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
            <TextField fullWidth label={t('users.email')} value={f.email} onChange={set('email')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            <TextField fullWidth label={t('users.phone')} value={f.phone} onChange={set('phone')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          </Stack>
          <TextField label={t('common.description')} value={f.description} onChange={set('description')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

// ---------------- Create ----------------

const emptyUser = {
  givenName: '', surname: '', samAccountName: '', password: '', ouDn: '', email: '', department: '', title: '', phone: '',
  changePasswordAtLogon: true, groups: [] as string[],
}

function CreateUserDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups'), enabled: open })
  const [f, setF] = useState(emptyUser)
  const [samTouched, setSamTouched] = useState(false)
  const [secret, setSecret] = useState<{ value: string; account: string } | null>(null)
  const set = (k: keyof typeof f) => (e: ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value })

  // Suggest "first.last" as the logon name until the admin edits it.
  const suggested = [f.givenName, f.surname].filter(Boolean).join('.').toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 20)
  const sam = samTouched ? f.samAccountName : suggested

  const create = useMutation({
    mutationFn: () => api.post<{ samAccountName: string; generatedPassword?: string }>('/api/directory/users', {
      ...f, samAccountName: sam, password: f.password || null, ouDn: f.ouDn || null,
    }),
    onSuccess: r => {
      notify(t('users.created', { name: r.samAccountName }))
      void qc.invalidateQueries({ queryKey: ['users'] })
      void qc.invalidateQueries({ queryKey: ['groups'] })
      if (r.generatedPassword) setSecret({ value: r.generatedPassword, account: r.samAccountName })
      setF(emptyUser)
      setSamTouched(false)
      onClose()
    },
  })

  return (
    <>
      <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
        <DialogTitle>{t('users.add')}</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ mt: 1 }}>
            {create.isError && <Alert severity="error">{create.error.message}</Alert>}
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
              <TextField fullWidth autoFocus required label={t('users.givenName')} value={f.givenName} onChange={set('givenName')} />
              <TextField fullWidth label={t('users.surname')} value={f.surname} onChange={set('surname')} />
            </Stack>
            <TextField required label={t('users.logon')} value={sam} helperText={t('users.logonHelp')}
              onChange={e => { setSamTouched(true); setF({ ...f, samAccountName: e.target.value }) }}
              slotProps={{ htmlInput: { dir: 'ltr', maxLength: 20 } }} />
            <OuSelect label={t('users.ou')} value={f.ouDn} onChange={dn => setF({ ...f, ouDn: dn })} />
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
              <TextField fullWidth label={t('users.department')} value={f.department} onChange={set('department')} />
              <TextField fullWidth label={t('users.jobTitle')} value={f.title} onChange={set('title')} />
            </Stack>
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
              <TextField fullWidth label={t('users.email')} value={f.email} onChange={set('email')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
              <TextField fullWidth label={t('users.phone')} value={f.phone} onChange={set('phone')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
            </Stack>
            <Autocomplete multiple options={(groups.data ?? []).map(g => g.samAccountName)} value={f.groups}
              onChange={(_, v) => setF({ ...f, groups: v })}
              renderInput={p => <TextField {...p} label={t('users.groups')} />} />
            <TextField type="password" label={t('users.password')} value={f.password} onChange={set('password')}
              helperText={t('users.passwordAutoHelp')} />
            <FormControlLabel control={<Checkbox checked={f.changePasswordAtLogon}
              onChange={e => setF({ ...f, changePasswordAtLogon: e.target.checked })} />} label={t('users.mustChange')} />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="contained" disabled={!f.givenName || !sam || create.isPending} onClick={() => create.mutate()}>
            {t('common.create')}
          </Button>
        </DialogActions>
      </Dialog>
      <SecretDialog secret={secret?.value ?? null} account={secret?.account} onClose={() => setSecret(null)} />
    </>
  )
}

// ---------------- CSV import ----------------

const BOM = String.fromCharCode(0xfeff)
const BOM_RE = new RegExp('^' + BOM)

const csvColumns = ['givenName', 'surname', 'samAccountName', 'password', 'department', 'title', 'email', 'phone', 'ou', 'groups'] as const

/** Minimal RFC-4180 CSV parser (quotes, escaped quotes, commas/semicolons inside quotes). */
function parseCsv(text: string): string[][] {
  const rows: string[][] = []
  const delim = (text.split(/\r?\n/)[0].match(/;/g)?.length ?? 0) > (text.split(/\r?\n/)[0].match(/,/g)?.length ?? 0) ? ';' : ','
  let row: string[] = [], cell = '', quoted = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++ }
      else if (c === '"') quoted = false
      else cell += c
    } else if (c === '"') quoted = true
    else if (c === delim) { row.push(cell); cell = '' }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++
      row.push(cell); cell = ''
      if (row.some(v => v.trim())) rows.push(row)
      row = []
    } else cell += c
  }
  row.push(cell)
  if (row.some(v => v.trim())) rows.push(row)
  return rows
}

function ImportDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [rows, setRows] = useState<NewUser[]>([])
  const [parseError, setParseError] = useState<string | null>(null)
  const [results, setResults] = useState<ImportRowResult[] | null>(null)
  const [defaultOu, setDefaultOu] = useState('')

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    setResults(null)
    const text = (await file.text()).replace(BOM_RE, '')
    const table = parseCsv(text)
    const header = table[0]?.map(h => h.trim().toLowerCase()) ?? []
    const idx = Object.fromEntries(csvColumns.map(c => [c, header.indexOf(c.toLowerCase())]))
    if (idx.givenName < 0 || idx.samAccountName < 0) {
      setParseError(t('users.importMissingColumns'))
      setRows([])
      return
    }
    setParseError(null)
    const get = (r: string[], c: typeof csvColumns[number]) => (idx[c] >= 0 ? r[idx[c]]?.trim() : '') || undefined
    setRows(table.slice(1).map(r => ({
      givenName: get(r, 'givenName') ?? '', surname: get(r, 'surname'), samAccountName: get(r, 'samAccountName') ?? '',
      password: get(r, 'password'), department: get(r, 'department'), title: get(r, 'title'), email: get(r, 'email'),
      phone: get(r, 'phone'), ouDn: get(r, 'ou'),
      groups: get(r, 'groups')?.split(/[;|]/).map(g => g.trim()).filter(Boolean),
      changePasswordAtLogon: true,
    })))
  }

  const run = useMutation({
    mutationFn: () => api.post<ImportRowResult[]>('/api/directory/users/import', rows.map(r => ({ ...r, ouDn: r.ouDn || defaultOu || null }))),
    onSuccess: r => {
      setResults(r)
      void qc.invalidateQueries({ queryKey: ['users'] })
    },
  })

  const downloadResults = () => {
    if (!results) return
    const lines = ['row,samAccountName,success,error,generatedPassword',
      ...results.map(r => [r.row, r.samAccountName, r.success, r.error ?? '', r.generatedPassword ?? '']
        .map(v => `"${String(v).replace(/"/g, '""')}"`).join(','))]
    const blob = new Blob([BOM + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'serverguard-import-results.csv'
    a.click()
    URL.revokeObjectURL(a.href)
  }

  const downloadTemplate = () => {
    const blob = new Blob([BOM + csvColumns.join(',') + '\r\nAhmed,Ali,ahmed.ali,,Sales,Accountant,ahmed@example.com,,,"Sales-Staff"\r\n'],
      { type: 'text/csv;charset=utf-8' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'serverguard-users-template.csv'
    a.click()
    URL.revokeObjectURL(a.href)
  }

  const close = () => { setRows([]); setResults(null); setParseError(null); onClose() }

  return (
    <Dialog open={open} onClose={close} maxWidth="md" fullWidth>
      <DialogTitle>{t('users.import')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">
            {t('users.importHelp')}
            <Box component="code" sx={{ display: 'block', mt: 1, direction: 'ltr', fontSize: 12 }}>{csvColumns.join(', ')}</Box>
          </Alert>
          <Stack direction="row" spacing={1}>
            <Button variant="outlined" component="label" startIcon={<UploadIcon />}>
              {t('users.chooseCsv')}
              <input hidden type="file" accept=".csv,text/csv" onChange={onFile} />
            </Button>
            <Button onClick={downloadTemplate}>{t('users.template')}</Button>
          </Stack>
          {parseError && <Alert severity="error">{parseError}</Alert>}
          {rows.length > 0 && !results && (
            <>
              <OuSelect label={t('users.defaultOu')} value={defaultOu} onChange={setDefaultOu} />
              <Typography>{t('users.importReady', { count: rows.length })}</Typography>
              <TableContainer sx={{ maxHeight: 240 }}>
                <Table size="small" stickyHeader>
                  <TableHead><TableRow>
                    <TableCell>#</TableCell><TableCell>{t('users.name')}</TableCell><TableCell>{t('users.logon')}</TableCell>
                    <TableCell>{t('users.department')}</TableCell><TableCell>{t('users.groups')}</TableCell>
                  </TableRow></TableHead>
                  <TableBody>
                    {rows.slice(0, 200).map((r, i) => (
                      <TableRow key={i}>
                        <TableCell>{i + 1}</TableCell><TableCell>{r.givenName} {r.surname}</TableCell>
                        <TableCell sx={{ direction: 'ltr' }}>{r.samAccountName}</TableCell><TableCell>{r.department}</TableCell>
                        <TableCell>{r.groups?.join(', ')}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </>
          )}
          {run.isPending && <LinearProgress />}
          {run.isError && <Alert severity="error">{run.error.message}</Alert>}
          {results && (
            <>
              <Alert severity={results.every(r => r.success) ? 'success' : 'warning'}>
                {t('users.importDone', { ok: results.filter(r => r.success).length, failed: results.filter(r => !r.success).length })}
              </Alert>
              {results.some(r => r.generatedPassword) && <Alert severity="warning">{t('users.importPasswords')}</Alert>}
              <TableContainer sx={{ maxHeight: 240 }}>
                <Table size="small" stickyHeader>
                  <TableBody>
                    {results.filter(r => !r.success).map(r => (
                      <TableRow key={r.row}>
                        <TableCell>{r.row}</TableCell><TableCell sx={{ direction: 'ltr' }}>{r.samAccountName}</TableCell>
                        <TableCell sx={{ color: 'error.main' }}>{r.error}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        {results && <Button onClick={downloadResults}>{t('users.downloadResults')}</Button>}
        <Button onClick={close}>{t('common.close')}</Button>
        {!results && (
          <Button variant="contained" disabled={rows.length === 0 || run.isPending} onClick={() => run.mutate()}>
            {t('users.importRun', { count: rows.length })}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  )
}
