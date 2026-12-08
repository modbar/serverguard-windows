import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, FormGroup,
  IconButton, LinearProgress, Menu, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Typography,
} from '@mui/material'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/Delete'
import MoreIcon from '@mui/icons-material/MoreVert'
import { api, type BranchAdmin, type BranchRef, type MyBranches, type ScopedBranch } from '../api'
import { ConfirmDialog, QueryError, SecretDialog, fmtDate, useNotify } from '../components/common'

// ---------------- configuration (SuperAdmin) ----------------

export function BranchAdmins() {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['branch-admins'], queryFn: () => api.get<{ admins: BranchAdmin[]; branches: BranchRef[] }>('/api/branch-admins') })
  const [edit, setEdit] = useState<BranchAdmin | null>(null)
  const [del, setDel] = useState<BranchAdmin | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['branch-admins'] })
  const remove = useMutation({ mutationFn: (id: string) => api.del(`/api/branch-admins/${id}`), onSuccess: () => { setDel(null); refresh() }, onError: e => notify(e.message, 'error') })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const name = (id: string) => q.data.branches.find(b => b.id === id)?.name ?? id
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.branchAdmins')}</Typography>
      <Alert severity="info">{t('ba.help')}</Alert>
      <Alert severity="warning">{t('ba.noGlobalRole')}</Alert>
      {q.data.branches.length === 0 ? <Alert severity="warning">{t('ba.noBranches')}</Alert> :
        <Box><Button variant="contained" onClick={() => setEdit({ id: '', principal: '', branches: [], resetPasswords: true, enableDisable: false, deviceCommands: true })}>{t('ba.add')}</Button></Box>}
      {q.data.admins.length === 0 && <Typography color="text.secondary">{t('ba.none')}</Typography>}
      {q.data.admins.map(a => (
        <Card key={a.id} variant="outlined"><CardContent>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography fontWeight={600} dir="ltr" sx={{ flexGrow: 1 }}>{a.principal}</Typography>
            <IconButton size="small" onClick={() => setEdit(a)}><EditIcon /></IconButton>
            <IconButton size="small" onClick={() => setDel(a)}><DeleteIcon /></IconButton>
          </Stack>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap sx={{ mt: 1 }}>
            {a.branches.map(b => <Chip key={b} size="small" label={name(b)} />)}
          </Stack>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            {[a.resetPasswords && t('ba.reset'), a.enableDisable && t('ba.enable'), a.deviceCommands && t('ba.devices')].filter(Boolean).join(' — ') || t('ba.viewOnly')}
          </Typography>
        </CardContent></Card>
      ))}
      {edit && <AdminDialog value={edit} branches={q.data.branches} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); refresh() }} />}
      <ConfirmDialog open={!!del} title={t('ba.deleteTitle', { name: del?.principal })} text={t('ba.deleteText')} danger busy={remove.isPending}
        onConfirm={() => del && remove.mutate(del.id)} onClose={() => setDel(null)} />
    </Stack>
  )
}

function AdminDialog({ value, branches, onClose, onSaved }: { value: BranchAdmin; branches: BranchRef[]; onClose: () => void; onSaved: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [v, setV] = useState(value)
  const save = useMutation({
    mutationFn: () => v.id ? api.put(`/api/branch-admins/${v.id}`, v) : api.post('/api/branch-admins', v),
    onSuccess: () => { notify(t('settings.saved')); onSaved() }, onError: e => notify(e.message, 'error'),
  })
  const toggle = (id: string) => setV({ ...v, branches: v.branches.includes(id) ? v.branches.filter(x => x !== id) : [...v.branches, id] })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{v.id ? v.principal : t('ba.add')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <TextField label={t('ba.principal')} helperText={t('ba.principalHelp')} value={v.principal} onChange={e => setV({ ...v, principal: e.target.value })} inputProps={{ dir: 'ltr' }} />
        <Box>
          <Typography fontWeight={600}>{t('ba.branches')}</Typography>
          <FormGroup>
            {branches.map(b => <FormControlLabel key={b.id} control={<Checkbox checked={v.branches.includes(b.id)} onChange={() => toggle(b.id)} />}
              label={`${b.name}${b.ouDn ? '' : ` (${t('ba.noOu')})`}`} />)}
          </FormGroup>
        </Box>
        <Box>
          <Typography fontWeight={600}>{t('ba.can')}</Typography>
          <FormGroup>
            <FormControlLabel control={<Checkbox checked={v.resetPasswords} onChange={e => setV({ ...v, resetPasswords: e.target.checked })} />} label={t('ba.reset')} />
            <FormControlLabel control={<Checkbox checked={v.enableDisable} onChange={e => setV({ ...v, enableDisable: e.target.checked })} />} label={t('ba.enable')} />
            <FormControlLabel control={<Checkbox checked={v.deviceCommands} onChange={e => setV({ ...v, deviceCommands: e.target.checked })} />} label={t('ba.devices')} />
          </FormGroup>
        </Box>
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={save.isPending || !v.principal.trim() || v.branches.length === 0} onClick={() => save.mutate()}>{t('common.save')}</Button>
      </DialogActions>
    </Dialog>
  )
}

// ---------------- the branch admin's own page ----------------

export function MyBranch() {
  const { t } = useTranslation()
  const q = useQuery({ queryKey: ['my-branch'], queryFn: () => api.get<MyBranches>('/api/my-branch/data'), refetchInterval: 60_000 })
  const [tab, setTab] = useState(0)
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const b = q.data.branches[tab] ?? q.data.branches[0]
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.myBranch')}</Typography>
      <Alert severity="info">{t('ba.myHelp')}</Alert>
      {q.data.branches.length > 1 && (
        <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
          {q.data.branches.map((x, i) => <Tab key={x.id} value={i} label={x.name} />)}
        </Tabs>
      )}
      {b && <BranchView b={b} perms={q.data} />}
    </Stack>
  )
}

function BranchView({ b, perms }: { b: ScopedBranch; perms: MyBranches }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [search, setSearch] = useState('')
  const [menu, setMenu] = useState<{ el: HTMLElement; sam: string; enabled: boolean } | null>(null)
  const [secret, setSecret] = useState<{ pw: string; sam: string } | null>(null)
  const [message, setMessage] = useState<{ id: string; text: string } | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['my-branch'] })
  const fail = (e: Error) => notify(e.message, 'error')
  const reset = useMutation({
    mutationFn: (sam: string) => api.post<{ password?: string }>(`/api/my-branch/users/${encodeURIComponent(sam)}/reset`, { changePasswordAtLogon: true }),
    onSuccess: (d, sam) => { if (d.password) setSecret({ pw: d.password, sam }); refresh() }, onError: fail,
  })
  const unlock = useMutation({ mutationFn: (sam: string) => api.post(`/api/my-branch/users/${encodeURIComponent(sam)}/unlock`), onSuccess: () => { notify(t('ba.unlocked')); refresh() }, onError: fail })
  const enable = useMutation({
    mutationFn: (v: { sam: string; enabled: boolean }) => api.post(`/api/my-branch/users/${encodeURIComponent(v.sam)}/enabled`, { enabled: v.enabled }),
    onSuccess: () => { notify(t('settings.saved')); refresh() }, onError: fail,
  })
  const command = useMutation({
    mutationFn: (v: { id: string; type: string; argument?: string }) => api.post(`/api/my-branch/devices/${v.id}/command`, v),
    onSuccess: () => { setMessage(null); notify(t('ba.sent')) }, onError: fail,
  })
  const users = b.users.filter(u => !search || `${u.samAccountName} ${u.displayName ?? ''}`.toLowerCase().includes(search.toLowerCase()))
  return (
    <Stack spacing={2}>
      {b.error && <Alert severity="warning">{b.error}</Alert>}
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        <Chip label={t('ba.usersCount', { count: b.users.length })} />
        <Chip label={t('ba.lockedCount', { count: b.users.filter(u => u.lockedOut).length })} color={b.users.some(u => u.lockedOut) ? 'warning' : 'default'} />
        <Chip label={t('ba.devicesOnline', { online: b.devices.filter(d => d.online).length, total: b.devices.length })} />
      </Stack>
      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('ba.users')}</Typography>
        <TextField size="small" label={t('common.search')} value={search} onChange={e => setSearch(e.target.value)} />
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow><TableCell>{t('ba.user')}</TableCell><TableCell>{t('ba.state')}</TableCell><TableCell>{t('ba.lastLogon')}</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>
              {users.map(u => (
                <TableRow key={u.samAccountName}>
                  <TableCell>{u.displayName ?? u.samAccountName}<Typography variant="caption" color="text.secondary" display="block" dir="ltr">{u.samAccountName}</Typography></TableCell>
                  <TableCell>
                    {!u.enabled && <Chip size="small" label={t('ba.disabled')} />}
                    {u.lockedOut && <Chip size="small" color="warning" label={t('ba.locked')} />}
                    {u.passwordExpired && <Chip size="small" color="warning" label={t('ba.expired')} />}
                  </TableCell>
                  <TableCell>{fmtDate(u.lastLogon, i18n.language)}</TableCell>
                  <TableCell>{(perms.resetPasswords || perms.enableDisable) &&
                    <IconButton size="small" onClick={e => setMenu({ el: e.currentTarget, sam: u.samAccountName, enabled: u.enabled })}><MoreIcon /></IconButton>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      </Stack></CardContent></Card>
      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('ba.deviceList')}</Typography>
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow><TableCell>{t('ba.device')}</TableCell><TableCell>{t('ba.state')}</TableCell><TableCell>{t('ba.user')}</TableCell><TableCell>{t('ba.disk')}</TableCell><TableCell /></TableRow></TableHead>
            <TableBody>
              {b.devices.map(d => (
                <TableRow key={d.id}>
                  <TableCell>{d.machine}<Typography variant="caption" color="text.secondary" display="block" dir="ltr">{d.ip}</Typography></TableCell>
                  <TableCell>
                    <Chip size="small" color={d.online ? 'success' : 'default'} label={d.online ? t('ba.online') : t('ba.offline')} />
                    {d.antivirusOn === false && <Chip size="small" color="error" label={t('ba.avOff')} />}
                    {d.rebootPending && <Chip size="small" color="warning" label={t('ba.reboot')} />}
                  </TableCell>
                  <TableCell>{d.users.join(', ')}</TableCell>
                  <TableCell>{d.worstDiskPercent != null ? `${d.worstDiskPercent.toFixed(0)}%` : '—'}</TableCell>
                  <TableCell>{perms.deviceCommands && d.online && (
                    <Stack direction="row" spacing={0.5}>
                      <Button size="small" onClick={() => setMessage({ id: d.id, text: '' })}>{t('ba.message')}</Button>
                      <Button size="small" onClick={() => command.mutate({ id: d.id, type: 'gpupdate' })}>gpupdate</Button>
                      <Button size="small" color="warning" onClick={() => command.mutate({ id: d.id, type: 'restart' })}>{t('ba.restart')}</Button>
                    </Stack>
                  )}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {b.devices.length === 0 && <Typography color="text.secondary">{t('ba.noDevices')}</Typography>}
      </Stack></CardContent></Card>
      <Menu anchorEl={menu?.el} open={!!menu} onClose={() => setMenu(null)}>
        {perms.resetPasswords && <MenuItem onClick={() => { reset.mutate(menu!.sam); setMenu(null) }}>{t('ba.resetPw')}</MenuItem>}
        {perms.resetPasswords && <MenuItem onClick={() => { unlock.mutate(menu!.sam); setMenu(null) }}>{t('ba.unlock')}</MenuItem>}
        {perms.enableDisable && <MenuItem onClick={() => { enable.mutate({ sam: menu!.sam, enabled: !menu!.enabled }); setMenu(null) }}>{menu?.enabled ? t('ba.disable') : t('ba.enableUser')}</MenuItem>}
      </Menu>
      <SecretDialog secret={secret?.pw ?? null} account={secret?.sam} onClose={() => setSecret(null)} />
      <Dialog open={!!message} onClose={() => setMessage(null)} maxWidth="sm" fullWidth>
        <DialogTitle>{t('ba.message')}</DialogTitle>
        <DialogContent><TextField fullWidth multiline minRows={2} sx={{ mt: 1 }} value={message?.text ?? ''} onChange={e => setMessage(m => m && { ...m, text: e.target.value })} /></DialogContent>
        <DialogActions>
          <Button onClick={() => setMessage(null)}>{t('common.cancel')}</Button>
          <Button variant="contained" disabled={!message?.text.trim()} onClick={() => message && command.mutate({ id: message.id, type: 'message', argument: message.text })}>{t('ba.send')}</Button>
        </DialogActions>
      </Dialog>
    </Stack>
  )
}
