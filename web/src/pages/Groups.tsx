import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, Chip, Dialog, DialogActions, DialogContent, DialogTitle, IconButton,
  InputAdornment, LinearProgress, List, ListItem, ListItemText, MenuItem, Stack, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import GroupAddIcon from '@mui/icons-material/GroupAdd'
import PeopleIcon from '@mui/icons-material/People'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import RemoveIcon from '@mui/icons-material/PersonRemove'
import SearchIcon from '@mui/icons-material/Search'
import type { Me } from '../api'
import { api, ouPath, parentDn, withId, type AdGroup, type AdGroupMember, type AdUser } from '../api'
import { can } from '../perm'
import { ConfirmDialog, OuSelect, QueryError, useNotify } from '../components/common'

export function Groups({ me }: { me: Me }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const [search, setSearch] = useState('')
  const [showBuiltin, setShowBuiltin] = useState(false)
  const [creating, setCreating] = useState(false)
  const [members, setMembers] = useState<AdGroup | null>(null)
  const [deleting, setDeleting] = useState<AdGroup | null>(null)
  const manage = can(me.roles, 'manageDirectory')

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (groups.data ?? []).filter(g =>
      (showBuiltin || !g.isCritical) && (!q || [g.name, g.description].some(v => v?.toLowerCase().includes(q))))
  }, [groups.data, search, showBuiltin])

  const del = useMutation({
    mutationFn: (g: AdGroup) => api.del(withId('/api/directory/group', g.distinguishedName)),
    onSuccess: (_, g) => { notify(t('groups.deleted', { name: g.name })); setDeleting(null); void qc.invalidateQueries({ queryKey: ['groups'] }) },
    onError: e => { notify(e.message, 'error'); setDeleting(null) },
  })

  return (
    <Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)}
          slotProps={{ input: { startAdornment: <InputAdornment position="start"><SearchIcon /></InputAdornment> } }} />
        <Chip clickable color={showBuiltin ? 'primary' : 'default'} label={t('groups.showBuiltin')} onClick={() => setShowBuiltin(!showBuiltin)} />
        <Box sx={{ flexGrow: 1 }} />
        {manage && <Button variant="contained" startIcon={<GroupAddIcon />} onClick={() => setCreating(true)}>{t('groups.add')}</Button>}
      </Stack>
      {groups.isFetching && <LinearProgress />}
      {groups.isError && <QueryError error={groups.error} />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('groups.name')}</TableCell>
                <TableCell>{t('common.description')}</TableCell>
                <TableCell>{t('groups.type')}</TableCell>
                <TableCell>{t('users.ou')}</TableCell>
                <TableCell>{t('groups.members')}</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(g => (
                <TableRow key={g.distinguishedName} hover>
                  <TableCell sx={{ fontWeight: 600 }}>{g.name}</TableCell>
                  <TableCell>{g.description}</TableCell>
                  <TableCell><Chip size="small" variant="outlined" label={`${g.category ?? ''} / ${g.scope ?? ''}`} /></TableCell>
                  <TableCell>{ouPath(parentDn(g.distinguishedName))}</TableCell>
                  <TableCell>{g.memberCount}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    <Tooltip title={t('groups.members')}><IconButton size="small" onClick={() => setMembers(g)}><PeopleIcon /></IconButton></Tooltip>
                    {manage && !g.isCritical && (
                      <Tooltip title={t('common.delete')}><IconButton size="small" onClick={() => setDeleting(g)}><DeleteIcon /></IconButton></Tooltip>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {groups.data && rows.length === 0 && <TableRow><TableCell colSpan={6} align="center">{t('common.noResults')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      <CreateGroupDialog open={creating} onClose={() => setCreating(false)} />
      {members && <MembersDialog group={members} manage={manage} onClose={() => setMembers(null)} />}
      <ConfirmDialog open={!!deleting} danger busy={del.isPending} title={t('groups.deleteTitle')}
        text={t('groups.deleteConfirm', { name: deleting?.name })} onConfirm={() => deleting && del.mutate(deleting)} onClose={() => setDeleting(null)} />
    </Stack>
  )
}

function CreateGroupDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const empty = { name: '', ouDn: '', description: '', scope: 'Global', category: 'Security' }
  const [f, setF] = useState(empty)
  const create = useMutation({
    mutationFn: () => api.post('/api/directory/groups', { ...f, ouDn: f.ouDn || null }),
    onSuccess: () => { notify(t('groups.created', { name: f.name })); setF(empty); void qc.invalidateQueries({ queryKey: ['groups'] }); onClose() },
  })
  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('groups.add')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {create.isError && <Alert severity="error">{create.error.message}</Alert>}
          <TextField autoFocus required label={t('groups.name')} placeholder="Sales-Staff" value={f.name}
            onChange={e => setF({ ...f, name: e.target.value })} />
          <OuSelect label={t('users.ou')} value={f.ouDn} onChange={dn => setF({ ...f, ouDn: dn })} />
          <Stack direction="row" spacing={2}>
            <TextField select fullWidth label={t('groups.category')} value={f.category} onChange={e => setF({ ...f, category: e.target.value })}>
              <MenuItem value="Security">{t('groups.security')}</MenuItem>
              <MenuItem value="Distribution">{t('groups.distribution')}</MenuItem>
            </TextField>
            <TextField select fullWidth label={t('groups.scope')} value={f.scope} onChange={e => setF({ ...f, scope: e.target.value })}>
              <MenuItem value="Global">Global</MenuItem>
              <MenuItem value="DomainLocal">Domain Local</MenuItem>
              <MenuItem value="Universal">Universal</MenuItem>
            </TextField>
          </Stack>
          <TextField label={t('common.description')} value={f.description} onChange={e => setF({ ...f, description: e.target.value })} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.name || create.isPending} onClick={() => create.mutate()}>{t('common.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function MembersDialog({ group, manage, onClose }: { group: AdGroup; manage: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const key = ['group-members', group.distinguishedName]
  const members = useQuery({ queryKey: key, queryFn: () => api.get<AdGroupMember[]>(withId('/api/directory/group/members', group.distinguishedName)) })
  const users = useQuery({ queryKey: ['users'], queryFn: () => api.get<AdUser[]>('/api/directory/users'), enabled: manage })
  const [toAdd, setToAdd] = useState<AdUser[]>([])

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key })
    void qc.invalidateQueries({ queryKey: ['groups'] })
    void qc.invalidateQueries({ queryKey: ['users'] })
  }
  const add = useMutation({
    mutationFn: () => api.post(withId('/api/directory/group/members', group.distinguishedName), { members: toAdd.map(u => u.samAccountName) }),
    onSuccess: () => { notify(t('groups.membersAdded')); setToAdd([]); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: (m: AdGroupMember) => api.post(withId('/api/directory/group/members/remove', group.distinguishedName), { members: [m.distinguishedName] }),
    onSuccess: () => { notify(t('groups.memberRemoved')); refresh() },
    onError: e => notify(e.message, 'error'),
  })

  const existing = new Set((members.data ?? []).map(m => m.distinguishedName.toLowerCase()))
  const candidates = (users.data ?? []).filter(u => !existing.has(u.distinguishedName.toLowerCase()))

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('groups.members')}: {group.name}</DialogTitle>
      <DialogContent>
        {manage && (
          <Stack direction="row" spacing={1} sx={{ mt: 1, mb: 2 }}>
            <Autocomplete multiple fullWidth options={candidates} value={toAdd} onChange={(_, v) => setToAdd(v)}
              getOptionLabel={u => `${u.displayName ?? u.name} (${u.samAccountName})`}
              isOptionEqualToValue={(a, b) => a.distinguishedName === b.distinguishedName}
              renderInput={p => <TextField {...p} size="small" label={t('groups.addMembers')} />} />
            <Button variant="contained" disabled={toAdd.length === 0 || add.isPending} onClick={() => add.mutate()}>{t('common.add')}</Button>
          </Stack>
        )}
        {members.isFetching && <LinearProgress />}
        {members.isError && <QueryError error={members.error} />}
        <List dense>
          {members.data?.map(m => (
            <ListItem key={m.distinguishedName} secondaryAction={manage && (
              <Tooltip title={t('groups.remove')}>
                <IconButton edge="end" disabled={remove.isPending} onClick={() => remove.mutate(m)}><RemoveIcon /></IconButton>
              </Tooltip>
            )}>
              <ListItemText primary={m.name} secondary={`${m.samAccountName ?? ''} · ${m.objectClass}`} />
            </ListItem>
          ))}
          {members.data?.length === 0 && <Typography color="text.secondary" sx={{ p: 2 }}>{t('groups.noMembers')}</Typography>}
        </List>
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}
