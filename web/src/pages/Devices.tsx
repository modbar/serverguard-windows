import { useMemo, useState } from 'react'
import { Agents } from './Agents'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, Chip, Dialog, DialogActions, DialogContent, DialogTitle, IconButton, InputAdornment,
  LinearProgress, ListItemIcon, Menu, MenuItem, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow,
  Tabs, TextField, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddToQueue'
import SearchIcon from '@mui/icons-material/Search'
import MoreIcon from '@mui/icons-material/MoreVert'
import BlockIcon from '@mui/icons-material/Block'
import CheckIcon from '@mui/icons-material/CheckCircleOutline'
import MoveIcon from '@mui/icons-material/DriveFileMove'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import type { Me } from '../api'
import { api, ouPath, parentDn, withId, type AdComputer } from '../api'
import { can } from '../perm'
import { ConfirmDialog, OuSelect, QueryError, fmtDate, useNotify } from '../components/common'

const STALE_DAYS = 45

export function Devices({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.devices')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)}>
        <Tab label={t('agents.tab')} />
        <Tab label={t('agents.tabAd')} />
      </Tabs>
      {tab === 0 ? <Agents me={me} /> : <AdComputers me={me} />}
    </Stack>
  )
}

function AdComputers({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const computers = useQuery({ queryKey: ['computers'], queryFn: () => api.get<AdComputer[]>('/api/directory/computers') })
  const [search, setSearch] = useState('')
  const [creating, setCreating] = useState(false)
  const [menu, setMenu] = useState<{ el: HTMLElement; pc: AdComputer } | null>(null)
  const [action, setAction] = useState<{ kind: 'disable' | 'delete' | 'move'; pc: AdComputer } | null>(null)
  const [target, setTarget] = useState('')
  const manage = can(me.roles, 'manageDirectory')
  const now = Date.now()
  const isStale = (c: AdComputer) => !c.lastLogon || now - new Date(c.lastLogon).getTime() > STALE_DAYS * 86400_000

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (computers.data ?? []).filter(c => !q || [c.name, c.operatingSystem, c.iPv4Address, c.description].some(v => v?.toLowerCase().includes(q)))
  }, [computers.data, search])

  const run = useMutation({
    mutationFn: ({ kind, pc }: { kind: 'enable' | 'disable' | 'delete' | 'move'; pc: AdComputer }) =>
      kind === 'delete' ? api.del(withId('/api/directory/computer', pc.distinguishedName))
        : kind === 'move' ? api.post('/api/directory/move', { dn: pc.distinguishedName, targetDn: target })
          : api.post(withId(`/api/directory/account/${kind}`, pc.distinguishedName)),
    onSuccess: (_, v) => {
      notify(t(`devices.done.${v.kind}`, { name: v.pc.name }))
      setAction(null)
      setTarget('')
      void qc.invalidateQueries({ queryKey: ['computers'] })
    },
    onError: e => { notify(e.message, 'error'); setAction(null) },
  })

  return (
    <Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
        <TextField size="small" placeholder={t('common.search')} value={search} onChange={e => setSearch(e.target.value)}
          slotProps={{ input: { startAdornment: <InputAdornment position="start"><SearchIcon /></InputAdornment> } }} />
        {computers.data && <Chip label={`${t('users.total')}: ${computers.data.length}`} />}
        {computers.data && <Chip color="warning" variant="outlined"
          label={`${t('devices.stale', { days: STALE_DAYS })}: ${computers.data.filter(isStale).length}`} />}
        <Box sx={{ flexGrow: 1 }} />
        {manage && <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>{t('devices.prestage')}</Button>}
      </Stack>
      {computers.isFetching && <LinearProgress />}
      {computers.isError && <QueryError error={computers.error} />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('devices.name')}</TableCell>
                <TableCell>{t('dashboard.os')}</TableCell>
                <TableCell>IP</TableCell>
                <TableCell>{t('users.ou')}</TableCell>
                <TableCell>{t('users.status')}</TableCell>
                <TableCell>{t('users.lastLogon')}</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map(c => (
                <TableRow key={c.distinguishedName} hover>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600} sx={{ direction: 'ltr' }}>{c.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{c.description}</Typography>
                  </TableCell>
                  <TableCell>{c.operatingSystem}<Typography variant="caption" color="text.secondary" display="block">{c.operatingSystemVersion}</Typography></TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{c.iPv4Address}</TableCell>
                  <TableCell>{ouPath(parentDn(c.distinguishedName))}</TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5}>
                      {c.enabled ? <Chip size="small" color="success" variant="outlined" label={t('users.active')} />
                        : <Chip size="small" label={t('users.disabledOne')} />}
                      {isStale(c) && <Chip size="small" color="warning" variant="outlined" label={t('devices.staleOne')} />}
                    </Stack>
                  </TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(c.lastLogon, i18n.language)}</TableCell>
                  <TableCell align="right">
                    {manage && <IconButton size="small" onClick={e => setMenu({ el: e.currentTarget, pc: c })}><MoreIcon /></IconButton>}
                  </TableCell>
                </TableRow>
              ))}
              {computers.data && rows.length === 0 && <TableRow><TableCell colSpan={7} align="center">{t('common.noResults')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Menu anchorEl={menu?.el} open={!!menu} onClose={() => setMenu(null)}>
        {menu && !menu.pc.enabled && (
          <MenuItem onClick={() => { run.mutate({ kind: 'enable', pc: menu.pc }); setMenu(null) }}>
            <ListItemIcon><CheckIcon /></ListItemIcon>{t('users.action.enable')}
          </MenuItem>
        )}
        {menu?.pc.enabled && (
          <MenuItem onClick={() => { setAction({ kind: 'disable', pc: menu.pc }); setMenu(null) }}>
            <ListItemIcon><BlockIcon /></ListItemIcon>{t('users.action.disable')}
          </MenuItem>
        )}
        <MenuItem onClick={() => { if (menu) setAction({ kind: 'move', pc: menu.pc }); setMenu(null) }}>
          <ListItemIcon><MoveIcon /></ListItemIcon>{t('users.action.move')}
        </MenuItem>
        <MenuItem sx={{ color: 'error.main' }} onClick={() => { if (menu) setAction({ kind: 'delete', pc: menu.pc }); setMenu(null) }}>
          <ListItemIcon sx={{ color: 'error.main' }}><DeleteIcon /></ListItemIcon>{t('users.action.delete')}
        </MenuItem>
      </Menu>

      <ConfirmDialog open={action?.kind === 'disable' || action?.kind === 'delete'} danger busy={run.isPending}
        title={action ? t(`users.action.${action.kind}`) : ''}
        text={action ? t(`devices.confirm.${action.kind}`, { name: action.pc.name }) : ''}
        onConfirm={() => action && run.mutate(action)} onClose={() => setAction(null)} />

      <Dialog open={action?.kind === 'move'} onClose={() => setAction(null)} maxWidth="xs" fullWidth>
        <DialogTitle>{t('users.action.move')}: {action?.pc.name}</DialogTitle>
        <DialogContent>
          <OuSelect fullWidth sx={{ mt: 1 }} label={t('users.targetOu')} value={target} onChange={setTarget} emptyLabel="—" />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAction(null)}>{t('common.cancel')}</Button>
          <Button variant="contained" disabled={!target || run.isPending} onClick={() => action && run.mutate(action)}>{t('users.action.move')}</Button>
        </DialogActions>
      </Dialog>

      <PrestageDialog open={creating} onClose={() => setCreating(false)} />
    </Stack>
  )
}

function PrestageDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [f, setF] = useState({ name: '', ouDn: '', description: '' })
  const create = useMutation({
    mutationFn: () => api.post('/api/directory/computers', { ...f, ouDn: f.ouDn || null }),
    onSuccess: () => {
      notify(t('devices.created', { name: f.name.toUpperCase() }))
      setF({ name: '', ouDn: '', description: '' })
      void qc.invalidateQueries({ queryKey: ['computers'] })
      onClose()
    },
  })
  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('devices.prestage')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">{t('devices.prestageHelp')}</Alert>
          {create.isError && <Alert severity="error">{create.error.message}</Alert>}
          <TextField autoFocus required label={t('devices.name')} placeholder="SALES-PC01" value={f.name}
            onChange={e => setF({ ...f, name: e.target.value })} slotProps={{ htmlInput: { maxLength: 15, dir: 'ltr' } }} />
          <OuSelect label={t('users.ou')} value={f.ouDn} onChange={dn => setF({ ...f, ouDn: dn })} />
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
