import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Autocomplete, Box, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  IconButton, LinearProgress, MenuItem, Radio, RadioGroup, Stack, Switch, Table, TableBody, TableCell, TableContainer, TableHead,
  TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/CreateNewFolder'
import BuildIcon from '@mui/icons-material/Build'
import LinkOffIcon from '@mui/icons-material/LinkOff'
import {
  api, type HomeFolderSettings, type HomeFolderUser, type HomeSetupResult, type HomeStatus, type Operation,
} from '../../api'
import { ConfirmDialog, QueryError, useNotify } from '../../components/common'
import { OperationDialog } from '../../components/OperationDialog'
import { IdentityInput } from './inputs'

const LETTERS = 'DEFGHIJKLMNOPQRSTUVWXYZ'.split('')
const statusColor: Record<HomeStatus, 'success' | 'default' | 'warning'> = {
  ok: 'success', none: 'default', missingFolder: 'warning', needsRepair: 'warning', elsewhereConfigured: 'warning',
}

/** Private home folders: one folder per user on a hidden share, mapped as a drive letter at sign-in. */
export function HomeFolders({ manage }: { manage: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const settings = useQuery({ queryKey: ['home-settings'], queryFn: () => api.get<HomeFolderSettings>('/api/files/home-folders/settings') })
  const configured = !!settings.data?.root
  const users = useQuery({ queryKey: ['home-folders'], queryFn: () => api.get<HomeFolderUser[]>('/api/files/home-folders'), enabled: configured })
  const [removing, setRemoving] = useState<HomeFolderUser | null>(null)
  const [bulk, setBulk] = useState(false)
  const [opId, setOpId] = useState<string | null>(null)

  const refresh = () => void qc.invalidateQueries({ queryKey: ['home-folders'] })
  const one = useMutation({
    mutationFn: ({ sam, repair }: { sam: string; repair: boolean }) =>
      api.post(`/api/files/home-folders/user?sam=${encodeURIComponent(sam)}&repair=${repair}`),
    onSuccess: (_, v) => { notify(t('homes.created', { sam: v.sam })); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const remove = useMutation({
    mutationFn: (sam: string) => api.post(`/api/files/home-folders/remove?sam=${encodeURIComponent(sam)}`),
    onSuccess: () => { setRemoving(null); notify(t('homes.removed')); refresh() },
    onError: e => { setRemoving(null); notify(e.message, 'error') },
  })

  if (settings.isError) return <QueryError error={settings.error} />
  if (!settings.data) return <LinearProgress />

  return (
    <Stack spacing={2}>
      <SettingsCard settings={settings.data} manage={manage} />
      {configured && (
        <Card>
          <CardContent sx={{ pb: 0 }}>
            <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between">
              <Typography fontWeight={600}>{t('homes.usersTitle')}</Typography>
              {manage && <Button variant="contained" startIcon={<AddIcon />} onClick={() => setBulk(true)}>{t('homes.createFor')}</Button>}
            </Stack>
          </CardContent>
          {(users.isFetching || one.isPending) && <LinearProgress sx={{ mt: 1 }} />}
          {users.isError && <Box sx={{ p: 2 }}><QueryError error={users.error} /></Box>}
          <TableContainer sx={{ maxHeight: 560 }}>
            <Table size="small" stickyHeader>
              <TableHead>
                <TableRow>
                  <TableCell>{t('homes.user')}</TableCell><TableCell>{t('homes.folder')}</TableCell>
                  <TableCell>{t('homes.drive')}</TableCell><TableCell>{t('homes.status')}</TableCell><TableCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {users.data?.map(u => (
                  <TableRow key={u.sam} hover>
                    <TableCell>
                      <Typography variant="body2" fontWeight={600} sx={{ direction: 'ltr', textAlign: 'start' }}>{u.sam}</Typography>
                      <Typography variant="caption" color="text.secondary">{u.name}</Typography>
                    </TableCell>
                    <TableCell sx={{ direction: 'ltr', fontSize: 12 }}>{u.homeDirectory}</TableCell>
                    <TableCell>{u.homeDrive}</TableCell>
                    <TableCell>
                      <Chip size="small" color={statusColor[u.status]} label={t(`homes.st.${u.status}`)} />
                      {u.alsoHasAccess.length > 0 && (
                        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                          {t('homes.alsoHasAccess')}: <Box component="span" sx={{ direction: 'ltr', unicodeBidi: 'isolate' }}>{u.alsoHasAccess.join(', ')}</Box>
                        </Typography>
                      )}
                    </TableCell>
                    <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                      {manage && (u.status === 'none' || u.status === 'missingFolder') && (
                        <Tooltip title={t('homes.create')}><IconButton size="small" disabled={one.isPending}
                          onClick={() => one.mutate({ sam: u.sam, repair: false })}><AddIcon /></IconButton></Tooltip>
                      )}
                      {manage && (u.status === 'needsRepair' || u.status === 'elsewhereConfigured') && (
                        <Tooltip title={t('homes.repair')}><IconButton size="small" disabled={one.isPending}
                          onClick={() => one.mutate({ sam: u.sam, repair: true })}><BuildIcon /></IconButton></Tooltip>
                      )}
                      {manage && u.status !== 'none' && (
                        <Tooltip title={t('homes.remove')}><IconButton size="small" onClick={() => setRemoving(u)}><LinkOffIcon /></IconButton></Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
                {users.data?.length === 0 && <TableRow><TableCell colSpan={5} align="center">{t('homes.noUsers')}</TableCell></TableRow>}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      )}
      {bulk && <BulkDialog users={users.data ?? []} onClose={() => setBulk(false)} onStarted={id => { setBulk(false); setOpId(id) }} />}
      <OperationDialog id={opId} title={t('homes.createFor')} onClose={() => { setOpId(null); refresh() }} />
      <ConfirmDialog open={!!removing} danger busy={remove.isPending} title={t('homes.remove')}
        text={t('homes.removeConfirm', { sam: removing?.sam, path: removing?.homeDirectory })}
        onConfirm={() => removing && remove.mutate(removing.sam)} onClose={() => setRemoving(null)} />
    </Stack>
  )
}

function SettingsCard({ settings, manage }: { settings: HomeFolderSettings; manage: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [f, setF] = useState({ ...settings, root: settings.root ?? 'D:\\Users' })
  const [warnings, setWarnings] = useState<string[]>([])
  const save = useMutation({
    mutationFn: () => api.put<HomeFolderSettings>('/api/files/home-folders/settings', f),
    onSuccess: () => { notify(t('homes.saved')); void qc.invalidateQueries({ queryKey: ['home-settings'] }) },
  })
  const setup = useMutation({
    mutationFn: async () => {
      await api.put<HomeFolderSettings>('/api/files/home-folders/settings', f)
      return api.post<HomeSetupResult>('/api/files/home-folders/setup')
    },
    onSuccess: r => {
      setWarnings(r.warnings)
      notify(t('homes.setupDone', { share: r.share }))
      void qc.invalidateQueries({ queryKey: ['home-settings'] })
      void qc.invalidateQueries({ queryKey: ['home-folders'] })
      void qc.invalidateQueries({ queryKey: ['shares'] })
    },
  })
  const error = save.error ?? setup.error

  return (
    <Card>
      <CardContent>
        <Typography fontWeight={600}>{t('homes.title')}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ my: 1 }}>{t('homes.help', { drive: f.driveLetter })}</Typography>
        {!settings.root && <Alert severity="info" sx={{ mb: 2 }}>{t('homes.notSetUp')}</Alert>}
        {error && <Alert severity="error" sx={{ mb: 2 }}>{error.message}</Alert>}
        {warnings.length > 0 && <Alert severity="warning" sx={{ mb: 2 }}>{warnings.map(w => <div key={w} dir="ltr">{w}</div>)}</Alert>}
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} alignItems={{ md: 'center' }}>
          <TextField size="small" label={t('homes.root')} value={f.root} disabled={!manage} sx={{ minWidth: 240 }}
            onChange={e => setF({ ...f, root: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField size="small" label={t('homes.shareName')} value={f.shareName} disabled={!manage} sx={{ width: 200 }}
            onChange={e => setF({ ...f, shareName: e.target.value })} slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField select size="small" label={t('homes.drive')} value={f.driveLetter} disabled={!manage} sx={{ width: 150 }}
            onChange={e => setF({ ...f, driveLetter: e.target.value })}
            slotProps={{ select: { renderValue: v => <bdi>{String(v)}:</bdi> } }}>
            {LETTERS.map(l => <MenuItem key={l} value={l}><bdi>{l}:</bdi></MenuItem>)}
          </TextField>
          <FormControlLabel label={t('homes.autoCreate')} control={
            <Switch checked={f.autoCreate} disabled={!manage} onChange={e => setF({ ...f, autoCreate: e.target.checked })} />} />
        </Stack>
        {manage && (
          <Stack direction="row" spacing={1} sx={{ mt: 2 }}>
            <Button variant="contained" disabled={!f.root || setup.isPending} onClick={() => setup.mutate()}>{t('homes.setup')}</Button>
            <Button disabled={!f.root || save.isPending || !settings.root} onClick={() => save.mutate()}>{t('common.save')}</Button>
          </Stack>
        )}
        {(save.isPending || setup.isPending) && <LinearProgress sx={{ mt: 1 }} />}
      </CardContent>
    </Card>
  )
}

function BulkDialog({ users, onClose, onStarted }: { users: HomeFolderUser[]; onClose: () => void; onStarted: (opId: string) => void }) {
  const { t } = useTranslation()
  const [mode, setMode] = useState<'users' | 'group'>('users')
  const [picked, setPicked] = useState<string[]>([])
  const [group, setGroup] = useState('')
  const start = useMutation({
    mutationFn: () => api.post<Operation>('/api/files/home-folders/provision', mode === 'users' ? { users: picked } : { group }),
    onSuccess: op => onStarted(op.id),
  })
  const ready = mode === 'users' ? picked.length > 0 : !!group.trim()

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('homes.createFor')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {start.isError && <Alert severity="error">{start.error.message}</Alert>}
          <RadioGroup row value={mode} onChange={e => setMode(e.target.value as 'users' | 'group')}>
            <FormControlLabel value="users" control={<Radio />} label={t('homes.pickUsers')} />
            <FormControlLabel value="group" control={<Radio />} label={t('homes.pickGroup')} />
          </RadioGroup>
          {mode === 'users' ? (
            <Autocomplete multiple options={users.map(u => u.sam)} value={picked} onChange={(_, v) => setPicked(v)}
              getOptionLabel={o => { const u = users.find(x => x.sam === o); return u?.name && u.name !== o ? `${o} (${u.name})` : o }}
              renderInput={p => <TextField {...p} size="small" label={t('homes.users')} slotProps={{ htmlInput: { ...p.inputProps, dir: 'ltr' } }} />} />
          ) : (
            <IdentityInput label={t('homes.group')} value={group} onChange={setGroup} />
          )}
          <Typography variant="caption" color="text.secondary">{t('homes.bulkHelp')}</Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!ready || start.isPending} onClick={() => start.mutate()}>{t('homes.start')}</Button>
      </DialogActions>
    </Dialog>
  )
}
