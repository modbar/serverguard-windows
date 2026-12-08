import { useState, type ChangeEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Divider, FormControlLabel, Grid,
  IconButton, LinearProgress, List, ListItem, ListItemIcon, ListItemText, Skeleton, Stack, Step, StepContent, StepLabel,
  Stepper, Table, TableBody, TableCell, TableHead, TableRow, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import CheckIcon from '@mui/icons-material/CheckCircle'
import WarningIcon from '@mui/icons-material/Warning'
import ErrorIcon from '@mui/icons-material/Error'
import RestartIcon from '@mui/icons-material/RestartAlt'
import AddIcon from '@mui/icons-material/CreateNewFolder'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import FolderIcon from '@mui/icons-material/Folder'
import RefreshIcon from '@mui/icons-material/Refresh'
import type { Me } from '../api'
import { api, ouPath, withId, type CheckState, type DomainStatus, type Operation, type OrganizationalUnit } from '../api'
import { can } from '../perm'
import { ConfirmDialog, OuSelect, QueryError, useNotify, useOus } from '../components/common'
import { DcHealth } from '../components/DcHealth'

export function Domain({ me }: { me: Me }) {
  const { t } = useTranslation()
  const status = useQuery({ queryKey: ['domain-status'], queryFn: () => api.get<DomainStatus>('/api/domain/status') })
  const [opId, setOpId] = useState<string | null>(null)
  const admin = can(me.roles, 'manageDomain')

  return (
    <Stack spacing={3}>
      <Stack direction="row" alignItems="center" justifyContent="space-between">
        <Typography variant="h5" fontWeight={700}>{t('nav.domain')}</Typography>
        <Tooltip title={t('common.refresh')}>
          <IconButton onClick={() => status.refetch()} disabled={status.isFetching}><RefreshIcon /></IconButton>
        </Tooltip>
      </Stack>
      {status.isFetching && <LinearProgress />}
      {status.isError && <QueryError error={status.error} />}
      {status.isPending && <Skeleton variant="rounded" height={160} />}
      {status.data && (
        <>
          <ServerCard s={status.data} admin={admin} />
          {opId && <OperationPanel id={opId} admin={admin} onClose={() => { setOpId(null); void status.refetch() }} />}
          {status.data.isDomainController && status.data.domain
            ? <>
                <DomainInfoCard s={status.data} />
                <DcHealth admin={admin} />
                <Departments me={me} />
              </>
            : status.data.domainError
              ? <Alert severity="warning">{status.data.domainError}</Alert>
              : admin
                ? <SetupWizard s={status.data} busy={!!opId} onStarted={setOpId} />
                : <Alert severity="info">{t('domain.noDomainReadOnly')}</Alert>}
        </>
      )}
    </Stack>
  )
}

function ServerCard({ s, admin }: { s: DomainStatus; admin: boolean }) {
  const { t } = useTranslation()
  const [restart, setRestart] = useState(false)
  const role = s.isDomainController ? t('domain.roleDc') : s.partOfDomain ? t('domain.roleMember') : t('domain.roleStandalone')
  return (
    <Card>
      <CardContent>
        <Grid container spacing={2}>
          <Info label={t('dashboard.server')} value={s.computerName} />
          <Info label={t('dashboard.os')} value={s.operatingSystem ?? '—'} />
          <Info label={t('domain.role')} value={<Chip size="small" color={s.isDomainController ? 'success' : 'default'} label={role} />} />
          <Info label={t('dashboard.domain')} value={s.domain?.dnsRoot ?? s.joinedDomain ?? '—'} />
        </Grid>
        {s.rebootPending && (
          <Alert severity="warning" sx={{ mt: 2 }} action={admin &&
            <Button color="inherit" startIcon={<RestartIcon />} onClick={() => setRestart(true)}>{t('domain.restartNow')}</Button>}>
            {t('domain.rebootPending')}
          </Alert>
        )}
        <RestartDialog open={restart} onClose={() => setRestart(false)} />
      </CardContent>
    </Card>
  )
}

function Info({ label, value }: { label: string; value: ReactNode }) {
  return (
    <Grid size={{ xs: 12, sm: 6, md: 3 }}>
      <Typography variant="caption" color="text.secondary">{label}</Typography>
      <Box sx={{ fontWeight: 600, wordBreak: 'break-word' }}>{value}</Box>
    </Grid>
  )
}

function RestartDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const restart = useMutation({
    mutationFn: () => api.post('/api/domain/restart'),
    onSuccess: () => { notify(t('domain.restarting'), 'info'); onClose() },
    onError: e => notify(e.message, 'error'),
  })
  return (
    <ConfirmDialog open={open} danger busy={restart.isPending} title={t('domain.restartNow')} text={t('domain.restartConfirm')}
      onConfirm={() => restart.mutate()} onClose={onClose} />
  )
}

const stateIcon = (s: CheckState) =>
  s === 'ok' ? <CheckIcon color="success" /> : s === 'warning' ? <WarningIcon color="warning" /> : <ErrorIcon color="error" />

// ---------------- Setup wizard (no domain yet) ----------------

function SetupWizard({ s, busy, onStarted }: { s: DomainStatus; busy: boolean; onStarted: (id: string) => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const blocking = s.checks.filter(c => c.state === 'failed' && c.key !== 'rebootPending')
  const roleStep = s.adRoleInstalled === true ? 1 : 0
  const [mode, setMode] = useState<'forest' | 'replica'>('forest')

  const installRole = useMutation({
    mutationFn: () => api.post<Operation>('/api/domain/role'),
    onSuccess: op => onStarted(op.id),
    onError: e => notify(e.message, 'error'),
  })

  return (
    <Grid container spacing={2}>
      <Grid size={{ xs: 12, md: 5 }}>
        <Card sx={{ height: '100%' }}>
          <CardContent>
            <Typography variant="subtitle1" fontWeight={600}>{t('domain.prereqs')}</Typography>
            <List dense>
              {s.checks.map(c => (
                <ListItem key={c.key} disableGutters>
                  <ListItemIcon sx={{ minWidth: 36 }}>{stateIcon(c.state)}</ListItemIcon>
                  <ListItemText primary={t(`domain.check.${c.key}`)}
                    secondary={c.state !== 'ok' ? t(`domain.hint.${c.key}`, { detail: c.detail ?? '' }) : c.detail} />
                </ListItem>
              ))}
            </List>
            {s.checks.some(c => c.key === 'computerName' && c.state !== 'ok') && <RenameForm current={s.computerName} />}
            <Divider sx={{ my: 1 }} />
            <Typography variant="caption" color="text.secondary">{t('domain.network')}</Typography>
            {s.network.map(n => (
              <Typography key={n.alias} variant="body2" sx={{ direction: 'ltr', textAlign: 'start' }}>
                {n.alias}: {n.addresses.join(', ')} {n.dhcp ? '(DHCP)' : '(static)'} — DNS {n.dnsServers.join(', ') || '—'}
              </Typography>
            ))}
          </CardContent>
        </Card>
      </Grid>

      <Grid size={{ xs: 12, md: 7 }}>
        <Card>
          <CardContent>
            <Typography variant="subtitle1" fontWeight={600} gutterBottom>{t('domain.setupTitle')}</Typography>
            {!s.isServer && <Alert severity="error" sx={{ mb: 2 }}>{t('domain.notServer')}</Alert>}
            {blocking.length > 0 && s.isServer && <Alert severity="warning" sx={{ mb: 2 }}>{t('domain.fixPrereqs')}</Alert>}
            <Stepper orientation="vertical" activeStep={roleStep}>
              <Step>
                <StepLabel>{t('domain.stepRole')}</StepLabel>
                <StepContent>
                  <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('domain.stepRoleHelp')}</Typography>
                  <Button variant="contained" disabled={busy || installRole.isPending || !s.isServer} onClick={() => installRole.mutate()}>
                    {t('domain.installRole')}
                  </Button>
                </StepContent>
              </Step>
              <Step>
                <StepLabel>{t('domain.stepPromote')}</StepLabel>
                <StepContent>
                  <ToggleButtonGroup exclusive size="small" value={mode} onChange={(_, v) => v && setMode(v)} sx={{ mb: 2 }}>
                    <ToggleButton value="forest">{t('domain.modeForest')}</ToggleButton>
                    <ToggleButton value="replica">{t('domain.modeReplica')}</ToggleButton>
                  </ToggleButtonGroup>
                  {mode === 'forest'
                    ? <PromoteForm kind="forest" disabled={busy || blocking.length > 0} onStarted={onStarted} />
                    : <PromoteForm kind="replica" disabled={busy || blocking.length > 0} onStarted={onStarted} />}
                </StepContent>
              </Step>
              <Step><StepLabel>{t('domain.stepRestart')}</StepLabel></Step>
            </Stepper>
          </CardContent>
        </Card>
      </Grid>
    </Grid>
  )
}

function RenameForm({ current }: { current: string }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [name, setName] = useState('')
  const rename = useMutation({
    mutationFn: () => api.post('/api/domain/rename', { newName: name }),
    onSuccess: () => notify(t('domain.renamed', { name: name.toUpperCase() })),
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
      <TextField size="small" label={t('domain.newName')} placeholder="DC01" value={name} onChange={e => setName(e.target.value)}
        helperText={`${t('domain.currentName')}: ${current}`} slotProps={{ htmlInput: { maxLength: 15, dir: 'ltr' } }} />
      <Button variant="outlined" disabled={!name || rename.isPending} onClick={() => rename.mutate()} sx={{ alignSelf: 'flex-start' }}>
        {t('domain.rename')}
      </Button>
    </Stack>
  )
}

function PromoteForm({ kind, disabled, onStarted }: { kind: 'forest' | 'replica'; disabled: boolean; onStarted: (id: string) => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [f, setF] = useState({ domainName: '', netBiosName: '', adminUser: '', adminPassword: '', safeModePassword: '', confirm: '', siteName: '' })
  const [readOnly, setReadOnly] = useState(false)
  const set = (k: keyof typeof f) => (e: ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value })
  const [confirmOpen, setConfirmOpen] = useState(false)
  const mismatch = f.confirm.length > 0 && f.confirm !== f.safeModePassword

  const suggestNetBios = (domain: string) => domain.split('.')[0]?.toUpperCase().slice(0, 15) ?? ''

  const run = useMutation({
    mutationFn: (test: boolean) => api.post<Operation>(`/api/domain/${kind}?test=${test}`, kind === 'forest'
      ? { domainName: f.domainName, netBiosName: f.netBiosName || suggestNetBios(f.domainName), safeModePassword: f.safeModePassword }
      : { domainName: f.domainName, adminUser: f.adminUser, adminPassword: f.adminPassword, safeModePassword: f.safeModePassword, readOnly, siteName: f.siteName || null }),
    onSuccess: op => { setConfirmOpen(false); onStarted(op.id) },
    onError: e => { setConfirmOpen(false); notify(e.message, 'error') },
  })

  const ready = f.domainName && f.safeModePassword && f.safeModePassword === f.confirm &&
    (kind === 'forest' || (f.adminUser && f.adminPassword && (!readOnly || f.siteName)))

  return (
    <Stack spacing={2}>
      <TextField label={t('domain.domainName')} placeholder="corp.example.com" value={f.domainName} onChange={set('domainName')}
        helperText={kind === 'forest' ? t('domain.domainNameHelp') : undefined} slotProps={{ htmlInput: { dir: 'ltr' } }} />
      {kind === 'forest' && (
        <TextField label={t('domain.netbios')} placeholder={suggestNetBios(f.domainName) || 'CORP'} value={f.netBiosName}
          onChange={set('netBiosName')} slotProps={{ htmlInput: { maxLength: 15, dir: 'ltr' } }} />
      )}
      {kind === 'replica' && (
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <TextField fullWidth label={t('domain.adminUser')} placeholder="CORP\Administrator" value={f.adminUser} onChange={set('adminUser')}
            slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <TextField fullWidth type="password" label={t('domain.adminPassword')} value={f.adminPassword} onChange={set('adminPassword')} />
        </Stack>
      )}
      {kind === 'replica' && (
        <Stack spacing={1}>
          <FormControlLabel control={<Checkbox checked={readOnly} onChange={e => setReadOnly(e.target.checked)} />} label={t('dc.rodc')} />
          {readOnly && <Alert severity="info">{t('dc.rodcHelp')}</Alert>}
          <TextField label={t('dc.site')} value={f.siteName} onChange={set('siteName')} required={readOnly} placeholder="Alex-Branch"
            helperText={t('dc.siteHelp')} slotProps={{ htmlInput: { dir: 'ltr' } }} />
        </Stack>
      )}
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
        <TextField fullWidth type="password" label={t('domain.dsrm')} value={f.safeModePassword} onChange={set('safeModePassword')}
          helperText={t('domain.dsrmHelp')} />
        <TextField fullWidth type="password" label={t('domain.confirmPassword')} value={f.confirm} onChange={set('confirm')}
          error={mismatch} helperText={mismatch ? t('domain.mismatch') : ' '} />
      </Stack>
      <Stack direction="row" spacing={1}>
        <Button variant="outlined" disabled={disabled || !ready || run.isPending} onClick={() => run.mutate(true)}>
          {t('domain.test')}
        </Button>
        <Button variant="contained" disabled={disabled || !ready || run.isPending} onClick={() => setConfirmOpen(true)}>
          {kind === 'forest' ? t('domain.createForest') : t('domain.promote')}
        </Button>
      </Stack>
      <ConfirmDialog open={confirmOpen} busy={run.isPending} title={kind === 'forest' ? t('domain.createForest') : t('domain.promote')}
        text={t('domain.promoteConfirm', { domain: f.domainName })} onConfirm={() => run.mutate(false)} onClose={() => setConfirmOpen(false)} />
    </Stack>
  )
}

// ---------------- Background operation progress ----------------

function OperationPanel({ id, admin, onClose }: { id: string; admin: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const [restart, setRestart] = useState(false)
  const op = useQuery({
    queryKey: ['operation', id],
    queryFn: () => api.get<Operation>(`/api/operations/${id}`),
    refetchInterval: q => (q.state.data?.status === 'running' ? 3000 : false),
  })
  const d = op.data
  return (
    <Card sx={{ borderColor: d?.status === 'failed' ? 'error.main' : d?.status === 'succeeded' ? 'success.main' : 'primary.main' }}>
      <CardContent>
        <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
          <Typography variant="subtitle1" fontWeight={600}>{d ? t(`domain.op.${d.kind}`, { defaultValue: d.kind }) : '…'}</Typography>
          {d && <Chip size="small" label={t(`domain.opStatus.${d.status}`)}
            color={d.status === 'succeeded' ? 'success' : d.status === 'failed' ? 'error' : 'primary'} />}
        </Stack>
        {d?.status === 'running' && <LinearProgress sx={{ mb: 1 }} />}
        <Box component="pre" sx={{
          m: 0, p: 1.5, maxHeight: 280, overflow: 'auto', bgcolor: 'action.hover', borderRadius: 1,
          fontSize: 12, fontFamily: 'Consolas, monospace', direction: 'ltr', textAlign: 'left', whiteSpace: 'pre-wrap',
        }}>
          {d?.log.join('\n')}
        </Box>
        {d && d.status !== 'running' && (
          <Stack direction="row" spacing={1} sx={{ mt: 2 }}>
            {d.rebootRequired && admin && (
              <Button variant="contained" color="warning" startIcon={<RestartIcon />} onClick={() => setRestart(true)}>
                {t('domain.restartNow')}
              </Button>
            )}
            <Button onClick={onClose}>{t('common.close')}</Button>
          </Stack>
        )}
        {d?.rebootRequired && <Alert severity="info" sx={{ mt: 2 }}>{t('domain.afterRestart')}</Alert>}
        <RestartDialog open={restart} onClose={() => setRestart(false)} />
      </CardContent>
    </Card>
  )
}

// ---------------- Existing domain ----------------

function DomainInfoCard({ s }: { s: DomainStatus }) {
  const { t } = useTranslation()
  const d = s.domain!
  return (
    <Card>
      <CardContent>
        <Typography variant="subtitle1" fontWeight={600} gutterBottom>{t('domain.info')}</Typography>
        <Grid container spacing={2}>
          <Info label={t('domain.domainName')} value={d.dnsRoot} />
          <Info label={t('domain.netbios')} value={d.netBiosName} />
          <Info label={t('domain.domainMode')} value={d.domainMode ?? '—'} />
          <Info label={t('domain.forestMode')} value={d.forestMode ?? '—'} />
          <Info label="PDC Emulator" value={d.pdcEmulator ?? '—'} />
          <Info label="RID Master" value={d.ridMaster ?? '—'} />
          <Info label="Schema Master" value={d.schemaMaster ?? '—'} />
          <Info label="Domain Naming Master" value={d.domainNamingMaster ?? '—'} />
        </Grid>
        <Typography variant="subtitle2" sx={{ mt: 3, mb: 1 }}>{t('domain.controllers')}</Typography>
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('domain.host')}</TableCell><TableCell>IP</TableCell><TableCell>{t('domain.site')}</TableCell>
                <TableCell>{t('dashboard.os')}</TableCell><TableCell>GC</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {d.domainControllers.map(dc => (
                <TableRow key={dc.hostName}>
                  <TableCell sx={{ direction: 'ltr' }}>{dc.hostName}{dc.isReadOnly && ' (RODC)'}</TableCell>
                  <TableCell>{dc.iPv4Address}</TableCell>
                  <TableCell>{dc.site}</TableCell>
                  <TableCell>{dc.operatingSystem}</TableCell>
                  <TableCell>{dc.isGlobalCatalog ? '✓' : ''}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {d.domainControllers.length < 2 && <Alert severity="warning" sx={{ mt: 2 }}>{t('domain.singleDc')}</Alert>}
      </CardContent>
    </Card>
  )
}

function Departments({ me }: { me: Me }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const ous = useOus()
  const manage = can(me.roles, 'manageDirectory')
  const [adding, setAdding] = useState(false)
  const [deleting, setDeleting] = useState<OrganizationalUnit | null>(null)

  const del = useMutation({
    mutationFn: (dn: string) => api.del(withId('/api/directory/ous', dn)),
    onSuccess: () => { notify(t('ous.deleted')); setDeleting(null); void qc.invalidateQueries({ queryKey: ['ous'] }) },
    onError: e => { notify(e.message, 'error'); setDeleting(null) },
  })

  const sorted = [...(ous.data ?? [])].sort((a, b) => ouPath(a.distinguishedName).localeCompare(ouPath(b.distinguishedName)))

  return (
    <Card>
      <CardContent>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Box>
            <Typography variant="subtitle1" fontWeight={600}>{t('ous.title')}</Typography>
            <Typography variant="body2" color="text.secondary">{t('ous.help')}</Typography>
          </Box>
          {manage && <Button startIcon={<AddIcon />} variant="contained" onClick={() => setAdding(true)}>{t('ous.add')}</Button>}
        </Stack>
        {ous.isError && <Box sx={{ mt: 2 }}><QueryError error={ous.error} /></Box>}
        {ous.isPending && <Skeleton height={80} />}
        <List dense>
          {sorted.map(o => {
            const depth = (o.distinguishedName.match(/(^|,)OU=/gi)?.length ?? 1) - 1
            return (
              <ListItem key={o.distinguishedName} sx={{ ps: 2 + depth * 3 }}
                secondaryAction={manage && (
                  <Tooltip title={t('common.delete')}>
                    <IconButton edge="end" onClick={() => setDeleting(o)}><DeleteIcon /></IconButton>
                  </Tooltip>
                )}>
                <ListItemIcon sx={{ minWidth: 36 }}><FolderIcon color="primary" /></ListItemIcon>
                <ListItemText primary={o.name} secondary={o.description} />
              </ListItem>
            )
          })}
          {ous.data?.length === 0 && <Typography color="text.secondary" sx={{ p: 2 }}>{t('ous.empty')}</Typography>}
        </List>
      </CardContent>
      <NewOuDialog open={adding} onClose={() => setAdding(false)} />
      <ConfirmDialog open={!!deleting} danger busy={del.isPending} title={t('ous.deleteTitle')}
        text={t('ous.deleteConfirm', { name: deleting?.name })} onConfirm={() => deleting && del.mutate(deleting.distinguishedName)}
        onClose={() => setDeleting(null)} />
    </Card>
  )
}

function NewOuDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [f, setF] = useState({ name: '', parentDn: '', description: '' })
  const create = useMutation({
    mutationFn: () => api.post('/api/directory/ous', f),
    onSuccess: () => {
      notify(t('ous.created', { name: f.name }))
      setF({ name: '', parentDn: '', description: '' })
      void qc.invalidateQueries({ queryKey: ['ous'] })
      onClose()
    },
  })
  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('ous.add')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {create.isError && <Alert severity="error">{create.error.message}</Alert>}
          <TextField autoFocus label={t('ous.name')} placeholder={t('ous.namePlaceholder')} value={f.name}
            onChange={e => setF({ ...f, name: e.target.value })} />
          <OuSelect label={t('ous.parent')} value={f.parentDn} onChange={dn => setF({ ...f, parentDn: dn })} emptyLabel={t('ous.root')} />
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
