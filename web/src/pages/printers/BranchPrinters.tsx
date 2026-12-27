import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, IconButton, LinearProgress,
  MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import DeleteIcon from '@mui/icons-material/Delete'
import {
  api, type AdGroup, type PrinterAssignment, type PrinterBranch, type PrinterDriverInfo, type PrinterOverview, type PrinterView,
} from '../../api'
import { ConfirmDialog, OuSelect, QueryError, fmtDate, useNotify } from '../../components/common'

const KINDS = ['branch', 'computer', 'computerGroup', 'user', 'userGroup', 'userOu', 'everyone'] as const
type Kind = typeof KINDS[number]
const normalize = (k: string) => (k === 'group' ? 'userGroup' : k === 'ou' ? 'userOu' : k)
const sameUnc = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

/** Printers grouped by branch: create on the print server, register existing shares, assign, deploy with Group Policy. */
export function BranchPrinters() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [server, setServer] = useState('')
  const [serverInput, setServerInput] = useState('')
  const q = useQuery({ queryKey: ['printers', server], queryFn: () => api.get<PrinterOverview>(`/api/printers${server ? `?server=${encodeURIComponent(server)}` : ''}`) })
  const [drivers, setDrivers] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [create, setCreate] = useState<string | null | undefined>(undefined) // branch id, null = General, undefined = closed
  const [register, setRegister] = useState<string | null | undefined>(undefined)
  const [assignTo, setAssignTo] = useState<PrinterView | null>(null)
  const [deleting, setDeleting] = useState<PrinterView | null>(null)
  useEffect(() => { if (q.data) setDrivers(q.data.allowServerDrivers) }, [q.data])
  const refresh = () => qc.invalidateQueries({ queryKey: ['printers'] })
  const fail = (e: Error) => notify(e.message, 'error')
  const unassign = useMutation({ mutationFn: (id: string) => api.del(`/api/printers/assignments/${id}`), onSuccess: refresh, onError: fail })
  const move = useMutation({
    mutationFn: (v: { unc: string; branchId: string | null }) => api.post('/api/printers/register', v), onSuccess: refresh, onError: fail,
  })
  const deploy = useMutation({
    mutationFn: () => api.post('/api/printers/deploy', { allowServerDrivers: drivers }),
    onSuccess: () => { setConfirm(false); notify(t('net.pr.deployed')); refresh() }, onError: e => { setConfirm(false); fail(e) },
  })
  const gpupdate = useMutation({
    mutationFn: (branchId: string | null) => api.post<{ queued: number; failed: number }>('/api/printers/refresh', { branchId }),
    onSuccess: r => notify(t('net.pr.refreshed', { count: r.queued })), onError: fail,
  })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  const sections: (PrinterBranch | null)[] = [...d.branches, null]
  const branchName = (id?: string) => d.branches.find(b => b.id === id)?.name

  return (
    <Stack spacing={2}>
      <Alert severity="info">{t('net.pr.help')}</Alert>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField size="small" label={t('net.pr.server')} placeholder={d.printServer} value={serverInput} onChange={e => setServerInput(e.target.value)} inputProps={{ dir: 'ltr' }} />
        <Button onClick={() => setServer(serverInput.trim())}>{t('common.refresh')}</Button>
        {!d.local && <Chip size="small" color="warning" label={t('net.pr.remoteServer')} />}
      </Stack>
      {d.error && <Alert severity="warning">{d.error}</Alert>}
      <Typography variant="caption" color="text.secondary">{t('net.pr.statusNote')}</Typography>

      {sections.map(b => {
        const printers = d.printers.filter(p => (p.branchId ?? null) === (b?.id ?? null))
        return (
          <Card key={b?.id ?? 'general'} variant="outlined"><CardContent><Stack spacing={1.5}>
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Typography variant="h6" sx={{ flexGrow: 1 }}>{b ? b.name : t('net.pr.general')}</Typography>
              {d.local && <Button size="small" variant="outlined" onClick={() => setCreate(b?.id ?? null)}>{t('net.pr.addPrinter')}</Button>}
              <Button size="small" onClick={() => setRegister(b?.id ?? null)}>{t('net.pr.addExisting')}</Button>
              {b && <Button size="small" disabled={gpupdate.isPending} onClick={() => gpupdate.mutate(b.id)}>{t('net.pr.refreshNow')}</Button>}
            </Stack>
            {b && !b.hasOu && <Alert severity="warning">{t('net.pr.noOu')}</Alert>}
            {b === null && <Typography variant="caption" color="text.secondary">{t('net.pr.generalHelp')}</Typography>}
            {printers.length === 0 ? <Typography color="text.secondary">{t('net.pr.noPrinters')}</Typography> : (
              <Table size="small">
                <TableHead><TableRow>
                  <TableCell>{t('net.name')}</TableCell><TableCell>UNC</TableCell><TableCell>{t('net.pr.driver')}</TableCell><TableCell>{t('net.pr.status')}</TableCell>
                  <TableCell>{t('net.pr.branch')}</TableCell><TableCell>{t('net.pr.target')}</TableCell><TableCell />
                </TableRow></TableHead>
                <TableBody>
                  {printers.map(p => {
                    const mine = d.assignments.filter(a => sameUnc(a.unc, p.unc))
                    const canAssign = !b || b.hasOu
                    return (
                      <TableRow key={p.unc}>
                        <TableCell>
                          {p.name}
                          {p.managed && <Chip size="small" sx={{ mx: 0.5 }} label={t('net.pr.managed')} />}
                          {p.managed && !p.onServer && <Chip size="small" sx={{ mx: 0.5 }} variant="outlined" label={t('net.pr.notOnServer')} />}
                        </TableCell>
                        <TableCell dir="ltr">{p.unc}</TableCell>
                        <TableCell>{p.driver}</TableCell>
                        <TableCell>{p.status}</TableCell>
                        <TableCell>
                          <TextField select size="small" variant="standard" value={p.branchId ?? ''} sx={{ minWidth: 110 }}
                            onChange={e => move.mutate({ unc: p.unc, branchId: e.target.value || null })}>
                            <MenuItem value="">{t('net.pr.general')}</MenuItem>
                            {d.branches.map(x => <MenuItem key={x.id} value={x.id}>{x.name}</MenuItem>)}
                          </TextField>
                        </TableCell>
                        <TableCell>
                          <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                            {mine.map(a => (
                              <Chip key={a.id} size="small" color={a.default ? 'primary' : 'default'} onDelete={() => unassign.mutate(a.id)}
                                label={describe(a, t, branchName) + (a.default ? ` · ${t('net.pr.isDefault')}` : '')} />
                            ))}
                            {canAssign && <Button size="small" onClick={() => setAssignTo(p)}>{t('net.pr.give')}</Button>}
                          </Stack>
                        </TableCell>
                        <TableCell>{p.id && <IconButton size="small" aria-label={t('common.delete')} onClick={() => setDeleting(p)}><DeleteIcon /></IconButton>}</TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            )}
          </Stack></CardContent></Card>
        )
      })}

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('net.pr.deploy')}</Typography>
        <Typography variant="body2" color="text.secondary">{t('net.pr.assignNote')}</Typography>
        <FormControlLabel control={<Checkbox checked={drivers} onChange={e => setDrivers(e.target.checked)} />} label={t('net.pr.drivers')} />
        <Alert severity={drivers ? 'warning' : 'info'}>{drivers ? t('net.pr.driversOn') : t('net.pr.driversOff')}</Alert>
        <Stack direction="row" spacing={2} alignItems="center" flexWrap="wrap" useFlexGap>
          <Button variant="contained" disabled={deploy.isPending} onClick={() => setConfirm(true)}>{t('net.pr.deploy')}</Button>
          <Button disabled={gpupdate.isPending} onClick={() => gpupdate.mutate(null)}>{t('net.pr.refreshAll')}</Button>
          {d.deployedUtc && <Typography variant="body2" color="text.secondary">{t('net.pr.lastDeploy', { at: fmtDate(d.deployedUtc, i18n.language) })}</Typography>}
        </Stack>
      </Stack></CardContent></Card>

      <ConfirmDialog open={confirm} title={t('net.pr.deploy')} text={t('net.pr.deployConfirm')} busy={deploy.isPending}
        onConfirm={() => deploy.mutate()} onClose={() => setConfirm(false)} />
      {create !== undefined && <CreateDialog branch={d.branches.find(b => b.id === create) ?? null} onClose={() => setCreate(undefined)} onDone={refresh} />}
      {register !== undefined && <RegisterDialog branchId={register} branches={d.branches} onClose={() => setRegister(undefined)} onDone={refresh} />}
      {assignTo && <AssignDialog printer={assignTo} overview={d} onClose={() => setAssignTo(null)} onDone={refresh} />}
      {deleting && <DeleteDialog printer={deleting} local={d.local} onClose={() => setDeleting(null)} onDone={refresh} />}
    </Stack>
  )
}

function describe(a: PrinterAssignment, t: (k: string) => string, branchName: (id?: string) => string | undefined) {
  const kind = normalize(a.target)
  if (kind === 'everyone') return t('net.pr.kind.everyone')
  const who = kind === 'branch' ? branchName(a.targetBranch) ?? a.targetName : a.targetName ?? a.targetDn
  return `${t(`net.pr.kind.${kind}`)}: ${who ?? ''}`
}

function CreateDialog({ branch, onClose, onDone }: { branch: PrinterBranch | null; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const drivers = useQuery({ queryKey: ['printer-drivers'], queryFn: () => api.get<PrinterDriverInfo[]>('/api/printers/drivers') })
  const [v, setV] = useState({ name: '', host: '', driver: '', infPath: '', shareName: '', location: '', comment: '' })
  const [useInf, setUseInf] = useState(false)
  const save = useMutation({
    mutationFn: () => api.post('/api/printers', {
      branchId: branch?.id ?? null, name: v.name, host: v.host, driver: v.driver, infPath: useInf ? v.infPath : null,
      shareName: v.shareName || null, location: v.location || null, comment: v.comment || null,
    }),
    onSuccess: () => { notify(t('net.pr.created')); onDone(); onClose() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('net.pr.addPrinter')}{branch ? ` · ${branch.name}` : ''}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
        <TextField label={t('net.name')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} required />
        <TextField label={t('net.pr.host')} value={v.host} onChange={e => setV({ ...v, host: e.target.value })} inputProps={{ dir: 'ltr' }} required
          helperText={t('net.pr.hostHelp')} />
        <FormControlLabel control={<Checkbox checked={useInf} onChange={e => setUseInf(e.target.checked)} />} label={t('net.pr.newDriver')} />
        {useInf ? (
          <>
            <TextField label={t('net.pr.driverName')} value={v.driver} onChange={e => setV({ ...v, driver: e.target.value })} required />
            <TextField label={t('net.pr.infPath')} value={v.infPath} onChange={e => setV({ ...v, infPath: e.target.value })} inputProps={{ dir: 'ltr' }}
              placeholder="C:\Drivers\HP\hpcu.inf" helperText={t('net.pr.infHelp')} required />
          </>
        ) : (
          <TextField select label={t('net.pr.driver')} value={v.driver} onChange={e => setV({ ...v, driver: e.target.value })} required>
            {(drivers.data ?? []).map(x => <MenuItem key={x.name} value={x.name}>{x.name}</MenuItem>)}
          </TextField>
        )}
        <TextField label={t('net.pr.shareName')} value={v.shareName} onChange={e => setV({ ...v, shareName: e.target.value })} placeholder={v.name} />
        <TextField label={t('net.pr.location')} value={v.location} onChange={e => setV({ ...v, location: e.target.value })} placeholder={branch?.name} />
        <TextField label={t('net.pr.comment')} value={v.comment} onChange={e => setV({ ...v, comment: e.target.value })} />
        <Typography variant="caption" color="text.secondary">{t('net.pr.directHelp')}</Typography>
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!v.name || !v.host || !v.driver || useInf && !v.infPath || save.isPending} onClick={() => save.mutate()}>{t('common.add')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function RegisterDialog({ branchId, branches, onClose, onDone }: { branchId: string | null; branches: PrinterBranch[]; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [unc, setUnc] = useState('')
  const [branch, setBranch] = useState(branchId ?? '')
  const save = useMutation({
    mutationFn: () => api.post('/api/printers/register', { unc: unc.trim(), branchId: branch || null }),
    onSuccess: () => { onDone(); onClose() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('net.pr.addExisting')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
        <Typography variant="body2" color="text.secondary">{t('net.pr.existingHelp')}</Typography>
        <TextField label="UNC" value={unc} onChange={e => setUnc(e.target.value)} placeholder="\\BRANCH-PC\HP" inputProps={{ dir: 'ltr' }} required />
        <TextField select label={t('net.pr.branch')} value={branch} onChange={e => setBranch(e.target.value)}>
          <MenuItem value="">{t('net.pr.general')}</MenuItem>
          {branches.map(b => <MenuItem key={b.id} value={b.id}>{b.name}</MenuItem>)}
        </TextField>
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!unc.trim() || save.isPending} onClick={() => save.mutate()}>{t('common.add')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function AssignDialog({ printer, overview, onClose, onDone }: { printer: PrinterView; overview: PrinterOverview; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const branch = overview.branches.find(b => b.id === printer.branchId)
  const kinds = KINDS.filter(k => k !== 'branch' || branch)
  const [kind, setKind] = useState<Kind>(branch ? 'branch' : 'userGroup')
  const [targetDn, setTargetDn] = useState('')
  const [targetName, setTargetName] = useState('')
  const [isDefault, setIsDefault] = useState(false)
  const save = useMutation({
    mutationFn: () => api.post('/api/printers/assignments', {
      unc: printer.unc, target: kind, default: isDefault,
      targetDn: ['computerGroup', 'userGroup', 'userOu'].includes(kind) ? targetDn : null,
      targetName: ['computer', 'user'].includes(kind) ? targetName.trim() : null,
      targetBranch: kind === 'branch' ? branch?.id : null,
    }),
    onSuccess: () => { onDone(); onClose() }, onError: e => notify(e.message, 'error'),
  })
  const groupName = groups.data?.find(g => g.distinguishedName === targetDn)?.name
  // Another printer already the default for this very target?
  const otherDefault = isDefault && overview.assignments.some(a => a.default && !sameUnc(a.unc, printer.unc) && normalize(a.target) === kind
    && (kind === 'everyone' || kind === 'branch' && a.targetBranch === branch?.id || kind === 'userOu' && a.targetDn === targetDn
      || ['computerGroup', 'userGroup'].includes(kind) && (a.targetDn === targetDn || a.targetName === groupName)
      || ['computer', 'user'].includes(kind) && a.targetName?.toLowerCase() === targetName.trim().toLowerCase()))
  const ready = kind === 'everyone' || kind === 'branch' || (['computer', 'user'].includes(kind) ? !!targetName.trim() : !!targetDn)
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('net.pr.giveTitle', { name: printer.name })}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
        <TextField select label={t('net.pr.target')} value={kind} onChange={e => { setKind(e.target.value as Kind); setTargetDn(''); setTargetName('') }}>
          {kinds.map(k => <MenuItem key={k} value={k}>{t(`net.pr.kind.${k}`)}{k === 'branch' && branch ? `: ${branch.name}` : ''}</MenuItem>)}
        </TextField>
        <Typography variant="caption" color="text.secondary">{t(`net.pr.kindHelp.${kind}`)}</Typography>
        {(kind === 'computer' || kind === 'user') && (
          <TextField label={t(`net.pr.kind.${kind}`)} value={targetName} onChange={e => setTargetName(e.target.value)} inputProps={{ dir: 'ltr' }}
            placeholder={kind === 'computer' ? 'PC-CAI-01' : 'ahmed'} />
        )}
        {(kind === 'computerGroup' || kind === 'userGroup') && (
          <TextField select label={t(`net.pr.kind.${kind}`)} value={targetDn} onChange={e => setTargetDn(e.target.value)}>
            {(groups.data ?? []).map(g => <MenuItem key={g.distinguishedName} value={g.distinguishedName}>{g.name}</MenuItem>)}
          </TextField>
        )}
        {kind === 'userOu' && <OuSelect value={targetDn} onChange={setTargetDn} label={t('net.pr.kind.userOu')} />}
        {branch && kind !== 'branch' && <Alert severity="info">{t('net.pr.staysInBranch', { branch: branch.name })}</Alert>}
        <FormControlLabel control={<Checkbox checked={isDefault} onChange={e => setIsDefault(e.target.checked)} />} label={t('net.pr.default')} />
        {otherDefault && <Alert severity="warning">{t('net.pr.otherDefault')}</Alert>}
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!ready || save.isPending} onClick={() => save.mutate()}>{t('common.add')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function DeleteDialog({ printer, local, onClose, onDone }: { printer: PrinterView; local: boolean; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [fromServer, setFromServer] = useState(false)
  const del = useMutation({
    mutationFn: () => api.del(`/api/printers/${printer.id}?fromServer=${fromServer}`),
    onSuccess: () => { onDone(); onClose() }, onError: e => notify(e.message, 'error'),
  })
  return (
    <ConfirmDialog open danger title={t('net.pr.deleteTitle', { name: printer.name })} busy={del.isPending} onConfirm={() => del.mutate()} onClose={onClose}
      text={(
        <Stack spacing={1}>
          <span>{t('net.pr.deleteText')}</span>
          {printer.managed && local && (
            <FormControlLabel control={<Checkbox checked={fromServer} onChange={e => setFromServer(e.target.checked)} />} label={t('net.pr.alsoFromServer')} />
          )}
        </Stack>
      )} />
  )
}
