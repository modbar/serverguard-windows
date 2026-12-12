import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardActions, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  Grid, IconButton, LinearProgress, ListItemIcon, Menu, MenuItem, Stack, Switch, Tab, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, Tabs, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/AddCircleOutline'
import LinkIcon from '@mui/icons-material/AddLink'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import ReportIcon from '@mui/icons-material/Description'
import LockIcon from '@mui/icons-material/Lock'
import ToggleOnIcon from '@mui/icons-material/ToggleOn'
import LinkOffIcon from '@mui/icons-material/LinkOff'
import type { Me } from '../api'
import { api, ouPath, type DomainStatus, type GpoInfo, type GpoLink, type GpoTemplate, type PasswordPolicy, type TemplateWarning } from '../api'
import { can } from '../perm'
import { ConfirmDialog, QueryError, fmtDate, useNotify, useOus } from '../components/common'

export function GroupPolicy({ me }: { me: Me }) {
  const { t } = useTranslation()
  const [tab, setTab] = useState(0)
  const admin = can(me.roles, 'manageDomain')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.gpo')}</Typography>
      <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
        <Tab label={t('gpo.tabPolicies')} />
        <Tab label={t('gpo.tabTemplates')} />
        <Tab label={t('gpo.tabPassword')} />
      </Tabs>
      {tab === 0 && <Policies admin={admin} />}
      {tab === 1 && <Templates admin={admin} />}
      {tab === 2 && <PasswordPolicyForm admin={admin} />}
    </Stack>
  )
}

const useGpos = () => useQuery({ queryKey: ['gpos'], queryFn: () => api.get<GpoInfo[]>('/api/gpo') })

/** Link targets: the domain root plus every OU. */
function useLinkTargets() {
  const { t } = useTranslation()
  const status = useQuery({ queryKey: ['domain-status'], queryFn: () => api.get<DomainStatus>('/api/domain/status') })
  const ous = useOus()
  return useMemo(() => {
    const root = status.data?.domain
    const list = [...(ous.data ?? [])].map(o => ({ dn: o.distinguishedName, label: ouPath(o.distinguishedName) }))
      .sort((a, b) => a.label.localeCompare(b.label))
    return root ? [{ dn: root.distinguishedName, label: `${t('gpo.domainRoot')} (${root.dnsRoot})` }, ...list] : list
  }, [status.data, ous.data, t])
}

function TargetSelect({ value, onChange, allowNone, label }: { value: string; onChange: (v: string) => void; allowNone?: boolean; label: string }) {
  const { t } = useTranslation()
  const targets = useLinkTargets()
  return (
    <TextField select fullWidth label={label} value={value} onChange={e => onChange(e.target.value)}
      slotProps={{ select: { displayEmpty: true }, inputLabel: { shrink: true } }}>
      {allowNone && <MenuItem value="">{t('gpo.noLink')}</MenuItem>}
      {targets.map(x => <MenuItem key={x.dn} value={x.dn}>{x.label}</MenuItem>)}
    </TextField>
  )
}

const linkLabel = (dn: string, rootLabel: string) => ouPath(dn) || rootLabel

// ---------------- Policies ----------------

function Policies({ admin }: { admin: boolean }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const gpos = useGpos()
  const [creating, setCreating] = useState(false)
  const [report, setReport] = useState<GpoInfo | null>(null)
  const [linking, setLinking] = useState<GpoInfo | null>(null)
  const [deleting, setDeleting] = useState<GpoInfo | null>(null)
  const [linkMenu, setLinkMenu] = useState<{ el: HTMLElement; gpo: GpoInfo; link: GpoLink } | null>(null)

  const refresh = () => void qc.invalidateQueries({ queryKey: ['gpos'] })
  const updateLink = useMutation({
    mutationFn: ({ gpo, body }: { gpo: GpoInfo; body: { targetDn: string; enabled?: boolean; enforced?: boolean } }) =>
      api.put(`/api/gpo/${gpo.id}/links`, body),
    onSuccess: () => { notify(t('gpo.linkUpdated')); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const unlink = useMutation({
    mutationFn: ({ gpo, link }: { gpo: GpoInfo; link: GpoLink }) => api.del(`/api/gpo/${gpo.id}/links?target=${encodeURIComponent(link.targetDn)}`),
    onSuccess: () => { notify(t('gpo.unlinked')); refresh() },
    onError: e => notify(e.message, 'error'),
  })
  const del = useMutation({
    mutationFn: (g: GpoInfo) => api.del(`/api/gpo/${g.id}`),
    onSuccess: () => { setDeleting(null); notify(t('gpo.deleted')); refresh() },
    onError: e => { setDeleting(null); notify(e.message, 'error') },
  })

  return (
    <Stack spacing={2}>
      {admin && <Box><Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>{t('gpo.newGpo')}</Button></Box>}
      {gpos.isFetching && <LinearProgress />}
      {gpos.isError && <QueryError error={gpos.error} />}
      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('gpo.name')}</TableCell><TableCell>{t('gpo.links')}</TableCell>
                <TableCell>{t('users.status')}</TableCell><TableCell>{t('gpo.modified')}</TableCell><TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {gpos.data?.map(g => (
                <TableRow key={g.id} hover>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>{g.name}</Typography>
                    {g.isDefault && <Chip size="small" variant="outlined" label={t('gpo.default')} sx={{ mt: 0.5 }} />}
                  </TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                      {g.links.map(l => (
                        <Chip key={l.targetDn} size="small" clickable={admin} color={l.enabled ? 'primary' : 'default'}
                          variant={l.enabled ? 'filled' : 'outlined'} icon={l.enforced ? <LockIcon /> : undefined}
                          label={linkLabel(l.targetDn, t('gpo.domainRoot'))}
                          onClick={admin ? e => setLinkMenu({ el: e.currentTarget, gpo: g, link: l }) : undefined} />
                      ))}
                      {g.links.length === 0 && <Typography variant="caption" color="text.secondary">{t('gpo.notLinked')}</Typography>}
                    </Stack>
                  </TableCell>
                  <TableCell><Typography variant="caption">{g.status}</Typography></TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{fmtDate(g.modified, i18n.language)}</TableCell>
                  <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                    <Tooltip title={t('gpo.report')}><IconButton size="small" onClick={() => setReport(g)}><ReportIcon /></IconButton></Tooltip>
                    {admin && <Tooltip title={t('gpo.link')}><IconButton size="small" onClick={() => setLinking(g)}><LinkIcon /></IconButton></Tooltip>}
                    {admin && !g.isDefault && (
                      <Tooltip title={t('common.delete')}><IconButton size="small" onClick={() => setDeleting(g)}><DeleteIcon /></IconButton></Tooltip>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Menu anchorEl={linkMenu?.el} open={!!linkMenu} onClose={() => setLinkMenu(null)}>
        {linkMenu && [
          <MenuItem key="en" onClick={() => {
            updateLink.mutate({ gpo: linkMenu.gpo, body: { targetDn: linkMenu.link.targetDn, enabled: !linkMenu.link.enabled } }); setLinkMenu(null)
          }}><ListItemIcon><ToggleOnIcon /></ListItemIcon>{linkMenu.link.enabled ? t('gpo.disableLink') : t('gpo.enableLink')}</MenuItem>,
          <MenuItem key="enf" onClick={() => {
            updateLink.mutate({ gpo: linkMenu.gpo, body: { targetDn: linkMenu.link.targetDn, enforced: !linkMenu.link.enforced } }); setLinkMenu(null)
          }}><ListItemIcon><LockIcon /></ListItemIcon>{linkMenu.link.enforced ? t('gpo.unenforce') : t('gpo.enforce')}</MenuItem>,
          <MenuItem key="un" sx={{ color: 'error.main' }} onClick={() => { unlink.mutate({ gpo: linkMenu.gpo, link: linkMenu.link }); setLinkMenu(null) }}>
            <ListItemIcon sx={{ color: 'error.main' }}><LinkOffIcon /></ListItemIcon>{t('gpo.unlink')}
          </MenuItem>,
        ]}
      </Menu>

      {creating && <CreateGpoDialog onClose={() => setCreating(false)} />}
      {linking && <LinkDialog gpo={linking} onClose={() => setLinking(null)} />}
      {report && <ReportDialog gpo={report} onClose={() => setReport(null)} />}
      <ConfirmDialog open={!!deleting} danger busy={del.isPending} title={t('gpo.deleteTitle')}
        text={t('gpo.deleteConfirm', { name: deleting?.name })} onConfirm={() => deleting && del.mutate(deleting)} onClose={() => setDeleting(null)} />
    </Stack>
  )
}

function CreateGpoDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [f, setF] = useState({ name: '', comment: '', linkTargetDn: '' })
  const create = useMutation({
    mutationFn: () => api.post('/api/gpo', { ...f, linkTargetDn: f.linkTargetDn || null }),
    onSuccess: () => { notify(t('gpo.created', { name: f.name })); void qc.invalidateQueries({ queryKey: ['gpos'] }); onClose() },
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('gpo.newGpo')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {create.isError && <Alert severity="error">{create.error.message}</Alert>}
          <Alert severity="info">{t('gpo.newGpoHelp')}</Alert>
          <TextField autoFocus required label={t('gpo.name')} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} />
          <TextField label={t('common.description')} value={f.comment} onChange={e => setF({ ...f, comment: e.target.value })} />
          <TargetSelect allowNone label={t('gpo.linkTo')} value={f.linkTargetDn} onChange={v => setF({ ...f, linkTargetDn: v })} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!f.name || create.isPending} onClick={() => create.mutate()}>{t('common.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function LinkDialog({ gpo, onClose }: { gpo: GpoInfo; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [target, setTarget] = useState('')
  const [enforced, setEnforced] = useState(false)
  const link = useMutation({
    mutationFn: () => api.post(`/api/gpo/${gpo.id}/links`, { targetDn: target, enabled: true, enforced }),
    onSuccess: () => { notify(t('gpo.linked')); void qc.invalidateQueries({ queryKey: ['gpos'] }); onClose() },
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('gpo.link')}: {gpo.name}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {link.isError && <Alert severity="error">{link.error.message}</Alert>}
          <TargetSelect label={t('gpo.linkTo')} value={target} onChange={setTarget} />
          <FormControlLabel control={<Switch checked={enforced} onChange={e => setEnforced(e.target.checked)} />} label={t('gpo.enforcedHelp')} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!target || link.isPending} onClick={() => link.mutate()}>{t('gpo.link')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function ReportDialog({ gpo, onClose }: { gpo: GpoInfo; onClose: () => void }) {
  const { t } = useTranslation()
  const [html, setHtml] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    fetch(`/api/gpo/${gpo.id}/report`, { credentials: 'include' })
      .then(async r => { const text = await r.text(); if (!alive) return; if (r.ok) setHtml(text); else setError(text) })
      .catch(e => alive && setError(String(e)))
    return () => { alive = false }
  }, [gpo.id])
  return (
    <Dialog open onClose={onClose} maxWidth="lg" fullWidth>
      <DialogTitle>{t('gpo.report')}: {gpo.name}</DialogTitle>
      <DialogContent>
        {!html && !error && <LinearProgress />}
        {error && <Alert severity="error">{error}</Alert>}
        {/* sandbox without allow-scripts: the report is displayed, never executed */}
        {html && <Box component="iframe" sandbox="" srcDoc={html} title="report"
          sx={{ width: '100%', height: '70vh', border: 1, borderColor: 'divider', borderRadius: 1, bgcolor: '#fff' }} />}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}

// ---------------- Templates ----------------

function Templates({ admin }: { admin: boolean }) {
  const { t } = useTranslation()
  const templates = useQuery({ queryKey: ['gpo-templates'], queryFn: () => api.get<GpoTemplate[]>('/api/gpo/templates') })
  const [applying, setApplying] = useState<GpoTemplate | null>(null)
  const categories = ['security', 'restrictions', 'maintenance', 'desktop']
  return (
    <Stack spacing={3}>
      <Alert severity="info">{t('gpo.templatesHelp')}</Alert>
      {categories.map(cat => (
        <Box key={cat}>
          <Typography variant="subtitle1" fontWeight={600} gutterBottom>{t(`gpo.cat.${cat}`)}</Typography>
          <Grid container spacing={2}>
            {templates.data?.filter(x => x.category === cat).map(x => (
              <Grid key={x.id} size={{ xs: 12, md: 6, lg: 4 }}>
                <Card sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
                  <CardContent sx={{ flexGrow: 1 }}>
                    <Stack direction="row" justifyContent="space-between" alignItems="flex-start" spacing={1}>
                      <Typography fontWeight={600}>{t(`gpo.tpl.${x.id}.title`)}</Typography>
                      <Chip size="small" variant="outlined" label={t(`gpo.scope.${x.scope}`)} />
                    </Stack>
                    <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>{t(`gpo.tpl.${x.id}.desc`)}</Typography>
                  </CardContent>
                  {admin && <CardActions><Button onClick={() => setApplying(x)}>{t('gpo.apply')}</Button></CardActions>}
                </Card>
              </Grid>
            ))}
          </Grid>
        </Box>
      ))}
      {applying && <ApplyTemplateDialog template={applying} onClose={() => setApplying(null)} />}
    </Stack>
  )
}

function ApplyTemplateDialog({ template, onClose }: { template: GpoTemplate; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const gpos = useGpos()
  const [mode, setMode] = useState<'new' | 'existing'>('new')
  const [name, setName] = useState(`SG - ${t(`gpo.tpl.${template.id}.title`)}`)
  const [existing, setExisting] = useState('')
  const [target, setTarget] = useState('')
  const [params, setParams] = useState<Record<string, string>>(
    Object.fromEntries(template.parameters.map(p => [p.key, String(p.default)])))

  const [warnings, setWarnings] = useState<TemplateWarning[] | null>(null)
  const apply = useMutation({
    mutationFn: () => api.post<{ warnings: TemplateWarning[] }>('/api/gpo/templates/apply', {
      templateId: template.id, gpoName: mode === 'new' ? name : null, existingGpoId: mode === 'existing' ? existing : null,
      linkTargetDn: target || null, parameters: params,
    }),
    onSuccess: r => {
      void qc.invalidateQueries({ queryKey: ['gpos'] })
      if (r?.warnings?.length) { setWarnings(r.warnings); return }
      notify(t('gpo.applied')); onClose()
    },
  })

  if (warnings) return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('gpo.appliedWithWarnings')}</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ mt: 1 }}>
          {warnings.map(w => <Alert key={w.code} severity="warning">{t(`gpo.warn.${w.code}`, { count: w.count })}</Alert>)}
        </Stack>
      </DialogContent>
      <DialogActions><Button variant="contained" onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('gpo.apply')}: {t(`gpo.tpl.${template.id}.title`)}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {apply.isError && <Alert severity="error">{apply.error.message}</Alert>}
          <ToggleButtonGroup exclusive size="small" value={mode} onChange={(_, v) => v && setMode(v)}>
            <ToggleButton value="new">{t('gpo.intoNew')}</ToggleButton>
            <ToggleButton value="existing">{t('gpo.intoExisting')}</ToggleButton>
          </ToggleButtonGroup>
          {mode === 'new'
            ? <TextField label={t('gpo.name')} value={name} onChange={e => setName(e.target.value)} />
            : <TextField select label={t('gpo.name')} value={existing} onChange={e => setExisting(e.target.value)}>
                {gpos.data?.filter(g => !g.isDefault).map(g => <MenuItem key={g.id} value={g.id}>{g.name}</MenuItem>)}
              </TextField>}
          {template.parameters.map(p => (
            <TextField key={p.key} label={t(`gpo.param.${p.key}`)} type={p.kind === 'int' ? 'number' : 'text'} value={params[p.key] ?? ''}
              multiline={p.key === 'text'} onChange={e => setParams({ ...params, [p.key]: e.target.value })}
              slotProps={{ htmlInput: { dir: p.kind === 'path' ? 'ltr' : undefined } }} />
          ))}
          <TargetSelect allowNone label={t('gpo.linkTo')} value={target} onChange={setTarget} />
          <Alert severity="info">{t(template.scope === 'computer' ? 'gpo.computerTargetHint' : 'gpo.userTargetHint')}</Alert>
          {template.id === 'usb-storage-block' && <Alert severity="info">{t('gpo.usbNote')}</Alert>}
          {template.id === 'windows-update-block' && <Alert severity="warning">{t('gpo.wuBlockNote')}</Alert>}
          <Box>
            <Typography variant="caption" color="text.secondary">{t('gpo.settingsPreview')}</Typography>
            <Box component="pre" sx={{ m: 0, p: 1, bgcolor: 'action.hover', borderRadius: 1, fontSize: 11, direction: 'ltr', textAlign: 'left', overflowX: 'auto' }}>
              {template.settings.map(s => `${s.key}\\${s.valueName} = ${s.value} (${s.type})`).join('\n')}
            </Box>
          </Box>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={apply.isPending || (mode === 'new' ? !name : !existing)} onClick={() => apply.mutate()}>
          {t('gpo.apply')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

// ---------------- Password policy ----------------

function PasswordPolicyForm({ admin }: { admin: boolean }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const policy = useQuery({ queryKey: ['password-policy'], queryFn: () => api.get<PasswordPolicy>('/api/gpo/password-policy') })
  const [f, setF] = useState<PasswordPolicy | null>(null)
  const v = f ?? policy.data
  const save = useMutation({
    mutationFn: () => api.put('/api/gpo/password-policy', v),
    onSuccess: () => { notify(t('gpo.policySaved')); setF(null); void qc.invalidateQueries({ queryKey: ['password-policy'] }) },
    onError: e => notify(e.message, 'error'),
  })
  if (policy.isError) return <QueryError error={policy.error} />
  if (!v) return <LinearProgress />

  const num = (k: keyof PasswordPolicy, hint?: string) => (
    <Grid size={{ xs: 12, sm: 6, md: 4 }}>
      <TextField fullWidth type="number" label={t(`gpo.pw.${k}`)} value={v[k] as number} disabled={!admin} helperText={hint}
        onChange={e => setF({ ...v, [k]: Number(e.target.value) })} />
    </Grid>
  )
  const weak = v.minPasswordLength < 12 || !v.complexityEnabled || v.lockoutThreshold === 0

  return (
    <Card>
      <CardContent>
        <Typography variant="subtitle1" fontWeight={600}>{t('gpo.pwTitle')}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('gpo.pwHelp')}</Typography>
        {weak && <Alert severity="warning" sx={{ mb: 2 }}>{t('gpo.pwWeak')}</Alert>}
        <Grid container spacing={2}>
          {num('minPasswordLength', t('gpo.pwHint.length'))}
          {num('passwordHistoryCount')}
          {num('maxPasswordAgeDays', t('gpo.pwHint.maxAge'))}
          {num('minPasswordAgeDays')}
          {num('lockoutThreshold', t('gpo.pwHint.lockout'))}
          {num('lockoutDurationMinutes')}
          {num('lockoutObservationWindowMinutes')}
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <FormControlLabel control={<Switch checked={v.complexityEnabled} disabled={!admin}
              onChange={e => setF({ ...v, complexityEnabled: e.target.checked })} />} label={t('gpo.pw.complexityEnabled')} />
          </Grid>
        </Grid>
        {admin && (
          <Stack direction="row" spacing={1} sx={{ mt: 2 }}>
            <Button variant="contained" disabled={!f || save.isPending} onClick={() => save.mutate()}>{t('common.save')}</Button>
            <Button disabled={!f} onClick={() => setF(null)}>{t('common.cancel')}</Button>
          </Stack>
        )}
      </CardContent>
    </Card>
  )
}

