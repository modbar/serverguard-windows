import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Button, Card, CardContent, Chip, MenuItem, Stack, TextField, Typography } from '@mui/material'
import { api, type AdGroup, type PortalShortcutOverview } from '../api'
import { ConfirmDialog, OuSelect, fmtDate, useNotify } from '../components/common'

/** Desktop icon for the employee portal, deployed with a Group Policy Preferences shortcut (SuperAdmin). */
export function PortalShortcutCard() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['portal-shortcut'], queryFn: () => api.get<PortalShortcutOverview>('/api/gpo/portal-shortcut') })
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const [v, setV] = useState({ name: '', serverUrl: '', target: 'everyone', targetDn: '' })
  const [confirm, setConfirm] = useState<'deploy' | 'remove' | null>(null)
  useEffect(() => {
    if (q.data) setV({
      name: q.data.name ?? t('ps.defaultName'), serverUrl: q.data.serverUrl ?? q.data.suggestedUrl,
      target: q.data.target, targetDn: q.data.targetDn ?? '',
    })
  }, [q.data, t])
  const done = (msg: string) => { setConfirm(null); notify(msg); void qc.invalidateQueries({ queryKey: ['portal-shortcut'] }); void qc.invalidateQueries({ queryKey: ['gpos'] }) }
  const fail = (e: Error) => { setConfirm(null); notify(e.message, 'error') }
  const deploy = useMutation({
    mutationFn: () => api.put('/api/gpo/portal-shortcut', { ...v, targetDn: v.target === 'everyone' ? null : v.targetDn }),
    onSuccess: () => done(t('ps.deployed')), onError: fail,
  })
  const remove = useMutation({ mutationFn: () => api.del('/api/gpo/portal-shortcut'), onSuccess: () => done(t('ps.removed')), onError: fail })
  if (q.isError) return <Alert severity="error">{q.error.message}</Alert>
  const d = q.data
  const ready = v.name.trim() && v.serverUrl.trim() && (v.target === 'everyone' || v.targetDn)

  return (
    <Card variant="outlined"><CardContent><Stack spacing={1.5}>
      <Stack direction="row" spacing={1} alignItems="center">
        <Typography variant="h6">{t('ps.title')}</Typography>
        {d && <Chip size="small" color={d.deployed ? 'success' : 'default'} label={d.deployed ? t('ps.onDesktops') : t('ps.notDeployed')} />}
      </Stack>
      <Typography variant="body2" color="text.secondary">{t('ps.help')}</Typography>
      {d?.certificateSelfSigned && <Alert severity="warning">{t('ps.selfSigned')}</Alert>}
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
        <TextField label={t('ps.name')} value={v.name} onChange={e => setV({ ...v, name: e.target.value })} sx={{ minWidth: 200 }} />
        <TextField label={t('ps.server')} value={v.serverUrl} onChange={e => setV({ ...v, serverUrl: e.target.value })} helperText={t('ps.serverHelp')}
          slotProps={{ htmlInput: { dir: 'ltr' } }} sx={{ minWidth: 300 }} />
      </Stack>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
        <TextField select label={t('ps.target')} value={v.target} onChange={e => setV({ ...v, target: e.target.value, targetDn: '' })} sx={{ minWidth: 160 }}>
          <MenuItem value="everyone">{t('ps.everyone')}</MenuItem><MenuItem value="group">{t('ps.group')}</MenuItem><MenuItem value="ou">{t('ps.ou')}</MenuItem>
        </TextField>
        {v.target === 'group' && (
          <TextField select label={t('ps.group')} value={v.targetDn} onChange={e => setV({ ...v, targetDn: e.target.value })} sx={{ minWidth: 220 }}>
            {(groups.data ?? []).map(g => <MenuItem key={g.distinguishedName} value={g.distinguishedName}>{g.name}</MenuItem>)}
          </TextField>
        )}
        {v.target === 'ou' && <OuSelect value={v.targetDn} onChange={x => setV({ ...v, targetDn: x })} label={t('ps.ou')} sx={{ minWidth: 240 }} />}
      </Stack>
      {d?.deployedUtc && <Typography variant="caption" color="text.secondary">{t('ps.lastDeploy', { when: fmtDate(d.deployedUtc, i18n.language), url: d.portalUrl })}</Typography>}
      <Stack direction="row" spacing={1}>
        <Button variant="contained" disabled={!ready || deploy.isPending} onClick={() => setConfirm('deploy')}>
          {d?.deployed ? t('ps.update') : t('ps.deploy')}
        </Button>
        {d?.deployed && <Button color="error" disabled={remove.isPending} onClick={() => setConfirm('remove')}>{t('ps.remove')}</Button>}
      </Stack>
      <ConfirmDialog open={confirm === 'deploy'} title={t('ps.deploy')} text={t('ps.confirmDeploy')} busy={deploy.isPending}
        onConfirm={() => deploy.mutate()} onClose={() => setConfirm(null)} />
      <ConfirmDialog open={confirm === 'remove'} danger title={t('ps.remove')} text={t('ps.confirmRemove')} busy={remove.isPending}
        onConfirm={() => remove.mutate()} onClose={() => setConfirm(null)} />
    </Stack></CardContent></Card>
  )
}
