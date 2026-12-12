import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Button, Card, CardContent, Chip, FormControlLabel, MenuItem, Stack, Switch, TextField, Typography } from '@mui/material'
import { api, type AdGroup, type RemoteSupportOverview } from '../api'
import { ConfirmDialog, CopyField, fmtDate, useNotify } from '../components/common'

/** One GPO that lets the IT group offer Remote Assistance and use Remote Desktop on employees' computers (SuperAdmin). */
export function RemoteSupportCard() {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['remote-support'], queryFn: () => api.get<RemoteSupportOverview>('/api/gpo/remote-support') })
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups') })
  const [v, setV] = useState({ groupDn: '', allowRdp: true, allowAssistance: true })
  const [confirm, setConfirm] = useState<'deploy' | 'remove' | null>(null)
  useEffect(() => {
    if (q.data?.groupDn) setV({ groupDn: q.data.groupDn, allowRdp: q.data.allowRdp, allowAssistance: q.data.allowAssistance })
  }, [q.data])
  const done = (msg: string) => { setConfirm(null); notify(msg); void qc.invalidateQueries({ queryKey: ['remote-support'] }); void qc.invalidateQueries({ queryKey: ['gpos'] }) }
  const fail = (e: Error) => { setConfirm(null); notify(e.message, 'error') }
  const deploy = useMutation({ mutationFn: () => api.put('/api/gpo/remote-support', v), onSuccess: () => done(t('rs.saved')), onError: fail })
  const remove = useMutation({ mutationFn: () => api.del('/api/gpo/remote-support'), onSuccess: () => done(t('rs.removed')), onError: fail })
  if (q.isError) return <Alert severity="error">{q.error.message}</Alert>
  const d = q.data
  const ready = v.groupDn && (v.allowRdp || v.allowAssistance)

  return (
    <Card variant="outlined"><CardContent><Stack spacing={1.5}>
      <Stack direction="row" spacing={1} alignItems="center">
        <Typography variant="h6">{t('rs.title')}</Typography>
        {d && <Chip size="small" color={d.deployed ? 'success' : 'default'} label={d.deployed ? t('rs.deployed') : t('rs.notDeployed')} />}
      </Stack>
      <Typography variant="body2" color="text.secondary">{t('rs.help')}</Typography>
      <TextField select label={t('rs.group')} value={v.groupDn} onChange={e => setV({ ...v, groupDn: e.target.value })} sx={{ maxWidth: 360 }}>
        {(groups.data ?? []).map(g => <MenuItem key={g.distinguishedName} value={g.distinguishedName}>{g.name}</MenuItem>)}
      </TextField>
      <FormControlLabel control={<Switch checked={v.allowAssistance} onChange={e => setV({ ...v, allowAssistance: e.target.checked })} />} label={t('rs.assistance')} />
      <FormControlLabel control={<Switch checked={v.allowRdp} onChange={e => setV({ ...v, allowRdp: e.target.checked })} />} label={t('rs.rdp')} />
      {d?.deployedUtc && <Typography variant="caption" color="text.secondary">{t('rs.lastDeploy', { when: fmtDate(d.deployedUtc, i18n.language) })}</Typography>}
      <Stack direction="row" spacing={1}>
        <Button variant="contained" disabled={!ready || deploy.isPending} onClick={() => setConfirm('deploy')}>{d?.deployed ? t('rs.update') : t('rs.deploy')}</Button>
        {d?.deployed && <Button color="error" disabled={remove.isPending} onClick={() => setConfirm('remove')}>{t('rs.remove')}</Button>}
      </Stack>
      <ConfirmDialog open={confirm === 'deploy'} title={t('rs.title')} text={t('rs.confirmDeploy')} busy={deploy.isPending}
        onConfirm={() => deploy.mutate()} onClose={() => setConfirm(null)} />
      <ConfirmDialog open={confirm === 'remove'} danger title={t('rs.remove')} text={t('rs.confirmRemove')} busy={remove.isPending}
        onConfirm={() => remove.mutate()} onClose={() => setConfirm(null)} />
    </Stack></CardContent></Card>
  )
}

/** Remote Assistance command and .rdp download for one computer (device dialog). */
export function RemoteConnect({ agentId, computer }: { agentId: string; computer: string }) {
  const { t } = useTranslation()
  const status = useQuery({
    queryKey: ['remote-support-status'],
    queryFn: () => api.get<{ deployed: boolean; allowRdp: boolean; allowAssistance: boolean }>('/api/remote-support/status'),
  })
  const s = status.data
  return (
    <Stack spacing={1}>
      <Typography variant="subtitle2">{t('rs.connect')}</Typography>
      {s && !s.deployed && <Alert severity="info">{t('rs.notSetUp')}</Alert>}
      {(!s || s.allowAssistance || !s.deployed) && (
        <>
          <Typography variant="body2" color="text.secondary">{t('rs.viewScreenHelp')}</Typography>
          <CopyField value={`msra /offerra ${computer}`} />
        </>
      )}
      {(!s || s.allowRdp || !s.deployed) && (
        <Button variant="outlined" href={`/api/agents/${agentId}/rdp`} sx={{ alignSelf: 'flex-start' }}>{t('rs.rdpFile')}</Button>
      )}
    </Stack>
  )
}
