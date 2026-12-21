import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Breadcrumbs, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Divider, FormControlLabel,
  IconButton, LinearProgress, Stack, Switch, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, Typography,
} from '@mui/material'
import RemoveIcon from '@mui/icons-material/RemoveCircleOutline'
import { api, type AccessLevel, type FolderAcl, type ShareInfo } from '../../api'
import { QueryError, useNotify } from '../../components/common'
import { FolderTree } from './FolderTree'
import { IdentityInput, LevelSelect } from './inputs'

const SYSTEM = 'S-1-5-18'
const ADMINS = 'S-1-5-32-544'
const CREATOR_OWNER = 'S-1-3-0'

const params = (share: string, path: string) => `?name=${encodeURIComponent(share)}&path=${encodeURIComponent(path)}`

/** Who can open each folder of a share: a folder tree on one side, the selected folder's permissions on the other. */
export function PermissionsDialog({ share, manage, onClose }: { share: ShareInfo; manage: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const [path, setPath] = useState('')
  const [identity, setIdentity] = useState('')
  const [level, setLevel] = useState<AccessLevel>('modify')
  const [abe, setAbe] = useState(share.accessBased)
  const key = ['share-acl', share.name, path]
  const acl = useQuery({ queryKey: key, queryFn: () => api.get<FolderAcl>(`/api/files/share/permissions${params(share.name, path)}`) })

  // Grants deeper down also add path rules on the folders above, so every open folder's permissions are refreshed.
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['share-acl', share.name] })
    void qc.invalidateQueries({ queryKey: ['share-folders', share.name] })
  }
  const grant = useMutation({
    mutationFn: () => api.post(`/api/files/share/permissions${params(share.name, path)}`, { identity, level }),
    onSuccess: () => { notify(t('shares.granted')); setIdentity(''); refresh() },
  })
  const revoke = useMutation({
    mutationFn: ({ sid, pathOnly }: { sid: string; pathOnly: boolean }) =>
      api.post(`/api/files/share/permissions/${pathOnly ? 'revoke-path' : 'revoke'}${params(share.name, path)}`, { identity: sid }),
    onSuccess: () => { notify(t('shares.revoked')); refresh() },
  })
  const inherit = useMutation({
    mutationFn: (enabled: boolean) => api.post(`/api/files/share/inheritance${params(share.name, path)}`, { enabled }),
    onSuccess: () => { notify(t('shares.inheritanceChanged')); refresh() },
  })
  const turnOnAbe = useMutation({
    mutationFn: () => api.put(`/api/files/share?name=${encodeURIComponent(share.name)}`, { accessBased: true }),
    onSuccess: () => { setAbe(true); notify(t('shares.updated')); void qc.invalidateQueries({ queryKey: ['shares'] }) },
  })
  const error = grant.error ?? revoke.error ?? inherit.error ?? turnOnAbe.error
  const busy = grant.isPending || revoke.isPending || inherit.isPending
  const crumbs = [share.name, ...path.split('\\').filter(Boolean)]

  return (
    <Dialog open onClose={onClose} maxWidth="lg" fullWidth>
      <DialogTitle>{t('shares.permissions')}: {share.name}</DialogTitle>
      <DialogContent>
        {!abe && (
          <Alert severity="warning" sx={{ mb: 2 }} action={manage &&
            <Button color="inherit" size="small" disabled={turnOnAbe.isPending} onClick={() => turnOnAbe.mutate()}>{t('shares.turnOnAbe')}</Button>}>
            {t('shares.abeOffWarning')}
          </Alert>
        )}
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} divider={<Divider orientation="vertical" flexItem />}>
          <Box sx={{ width: { md: 300 }, flexShrink: 0 }}>
            <Typography variant="subtitle2" sx={{ mb: 1 }}>{t('shares.folders')}</Typography>
            <FolderTree share={share.name} selected={path} onSelect={p => { setPath(p); grant.reset(); revoke.reset(); inherit.reset() }} />
          </Box>
          <Box sx={{ flexGrow: 1, minWidth: 0 }}>
            <Breadcrumbs sx={{ mb: 1, direction: 'ltr' }}>
              {crumbs.map((c, i) => <Typography key={i} variant="body2" fontWeight={i === crumbs.length - 1 ? 700 : 400}>{c}</Typography>)}
            </Breadcrumbs>
            {(acl.isFetching || busy) && <LinearProgress sx={{ mb: 1 }} />}
            {acl.isError && <QueryError error={acl.error} />}
            {error && <Alert severity="error" sx={{ mb: 1 }}>{error.message}</Alert>}
            {acl.data && path !== '' && (
              <FormControlLabel sx={{ mb: 1 }} label={t('shares.inheritFromParent')} control={
                <Switch checked={acl.data.inheritanceEnabled} disabled={!manage || inherit.isPending}
                  onChange={e => inherit.mutate(e.target.checked)} />} />
            )}
            {acl.data && path === '' && !acl.data.inheritanceEnabled && (
              <Chip size="small" color="success" variant="outlined" label={t('shares.inheritanceOff')} sx={{ mb: 1 }} />
            )}
            {acl.data && path === '' && acl.data.inheritanceEnabled && <Alert severity="info" sx={{ mb: 1 }}>{t('shares.inheritanceOn')}</Alert>}
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>{t('shares.group')}</TableCell><TableCell>{t('shares.access')}</TableCell>
                  <TableCell>{t('shares.appliesTo')}</TableCell><TableCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {acl.data?.entries.map((e, i) => (
                  <TableRow key={i}>
                    <TableCell>
                      <Box component="span" sx={{ direction: 'ltr', unicodeBidi: 'isolate' }}>{e.identity}</Box>
                      {e.type === 'Deny' && <Chip size="small" color="error" label="Deny" sx={{ mx: 1 }} />}
                      {e.pathOnly && <Tooltip title={t('shares.pathNote')}><Chip size="small" variant="outlined" label={t('shares.pathOnly')} sx={{ mx: 1 }} /></Tooltip>}
                      {e.inherited && <Chip size="small" label={t('shares.inherited')} sx={{ mx: 1 }} />}
                    </TableCell>
                    <TableCell>{e.pathOnly ? '—' : t(`shares.rights.${e.rights}`, { defaultValue: e.rights })}</TableCell>
                    <TableCell><Typography variant="caption">{t(`shares.applies.${e.appliesTo}`, { defaultValue: e.appliesTo })}</Typography></TableCell>
                    <TableCell align="right">
                      {manage && !e.inherited && ![SYSTEM, ADMINS, CREATOR_OWNER].includes(e.sid) && (
                        <Tooltip title={e.pathOnly ? t('shares.revokePath') : t('shares.revoke')}>
                          <IconButton size="small" disabled={busy} onClick={() => revoke.mutate({ sid: e.sid, pathOnly: e.pathOnly })}><RemoveIcon /></IconButton>
                        </Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {manage && (
              <>
                <Stack direction="row" spacing={1} sx={{ mt: 2 }} alignItems="center">
                  <IdentityInput label={t('shares.group')} value={identity} onChange={setIdentity} />
                  <LevelSelect value={level} onChange={setLevel} />
                  <Button variant="contained" disabled={!identity || busy} onClick={() => grant.mutate()}>{t('shares.grant')}</Button>
                </Stack>
                {path !== '' && <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>{t('shares.pathNote')}</Typography>}
              </>
            )}
          </Box>
        </Stack>
      </DialogContent>
      <DialogActions><Button onClick={onClose}>{t('common.close')}</Button></DialogActions>
    </Dialog>
  )
}
