import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Button, Card, CardContent, Chip, Dialog, DialogActions, DialogContent, DialogTitle, LinearProgress, Stack, Table, TableBody,
  TableCell, TableContainer, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import { api, type DcHealthInfo } from '../api'
import { QueryError, useNotify } from './common'

/** Domain controllers, replication and branch sites (Operations module). */
export function DcHealth({ admin }: { admin: boolean }) {
  const { t } = useTranslation()
  const h = useQuery({ queryKey: ['dc-health'], queryFn: () => api.get<DcHealthInfo>('/api/resilience/dcs') })
  const [siteOpen, setSiteOpen] = useState(false)
  if (h.isError) return <QueryError error={h.error} />
  if (!h.data) return <LinearProgress />
  const d = h.data
  return (
    <Card><CardContent><Stack spacing={1.5}>
      <Typography variant="subtitle1" fontWeight={600}>{t('dc.title')}</Typography>
      {d.error && <Alert severity="warning">{d.error}</Alert>}
      {d.warnings.map(w => <Alert key={w} severity={w === 'replication' ? 'error' : 'warning'}>{t(`dc.warn.${w}`)}</Alert>)}
      {d.controllers.length > 0 && (
        <TableContainer>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('dc.name')}</TableCell><TableCell>{t('dc.site')}</TableCell><TableCell>IP</TableCell>
              <TableCell>{t('dc.type')}</TableCell><TableCell>{t('dc.roles')}</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {d.controllers.map(c => (
                <TableRow key={c.name}>
                  <TableCell>{c.name}</TableCell><TableCell>{c.site ?? '—'}</TableCell><TableCell dir="ltr">{c.ip ?? '—'}</TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5}>
                      <Chip size="small" color={c.readOnly ? 'info' : 'success'} label={c.readOnly ? 'RODC' : t('dc.writable')} />
                      {c.globalCatalog && <Chip size="small" variant="outlined" label="GC" />}
                    </Stack>
                  </TableCell>
                  <TableCell><small dir="ltr">{c.roles.join(', ') || '—'}</small></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {d.failures.map(f => (
        <Alert key={`${f.server}-${f.partner}`} severity="error">{t('dc.failure', { server: f.server, partner: f.partner ?? '?', count: f.failureCount })} <small dir="ltr">{f.lastError}</small></Alert>
      ))}
      <Typography variant="body2" fontWeight={600}>{t('dc.sites')}</Typography>
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        {d.sites.map(s => <Chip key={s.name} label={`${s.name}${s.subnets.length ? ' · ' + s.subnets.join(', ') : ''}`} />)}
        {admin && <Button size="small" onClick={() => setSiteOpen(true)}>{t('dc.addSite')}</Button>}
      </Stack>
      <Typography variant="caption" color="text.secondary">{t('dc.howTo')}</Typography>
      {siteOpen && <SiteDialog onClose={() => { setSiteOpen(false); void h.refetch() }} />}
    </Stack></CardContent></Card>
  )
}

function SiteDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [subnet, setSubnet] = useState('')
  const save = useMutation({
    mutationFn: () => api.post('/api/resilience/sites', { name, subnet }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['dc-health'] }); notify(t('dc.siteCreated')); onClose() },
    onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open fullWidth maxWidth="xs" onClose={onClose}>
      <DialogTitle>{t('dc.addSite')}</DialogTitle>
      <DialogContent><Stack spacing={2} sx={{ mt: 1 }}>
        <Alert severity="info">{t('dc.siteHelp')}</Alert>
        <TextField label={t('dc.siteName')} value={name} onChange={e => setName(e.target.value)} placeholder="Alex-Branch" slotProps={{ htmlInput: { dir: 'ltr' } }} />
        <TextField label={t('dc.subnet')} value={subnet} onChange={e => setSubnet(e.target.value)} placeholder="192.168.2.0/24" slotProps={{ htmlInput: { dir: 'ltr' } }} />
      </Stack></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!name || !subnet || save.isPending} onClick={() => save.mutate()}>{t('common.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}
