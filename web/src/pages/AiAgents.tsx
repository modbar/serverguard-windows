import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, FormGroup,
  IconButton, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import { api, type ApiTokenView, type McpScope, type McpTool } from '../api'
import { ConfirmDialog, CopyField, QueryError, fmtDate, useNotify } from '../components/common'

const scopes: McpScope[] = ['read', 'manage', 'activity']

export function AiAgents() {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const notify = useNotify()
  const tokens = useQuery({ queryKey: ['mcp-tokens'], queryFn: () => api.get<ApiTokenView[]>('/api/mcp/tokens') })
  const tools = useQuery({ queryKey: ['mcp-tools'], queryFn: () => api.get<McpTool[]>('/api/mcp/tools') })
  const [create, setCreate] = useState(false)
  const [secret, setSecret] = useState<string | null>(null)
  const [revoke, setRevoke] = useState<ApiTokenView | null>(null)
  const del = useMutation({
    mutationFn: (x: ApiTokenView) => api.del(`/api/mcp/tokens/${x.id}`),
    onSuccess: () => { setRevoke(null); void qc.invalidateQueries({ queryKey: ['mcp-tokens'] }) }, onError: e => notify(e.message, 'error'),
  })
  const url = `${window.location.origin}/mcp`

  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.ai')}</Typography>
      <Alert severity="info">{t('ai.intro')}</Alert>

      <Card><CardContent><Stack spacing={1}>
        <Typography fontWeight={600}>{t('ai.endpoint')}</Typography>
        <CopyField value={url} />
        <Typography variant="caption" color="text.secondary">{t('ai.endpointHelp')}</Typography>
      </Stack></CardContent></Card>

      <Card>
        <CardContent sx={{ pb: 0 }}>
          <Stack direction="row" justifyContent="space-between" alignItems="center">
            <Typography fontWeight={600}>{t('ai.tokens')}</Typography>
            <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreate(true)}>{t('ai.newToken')}</Button>
          </Stack>
        </CardContent>
        {tokens.isError && <Box sx={{ p: 2 }}><QueryError error={tokens.error} /></Box>}
        <TableContainer>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('ai.name')}</TableCell><TableCell>{t('ai.scopes')}</TableCell><TableCell>{t('ai.createdBy')}</TableCell>
              <TableCell>{t('ai.lastUsed')}</TableCell><TableCell>{t('ai.expires')}</TableCell><TableCell />
            </TableRow></TableHead>
            <TableBody>
              {(tokens.data ?? []).map(x => (
                <TableRow key={x.id} hover>
                  <TableCell><b>{x.name}</b> <Typography variant="caption" color="text.secondary" dir="ltr">{x.prefix}…</Typography></TableCell>
                  <TableCell>{x.scopes.map(s => <Chip key={s} size="small" label={t(`ai.scope.${s}`)} color={s === 'manage' ? 'warning' : s === 'activity' ? 'secondary' : 'default'} sx={{ m: 0.25 }} />)}</TableCell>
                  <TableCell dir="ltr">{x.createdBy}</TableCell>
                  <TableCell>{x.lastUsedUtc ? `${fmtDate(x.lastUsedUtc, i18n.language)} (${x.lastUsedFrom ?? '?'})` : '—'}</TableCell>
                  <TableCell>{x.expired ? <Chip size="small" color="error" label={t('ai.expired')} /> : x.expiresUtc ? fmtDate(x.expiresUtc, i18n.language) : t('ai.never')}</TableCell>
                  <TableCell align="right"><Tooltip title={t('ai.revoke')}><IconButton size="small" color="error" onClick={() => setRevoke(x)}><DeleteIcon fontSize="small" /></IconButton></Tooltip></TableCell>
                </TableRow>
              ))}
              {tokens.data?.length === 0 && <TableRow><TableCell colSpan={6} align="center">{t('ai.noTokens')}</TableCell></TableRow>}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>

      <Card><CardContent>
        <Typography fontWeight={600} gutterBottom>{t('ai.tools')}</Typography>
        <Stack spacing={0.75}>
          {(tools.data ?? []).map(x => (
            <Stack key={x.name} direction="row" spacing={1} alignItems="center">
              <Chip size="small" label={x.readOnly ? t('ai.readTool') : x.destructive ? t('ai.dangerTool') : t('ai.actionTool')}
                color={x.readOnly ? 'default' : x.destructive ? 'error' : 'warning'} sx={{ minWidth: 70 }} />
              <Typography variant="body2" dir="ltr" sx={{ fontFamily: 'Consolas, monospace', minWidth: 190 }}>{x.name}</Typography>
              <Typography variant="caption" color="text.secondary" dir="ltr">{x.description}</Typography>
            </Stack>
          ))}
        </Stack>
      </CardContent></Card>

      {create && <CreateTokenDialog url={url} onClose={() => setCreate(false)} onCreated={s => { setCreate(false); setSecret(s); void qc.invalidateQueries({ queryKey: ['mcp-tokens'] }) }} />}
      {secret && <SecretDialog url={url} secret={secret} onClose={() => setSecret(null)} />}
      <ConfirmDialog open={!!revoke} danger title={t('ai.revoke')} text={t('ai.revokeText', { name: revoke?.name })} busy={del.isPending}
        onConfirm={() => revoke && del.mutate(revoke)} onClose={() => setRevoke(null)} />
    </Stack>
  )
}

function CreateTokenDialog({ onClose, onCreated }: { url: string; onClose: () => void; onCreated: (secret: string) => void }) {
  const { t } = useTranslation()
  const notify = useNotify()
  const [name, setName] = useState('')
  const [sel, setSel] = useState<McpScope[]>(['read'])
  const [days, setDays] = useState(90)
  const save = useMutation({
    mutationFn: () => api.post<{ secret: string }>('/api/mcp/tokens', { name, scopes: sel, days: days > 0 ? days : null }),
    onSuccess: r => onCreated(r.secret), onError: e => notify(e.message, 'error'),
  })
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{t('ai.newToken')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField label={t('ai.name')} value={name} onChange={e => setName(e.target.value)} placeholder="claude-agent" slotProps={{ htmlInput: { dir: 'ltr' } }} />
          <FormGroup>
            {scopes.map(s => (
              <FormControlLabel key={s} control={<Checkbox checked={sel.includes(s)} onChange={e => setSel(e.target.checked ? [...sel, s] : sel.filter(x => x !== s))} />}
                label={<Box><Typography variant="body2">{t(`ai.scope.${s}`)}</Typography><Typography variant="caption" color="text.secondary">{t(`ai.scopeHelp.${s}`)}</Typography></Box>} />
            ))}
          </FormGroup>
          <TextField type="number" label={t('ai.validDays')} value={days} onChange={e => setDays(Number(e.target.value))} helperText={t('ai.validDaysHelp')} sx={{ width: 220 }} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" disabled={!name.trim() || sel.length === 0 || save.isPending} onClick={() => save.mutate()}>{t('common.create')}</Button>
      </DialogActions>
    </Dialog>
  )
}

function SecretDialog({ url, secret, onClose }: { url: string; secret: string; onClose: () => void }) {
  const { t } = useTranslation()
  const claudeCode = `claude mcp add --transport http serverguard ${url} --header "Authorization: Bearer ${secret}"`
  const json = JSON.stringify({ mcpServers: { serverguard: { type: 'http', url, headers: { Authorization: `Bearer ${secret}` } } } }, null, 2)
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{t('ai.secretTitle')}</DialogTitle>
      <DialogContent>
        <Stack spacing={2}>
          <Alert severity="warning">{t('ai.secretHelp')}</Alert>
          <CopyField value={secret} />
          <Typography fontWeight={600}>Claude Code</Typography>
          <CopyField value={claudeCode} />
          <Typography fontWeight={600}>{t('ai.jsonConfig')}</Typography>
          <TextField multiline fullWidth value={json}
            slotProps={{ htmlInput: { dir: 'ltr' }, input: { readOnly: true, sx: { fontFamily: 'Consolas, monospace', fontSize: 13 } } }} />
          <Alert severity="info">{t('ai.certHelp')}</Alert>
        </Stack>
      </DialogContent>
      <DialogActions><Button variant="contained" onClick={onClose}>{t('common.done')}</Button></DialogActions>
    </Dialog>
  )
}
