import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Button, Card, Chip, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Typography,
} from '@mui/material'
import VerifiedIcon from '@mui/icons-material/VerifiedUser'
import { api, type AuditEntry, type ChainVerification } from '../api'

export function Audit() {
  const { t, i18n } = useTranslation()
  const entries = useQuery({ queryKey: ['audit'], queryFn: () => api.get<AuditEntry[]>('/api/audit?take=500') })
  const verify = useMutation({ mutationFn: () => api.get<ChainVerification>('/api/audit/verify') })

  return (
    <Stack spacing={2}>
      <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1}>
        <Typography variant="h5" fontWeight={700}>{t('audit.title')}</Typography>
        <Button variant="outlined" startIcon={<VerifiedIcon />} onClick={() => verify.mutate()} disabled={verify.isPending}>
          {t('audit.verifyChain')}
        </Button>
      </Stack>

      {verify.data && (verify.data.isValid
        ? <Alert severity="success">{t('audit.chainOk')}</Alert>
        : <Alert severity="error">{t('audit.chainBroken', { seq: verify.data.brokenAtSequence, reason: verify.data.reason })}</Alert>)}
      {entries.isError && <Alert severity="error">{entries.error.message}</Alert>}

      <Card>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>#</TableCell>
                <TableCell>{t('audit.time')}</TableCell>
                <TableCell>{t('audit.actor')}</TableCell>
                <TableCell>{t('audit.action')}</TableCell>
                <TableCell>{t('audit.target')}</TableCell>
                <TableCell>{t('audit.result')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {[...(entries.data ?? [])].reverse().map(e => (
                <TableRow key={e.sequence} hover>
                  <TableCell>{e.sequence}</TableCell>
                  <TableCell sx={{ whiteSpace: 'nowrap' }}>{new Date(e.timestampUtc).toLocaleString(i18n.language)}</TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{e.actor}</TableCell>
                  <TableCell><code>{e.action}</code></TableCell>
                  <TableCell sx={{ direction: 'ltr' }}>{e.target}</TableCell>
                  <TableCell>
                    <Chip size="small" color={e.success ? 'success' : 'error'} label={e.success ? t('audit.ok') : t('audit.failed')} />
                  </TableCell>
                </TableRow>
              ))}
              {entries.data?.length === 0 && (
                <TableRow><TableCell colSpan={6} align="center">{t('audit.empty')}</TableCell></TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
    </Stack>
  )
}
