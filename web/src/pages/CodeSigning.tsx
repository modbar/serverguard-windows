import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Card, CardContent, Chip, IconButton, LinearProgress, Stack, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, Typography,
} from '@mui/material'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import { api, type CodeSigningOverview, type Me } from '../api'
import { QueryError, fmtDate } from '../components/common'
import { SigningAuthorityCard } from './SigningAuthority'

const cn = (subject?: string | null) => subject?.match(/CN=("[^"]+"|[^,]+)/)?.[1]?.replace(/"/g, '') ?? subject ?? ''

/** A long command, wrapped and left-to-right, with a copy button. */
function Command({ value }: { value: string }) {
  const { t } = useTranslation()
  return (
    <Stack direction="row" alignItems="flex-start" spacing={1} sx={{ bgcolor: 'action.hover', borderRadius: 1, p: 1 }}>
      <Box component="code" dir="ltr" sx={{ flexGrow: 1, fontFamily: 'Consolas, monospace', fontSize: 13, whiteSpace: 'pre-wrap', wordBreak: 'break-all', textAlign: 'left' }}>{value}</Box>
      <Tooltip title={t('common.copy')}><IconButton size="small" onClick={() => void navigator.clipboard?.writeText(value)}><ContentCopyIcon fontSize="small" /></IconButton></Tooltip>
    </Stack>
  )
}

const severity: Record<string, 'success' | 'warning' | 'error'> = { signed: 'success', unsigned: 'warning', partial: 'warning', mixed: 'warning', invalid: 'error' }

export function CodeSigning({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const q = useQuery({ queryKey: ['code-signing'], queryFn: () => api.get<CodeSigningOverview>('/api/code-signing') })
  if (q.isError) return <QueryError error={q.error} />
  if (q.isPending) return <LinearProgress />
  const d = q.data
  const date = (iso?: string | null) => (iso ? fmtDate(iso, i18n.language) : '—')
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t('nav.codeSigning')}</Typography>
      <Alert severity="info">{t('cs.help')}</Alert>
      <Alert severity={severity[d.verdict] ?? 'info'}>
        {t(`cs.verdict.${d.verdict === 'signed' && d.internal ? 'signedInternal' : d.verdict}`, { publisher: cn(d.publisher), date: date(d.certificateExpires), defaultValue: d.verdict })}
      </Alert>
      {d.warnings.map(w => (
        <Alert key={w} severity={w === 'expired' || w === 'no-timestamp' ? 'error' : w === 'missing' ? 'info' : 'warning'}>
          {t(`cs.warn.${w}`, { date: date(d.certificateExpires), defaultValue: w })}
        </Alert>
      ))}

      <Card variant="outlined"><CardContent>
        <Typography variant="h6" gutterBottom>{t('cs.files')}</Typography>
        <Box sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('cs.col.program')}</TableCell><TableCell>{t('cs.col.version')}</TableCell><TableCell>{t('cs.col.state')}</TableCell>
              <TableCell>{t('cs.col.publisher')}</TableCell><TableCell>{t('cs.col.until')}</TableCell><TableCell>{t('cs.col.stamped')}</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {d.files.map(f => (
                <TableRow key={f.role}>
                  <TableCell>
                    <Typography variant="body2" fontWeight={600}>{t(`cs.role.${f.role}`, { defaultValue: f.role })}</Typography>
                    <Typography variant="caption" color="text.secondary" dir="ltr">{f.name}</Typography>
                  </TableCell>
                  <TableCell dir="ltr">{f.version ?? '—'}</TableCell>
                  <TableCell>
                    {!f.exists ? <Chip size="small" label={t('cs.state.missing')} />
                      : f.valid ? <Chip size="small" color="success" label={t('cs.state.valid')} />
                        : f.signed ? <Chip size="small" color="error" label={f.problem ?? t('cs.state.invalid')} />
                          : <Chip size="small" color="warning" label={t('cs.state.unsigned')} />}
                  </TableCell>
                  <TableCell>
                    {f.subject ? <>
                      <Typography variant="body2">{cn(f.subject)}</Typography>
                      <Typography variant="caption" color="text.secondary" dir="ltr" sx={{ fontFamily: 'monospace' }}>{f.thumbprint}</Typography>
                    </> : '—'}
                  </TableCell>
                  <TableCell>{date(f.notAfter)}</TableCell>
                  <TableCell>{f.signed ? (f.timestampUtc ? date(f.timestampUtc) : <Chip size="small" color="error" label={t('cs.state.noStamp')} />) : '—'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      </CardContent></Card>

      <SigningAuthorityCard superAdmin={me.roles.includes('SuperAdmin')} Command={Command} />

      <Card variant="outlined"><CardContent><Stack spacing={1.5}>
        <Typography variant="h6">{t('cs.how')}</Typography>
        <Typography variant="body2">{t('cs.howIntro')}</Typography>
        {(['cloud', 'ca', 'internal'] as const).map(k => (
          <Box key={k}>
            <Typography variant="subtitle2">{t(`cs.opt.${k}.title`)}</Typography>
            <Typography variant="body2" color="text.secondary">{t(`cs.opt.${k}.text`)}</Typography>
          </Box>
        ))}
        <Typography variant="subtitle2">{t('cs.build')}</Typography>
        <Command value={String.raw`.\deploy\Build-Package.ps1 -SignThumbprint <THUMBPRINT> -RequireSigned`} />
        <Command value={String.raw`$env:SG_SIGN_PFX_PASSWORD = '...'; .\deploy\Build-Package.ps1 -SignPfx C:\certs\serverguard.pfx -RequireSigned`} />
        <Command value={String.raw`.\deploy\Build-Package.ps1 -TrustedSigningMetadata .\metadata.json -TrustedSigningDlib <path>\Azure.CodeSigning.Dlib.dll -RequireSigned`} />
        <Typography variant="body2" color="text.secondary">{t('cs.buildNote')}</Typography>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={1}>
        <Typography variant="h6">{t('cs.protects')}</Typography>
        <Box component="ul" sx={{ m: 0, ps: 3 }}>
          {[1, 2, 3].map(i => <li key={i}><Typography variant="body2">{t(`cs.protect${i}`)}</Typography></li>)}
        </Box>
      </Stack></CardContent></Card>
    </Stack>
  )
}
