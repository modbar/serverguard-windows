import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Box, Button, Card, CardContent, Chip, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography,
} from '@mui/material'
import DownloadIcon from '@mui/icons-material/Download'
import { api, type IssuedPfx, type SigningAuthorityView, type SigningProfile } from '../api'
import { CopyField, fmtDate, useNotify } from '../components/common'

/** Saves the .pfx from the base64 the server returned once. */
function savePfx(r: IssuedPfx) {
  const bytes = Uint8Array.from(atob(r.pfxBase64), c => c.charCodeAt(0))
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }))
  a.download = r.fileName
  a.click()
  URL.revokeObjectURL(a.href)
}

const emptyProfile: SigningProfile = { publisherName: '', organization: '', city: '', state: '', country: '' }

/** ServerGuard's own code-signing authority: a free in-house copy of how Azure Artifact Signing works. */
export function SigningAuthorityCard({ superAdmin, Command }: { superAdmin: boolean; Command: (p: { value: string }) => React.ReactNode }) {
  const { t, i18n } = useTranslation()
  const notify = useNotify()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['signing-authority'], queryFn: () => api.get<SigningAuthorityView>('/api/code-signing/authority') })
  const [profile, setProfile] = useState<SigningProfile>(emptyProfile)
  const [replace, setReplace] = useState(false)
  const [days, setDays] = useState('3')
  const [purpose, setPurpose] = useState('')
  const [issued, setIssued] = useState<IssuedPfx | null>(null)
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['signing-authority'] }); void qc.invalidateQueries({ queryKey: ['code-signing'] }) }
  const create = useMutation({
    mutationFn: () => api.post<SigningAuthorityView>('/api/code-signing/authority', { profile, replace }),
    onSuccess: () => { notify(t('settings.saved')); setReplace(false); setIssued(null); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const issue = useMutation({
    mutationFn: () => api.post<IssuedPfx>('/api/code-signing/authority/issue', { days: Number(days), purpose: purpose || null }),
    onSuccess: r => { setIssued(r); savePfx(r); refresh() }, onError: e => notify(e.message, 'error'),
  })
  const d = q.data
  if (!d) return null
  const date = (iso?: string | null) => (iso ? fmtDate(iso, i18n.language) : '—')
  const field = (k: keyof SigningProfile, label: string, ltr = false) => (
    <TextField size="small" label={label} value={profile[k] ?? ''} onChange={e => setProfile({ ...profile, [k]: e.target.value })}
      slotProps={ltr ? { htmlInput: { dir: 'ltr' } } : undefined} />
  )
  const showForm = superAdmin && (!d.exists || replace)

  return (
    <Card variant="outlined"><CardContent><Stack spacing={1.5}>
      <Typography variant="h6">{t('sga.title')}</Typography>
      <Typography variant="body2">{t('sga.help')}</Typography>
      <Alert severity="info">{t('sga.diff')}</Alert>
      {!superAdmin && <Alert severity="info">{t('sga.adminOnly')}</Alert>}

      {d.exists && d.root && d.issuing && (
        <Stack spacing={1}>
          {[['root', d.root], ['issuing', d.issuing]].map(([k, c]) => typeof c === 'object' && (
            <Box key={k as string}>
              <Typography variant="subtitle2">{t(`sga.${k as string}`)}</Typography>
              <Typography variant="body2" dir="ltr" sx={{ textAlign: 'left' }}>{c.subject}</Typography>
              <Typography variant="caption" color="text.secondary">
                <span dir="ltr" style={{ fontFamily: 'monospace' }}>{c.thumbprint}</span> · {t('sga.until', { at: date(c.notAfter) })}
              </Typography>
            </Box>
          ))}
          <Typography variant="caption" color="text.secondary">
            {t('sga.identity')}: <span dir="ltr" style={{ fontFamily: 'monospace' }}>{d.identityOid}</span> · {t('sga.created', { user: d.createdBy ?? '', at: date(d.createdUtc) })}
          </Typography>
          <Alert severity={d.rootTrustedHere ? 'success' : 'warning'}>{d.rootTrustedHere ? t('sga.trustedHere') : t('sga.notTrustedHere')}</Alert>
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
            <Button size="small" variant="outlined" startIcon={<DownloadIcon />} href="/api/code-signing/authority/root.cer">{t('sga.downloadRoot')}</Button>
            <Button size="small" variant="outlined" startIcon={<DownloadIcon />} href="/api/code-signing/authority/issuing.cer">{t('sga.downloadIssuing')}</Button>
            {superAdmin && !replace && <Button size="small" color="warning" onClick={() => { setProfile({ ...emptyProfile, ...d.profile }); setReplace(true) }}>{t('sga.replace')}</Button>}
          </Stack>

          <Typography variant="subtitle2">{t('sga.trustTitle')}</Typography>
          <Typography variant="body2" color="text.secondary">{t('sga.trustDomain')}</Typography>
          <Command value="certutil -dspublish -f ServerGuard-Root-CA.cer RootCA" />
          <Typography variant="body2" color="text.secondary">{t('sga.trustBuild')}</Typography>
          <Command value={String.raw`Import-Certificate -FilePath .\ServerGuard-Root-CA.cer -CertStoreLocation Cert:\LocalMachine\Root`} />
        </Stack>
      )}

      {showForm && (
        <Stack spacing={1.5}>
          {replace && <Alert severity="warning">{t('sga.replaceWarn')}</Alert>}
          {field('publisherName', t('sga.publisher'))}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
            {field('organization', t('sga.organization'))}
            {field('city', t('sga.city'))}
            {field('state', t('sga.state'))}
            {field('country', t('sga.country'), true)}
          </Stack>
          <Stack direction="row" spacing={1}>
            <Button variant="contained" color={replace ? 'warning' : 'primary'} disabled={create.isPending || !profile.publisherName.trim()} onClick={() => create.mutate()}>
              {replace ? t('sga.replace') : t('sga.create')}
            </Button>
            {replace && <Button color="inherit" onClick={() => setReplace(false)}>{t('common.cancel')}</Button>}
          </Stack>
        </Stack>
      )}

      {d.exists && superAdmin && !replace && (
        <Stack spacing={1.5}>
          <Typography variant="subtitle2">{t('sga.issueTitle')}</Typography>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
            <TextField size="small" type="number" label={t('sga.days')} value={days} onChange={e => setDays(e.target.value)} sx={{ maxWidth: 160 }} />
            <TextField size="small" label={t('sga.purpose')} value={purpose} onChange={e => setPurpose(e.target.value)} sx={{ flexGrow: 1 }} />
            <Button variant="contained" disabled={issue.isPending} onClick={() => issue.mutate()}>{t('sga.issue')}</Button>
          </Stack>
          {issued && (
            <Alert severity="success">
              <Stack spacing={1}>
                <Typography variant="body2">{t('sga.issuedNote')}</Typography>
                <Typography variant="caption">{t('sga.password')}</Typography>
                <Box sx={{ maxWidth: 420 }}><CopyField value={issued.password} /></Box>
                <Typography variant="caption">{t('sga.signWith')}</Typography>
                <Command value={`$env:SG_SIGN_PFX_PASSWORD = '${issued.password}'; .\\deploy\\Build-Package.ps1 -SignPfx .\\${issued.fileName} -RequireSigned`} />
              </Stack>
            </Alert>
          )}
        </Stack>
      )}

      {d.issued.length > 0 && (
        <>
          <Typography variant="subtitle2">{t('sga.issuedTitle')}</Typography>
          <Box sx={{ overflowX: 'auto' }}><Table size="small">
            <TableHead><TableRow>
              <TableCell>{t('sga.colIssued')}</TableCell><TableCell>{t('sga.colBy')}</TableCell><TableCell>{t('sga.colUntil')}</TableCell>
              <TableCell>{t('sga.colPurpose')}</TableCell><TableCell>{t('sga.colThumb')}</TableCell>
            </TableRow></TableHead>
            <TableBody>{d.issued.map(c => (
              <TableRow key={c.thumbprint}>
                <TableCell>{date(c.issuedUtc)}</TableCell>
                <TableCell dir="ltr">{c.issuedBy}</TableCell>
                <TableCell>
                  {date(c.notAfter)}{' '}
                  <Chip size="small" color={new Date(c.notAfter) > new Date() ? 'success' : 'default'} label={new Date(c.notAfter) > new Date() ? t('sga.active') : t('sga.ended')} />
                </TableCell>
                <TableCell>{c.purpose ?? '—'}</TableCell>
                <TableCell dir="ltr" sx={{ fontFamily: 'monospace', fontSize: 12 }}>{c.thumbprint}</TableCell>
              </TableRow>
            ))}</TableBody>
          </Table></Box>
        </>
      )}
    </Stack></CardContent></Card>
  )
}
