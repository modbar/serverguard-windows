import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Alert, Box, Button, Card, CardContent, CircularProgress, Stack, TextField, Typography } from '@mui/material'
import { QRCodeSVG } from 'qrcode.react'
import LockIcon from '@mui/icons-material/Lock'
import { api, type Me } from '../api'

/** Blocks the app until the Windows-authenticated admin passes TOTP verification. */
export function MfaGate({ children }: { children: (me: Me) => ReactNode }) {
  const { t } = useTranslation()
  const me = useQuery({ queryKey: ['me'], queryFn: () => api.get<Me>('/api/auth/me') })
  const mfaOk = !!me.data && (!me.data.mfaRequired || me.data.mfaVerified)
  const branch = useQuery({
    queryKey: ['my-branch-flag'], enabled: mfaOk,
    queryFn: () => api.get<{ isBranchAdmin: boolean }>('/api/my-branch').catch(() => ({ isBranchAdmin: false })),
  })

  if (me.isPending) return <Center><CircularProgress /></Center>
  if (me.isError) return (
    <Center>
      <Alert severity="error" action={<Button onClick={() => me.refetch()}>{t('common.retry')}</Button>}>
        {t('common.error')}: {me.error.message}
      </Alert>
    </Center>
  )

  const data = me.data
  if (data.mfaRequired && !data.mfaVerified)
    return <Center>{data.mfaEnrolled ? <Verify /> : <Enroll />}</Center>
  if (branch.isPending) return <Center><CircularProgress /></Center>
  const full: Me = { ...data, branchAdmin: !!branch.data?.isBranchAdmin }
  if (data.roles.length === 0 && !full.branchAdmin)
    return <Center><Alert severity="warning">{t('roles.none')} ({data.user})</Alert></Center>
  return <>{children(full)}</>
}

function Verify() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [code, setCode] = useState('')
  const verify = useMutation({
    mutationFn: () => api.post('/api/auth/mfa/verify', { code }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['me'] }),
  })
  return (
    <Panel title={t('mfa.title')}>
      <Typography color="text.secondary">{t('mfa.verifyHelp')}</Typography>
      <CodeForm code={code} setCode={setCode} busy={verify.isPending} onSubmit={() => verify.mutate()} />
      {verify.isError && <Alert severity="error">{t('mfa.invalid')}</Alert>}
    </Panel>
  )
}

function Enroll() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [code, setCode] = useState('')
  const start = useMutation({ mutationFn: () => api.post<{ otpauthUri: string; secret: string }>('/api/auth/mfa/enroll') })
  const confirm = useMutation({
    mutationFn: () => api.post('/api/auth/mfa/confirm', { code }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['me'] }),
  })

  return (
    <Panel title={t('mfa.enrollTitle')}>
      {!start.data ? (
        <Button variant="contained" onClick={() => start.mutate()} disabled={start.isPending}>{t('mfa.start')}</Button>
      ) : (
        <>
          <Typography color="text.secondary">{t('mfa.enrollHelp')}</Typography>
          <Box sx={{ p: 2, bgcolor: '#fff', borderRadius: 2, alignSelf: 'center' }}>
            <QRCodeSVG value={start.data.otpauthUri} size={180} />
          </Box>
          <Typography variant="caption" sx={{ wordBreak: 'break-all', direction: 'ltr' }}>
            {t('mfa.manualKey')}: <code>{start.data.secret}</code>
          </Typography>
          <CodeForm code={code} setCode={setCode} busy={confirm.isPending} onSubmit={() => confirm.mutate()} />
          {confirm.isError && <Alert severity="error">{t('mfa.invalid')}</Alert>}
        </>
      )}
      {start.isError && <Alert severity="error">{start.error.message}</Alert>}
    </Panel>
  )
}

function CodeForm({ code, setCode, busy, onSubmit }: { code: string; setCode: (v: string) => void; busy: boolean; onSubmit: () => void }) {
  const { t } = useTranslation()
  return (
    <Stack component="form" direction="row" spacing={1} onSubmit={e => { e.preventDefault(); onSubmit() }}>
      <TextField
        autoFocus fullWidth label={t('mfa.code')} value={code}
        onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
        slotProps={{ htmlInput: { inputMode: 'numeric', autoComplete: 'one-time-code', dir: 'ltr' } }}
      />
      <Button type="submit" variant="contained" disabled={code.length !== 6 || busy}>{t('common.verify')}</Button>
    </Stack>
  )
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card sx={{ width: '100%', maxWidth: 440 }}>
      <CardContent>
        <Stack spacing={2}>
          <Stack direction="row" spacing={1} alignItems="center">
            <LockIcon color="primary" />
            <Typography variant="h6">{title}</Typography>
          </Stack>
          {children}
        </Stack>
      </CardContent>
    </Card>
  )
}

function Center({ children }: { children: ReactNode }) {
  return <Box sx={{ minHeight: '100vh', display: 'grid', placeItems: 'center', p: 2 }}>{children}</Box>
}
