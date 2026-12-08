import { createContext, useCallback, useContext, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle, IconButton, InputAdornment,
  MenuItem, Snackbar, TextField, Tooltip, type TextFieldProps,
} from '@mui/material'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import { api, ouPath, type OrganizationalUnit } from '../api'

// ---------------- Snackbar notifications ----------------

type Notify = (message: string, severity?: 'success' | 'error' | 'info') => void
const NotifyContext = createContext<Notify>(() => {})

export function NotifyProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  const [msg, setMsg] = useState<{ text: string; severity: 'success' | 'error' | 'info' } | null>(null)
  // A held four-eyes action reaches pages as an error: show it as information instead.
  const notify = useCallback<Notify>((text, severity = 'success') =>
    setMsg(text === 'APPROVAL_REQUIRED' ? { text: t('apr.held'), severity: 'info' } : { text, severity }), [t])
  return (
    <NotifyContext.Provider value={notify}>
      {children}
      <Snackbar open={!!msg} autoHideDuration={5000} onClose={() => setMsg(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}>
        {msg ? <Alert severity={msg.severity} variant="filled" onClose={() => setMsg(null)}>{msg.text}</Alert> : undefined}
      </Snackbar>
    </NotifyContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export const useNotify = () => useContext(NotifyContext)

// ---------------- Confirmation ----------------

export function ConfirmDialog({ open, title, text, danger, busy, onConfirm, onClose }: {
  open: boolean; title: string; text: ReactNode; danger?: boolean; busy?: boolean; onConfirm: () => void; onClose: () => void
}) {
  const { t } = useTranslation()
  return (
    <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent><DialogContentText component="div">{text}</DialogContentText></DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="contained" color={danger ? 'error' : 'primary'} disabled={busy} onClick={onConfirm}>
          {t('common.confirm')}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

// ---------------- One-time secret (generated password) ----------------

export function SecretDialog({ secret, account, onClose }: { secret: string | null; account?: string; onClose: () => void }) {
  const { t } = useTranslation()
  return (
    <Dialog open={!!secret} onClose={onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{t('users.generatedTitle')}</DialogTitle>
      <DialogContent>
        <Alert severity="warning" sx={{ mb: 2 }}>{t('users.generatedHelp')}</Alert>
        {account && <DialogContentText sx={{ mb: 1, direction: 'ltr' }}>{account}</DialogContentText>}
        <CopyField value={secret ?? ''} />
      </DialogContent>
      <DialogActions><Button variant="contained" onClick={onClose}>{t('common.done')}</Button></DialogActions>
    </Dialog>
  )
}

export function CopyField({ value }: { value: string }) {
  const { t } = useTranslation()
  return (
    <TextField fullWidth value={value} slotProps={{
      input: {
        readOnly: true,
        sx: { fontFamily: 'Consolas, monospace', direction: 'ltr' },
        endAdornment: (
          <InputAdornment position="end">
            <Tooltip title={t('common.copy')}>
              <IconButton onClick={() => void navigator.clipboard?.writeText(value)}><ContentCopyIcon /></IconButton>
            </Tooltip>
          </InputAdornment>
        ),
      },
    }} />
  )
}

// ---------------- OU (department) picker ----------------

// eslint-disable-next-line react-refresh/only-export-components
export const useOus = () => useQuery({ queryKey: ['ous'], queryFn: () => api.get<OrganizationalUnit[]>('/api/directory/ous') })

export function OuSelect({ value, onChange, emptyLabel, exclude, ...rest }: {
  value: string; onChange: (dn: string) => void; emptyLabel?: string; exclude?: (dn: string) => boolean
} & Omit<TextFieldProps, 'value' | 'onChange' | 'select'>) {
  const { t } = useTranslation()
  const ous = useOus()
  const sorted = [...(ous.data ?? [])].filter(o => !exclude?.(o.distinguishedName)).sort((a, b) => ouPath(a.distinguishedName).localeCompare(ouPath(b.distinguishedName)))
  return (
    <TextField select value={value} onChange={e => onChange(e.target.value)} {...rest}
      slotProps={{ select: { displayEmpty: true }, inputLabel: { shrink: true } }}>
      <MenuItem value="">{emptyLabel ?? t('ous.defaultContainer')}</MenuItem>
      {sorted.map(o => (
        <MenuItem key={o.distinguishedName} value={o.distinguishedName}>{ouPath(o.distinguishedName)}</MenuItem>
      ))}
    </TextField>
  )
}

/** Shows an AD/PowerShell error; a 503 usually means there is no domain yet. */
export function QueryError({ error }: { error: Error }) {
  const { t } = useTranslation()
  const status = (error as { status?: number }).status
  // 503 + a missing AD/GPO module = no domain yet (informational); anything else is a real error.
  const noDomain = status === 503 && /ActiveDirectory|GroupPolicy|Get-AD|domain/i.test(error.message)
  return (
    <Alert severity={noDomain ? 'info' : 'error'}>
      {noDomain ? t('directory.unavailable') : t('common.error')}
      <br /><small style={{ direction: 'ltr', display: 'inline-block' }}>{error.message}</small>
    </Alert>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export const fmtDate = (iso: string | undefined, lng: string) =>
  iso ? new Date(iso).toLocaleString(lng, { dateStyle: 'medium', timeStyle: 'short' }) : '—'
