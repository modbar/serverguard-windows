import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Autocomplete, MenuItem, TextField } from '@mui/material'
import { api, type AccessLevel, type AdGroup } from '../../api'

/** Group/account picker: domain groups as suggestions, free text accepted (DOMAIN\name). */
export function IdentityInput({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  const groups = useQuery({ queryKey: ['groups'], queryFn: () => api.get<AdGroup[]>('/api/directory/groups'), retry: false })
  return (
    <Autocomplete freeSolo fullWidth options={(groups.data ?? []).filter(g => !g.isCritical || g.name.includes('Users')).map(g => g.samAccountName)}
      inputValue={value} onInputChange={(_, v) => onChange(v)}
      renderInput={p => <TextField {...p} size="small" label={label} slotProps={{ htmlInput: { ...p.inputProps, dir: 'ltr' } }} />} />
  )
}

export function LevelSelect({ value, onChange }: { value: AccessLevel; onChange: (v: AccessLevel) => void }) {
  const { t } = useTranslation()
  return (
    <TextField select size="small" value={value} onChange={e => onChange(e.target.value as AccessLevel)} sx={{ minWidth: 150 }}>
      <MenuItem value="read">{t('shares.level.read')}</MenuItem>
      <MenuItem value="modify">{t('shares.level.modify')}</MenuItem>
      <MenuItem value="fullControl">{t('shares.level.fullControl')}</MenuItem>
    </TextField>
  )
}
