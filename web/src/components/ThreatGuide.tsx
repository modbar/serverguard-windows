import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Alert, Box, Button, Chip, Collapse } from '@mui/material'
import HelpIcon from '@mui/icons-material/HelpOutline'

/**
 * A threat's type (chip) and, on demand, short steps to handle it. `group` picks the text set: attack detections by
 * their kind, Defender threats by their category. Unknown types use the generic "other" text.
 */
export function ThreatGuide({ group, type, active, actions }: { group: 'detection' | 'defender'; type: string; active?: boolean; actions?: ReactNode }) {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState(false)
  const key = i18n.exists(`guide.${group}.${type}.name`) ? `guide.${group}.${type}` : `guide.${group}.other`
  const steps = t(`${key}.steps`, { returnObjects: true }) as string[]
  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
        <Chip size="small" variant="outlined" color={active ? 'error' : 'default'} label={t(`${key}.name`)} />
        <Button size="small" startIcon={<HelpIcon />} onClick={() => setOpen(!open)} sx={{ py: 0 }}>
          {open ? t('guide.hide') : t('guide.how')}
        </Button>
      </Box>
      <Collapse in={open} unmountOnExit>
        <Alert severity={active ? 'error' : 'info'} icon={false} sx={{ mt: 1 }}>
          {active && <Box fontWeight={600} mb={0.5}>{t('guide.actNow')}</Box>}
          <Box component="ol" sx={{ m: 0, paddingInlineStart: 2.5 }}>
            {steps.map(s => <li key={s}>{s}</li>)}
          </Box>
          {actions && <Box sx={{ mt: 1, display: 'flex', gap: 1, flexWrap: 'wrap' }}>{actions}</Box>}
        </Alert>
      </Collapse>
    </Box>
  )
}
