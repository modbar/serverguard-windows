import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Box, Card, CardContent, IconButton, Link, Stack, Tooltip, Typography } from '@mui/material'
import type { GuideStep } from './steps'
import HelpIcon from '@mui/icons-material/HelpOutline'
import CloseIcon from '@mui/icons-material/Close'

const KEY = 'sg.steps.hidden'

/** A page's content with a "Steps" guide beside it (below it on a narrow screen). The admin can hide it; the choice is remembered. */
export function WithSteps({ title, steps, children }: { title?: string; steps: GuideStep[]; children: ReactNode }) {
  const { t } = useTranslation()
  const [hidden, setHidden] = useState(() => localStorage.getItem(KEY) === '1')
  const toggle = (v: boolean) => { setHidden(v); localStorage.setItem(KEY, v ? '1' : '0') }
  return (
    <Box sx={{ display: 'flex', gap: 2, alignItems: 'flex-start', flexDirection: { xs: 'column', lg: 'row' } }}>
      <Box sx={{ flex: 1, minWidth: 0, width: '100%' }}>{children}</Box>
      {hidden ? (
        <Tooltip title={t('steps.show')}>
          <IconButton size="small" onClick={() => toggle(false)} aria-label={t('steps.show')} sx={{ order: { xs: -1, lg: 0 } }}><HelpIcon /></IconButton>
        </Tooltip>
      ) : (
        <Card variant="outlined" sx={{ order: { xs: -1, lg: 0 }, width: { xs: '100%', lg: 300 }, flexShrink: 0, position: { lg: 'sticky' }, top: { lg: 80 }, bgcolor: 'action.hover' }}>
          <CardContent>
            <Stack direction="row" alignItems="center" sx={{ mb: 1 }}>
              <HelpIcon fontSize="small" color="primary" />
              <Typography fontWeight={600} sx={{ flex: 1, mx: 0.5 }}>{title ?? t('steps.title')}</Typography>
              <IconButton size="small" onClick={() => toggle(true)} aria-label={t('steps.hide')}><CloseIcon fontSize="small" /></IconButton>
            </Stack>
              <Box component="ol" sx={{ m: 0, paddingInlineStart: 2.5 }}>
                {steps.map((s, i) => (
                  <Box component="li" key={i} sx={{ mb: 1 }}>
                    <Typography variant="body2">{s.text}</Typography>
                    {s.action && s.onAction && (
                      <Link component="button" variant="body2" onClick={s.onAction} sx={{ verticalAlign: 'baseline' }}>{s.action}</Link>
                    )}
                  </Box>
                ))}
              </Box>
          </CardContent>
        </Card>
      )}
    </Box>
  )
}
