import { useTranslation } from 'react-i18next'
import { Card, CardContent, Stack, Typography } from '@mui/material'
import ConstructionIcon from '@mui/icons-material/Construction'

export function ComingSoon({ titleKey, phase }: { titleKey: string; phase: string }) {
  const { t } = useTranslation()
  return (
    <Stack spacing={2}>
      <Typography variant="h5" fontWeight={700}>{t(titleKey)}</Typography>
      <Card>
        <CardContent>
          <Stack direction="row" spacing={1} alignItems="center" color="text.secondary">
            <ConstructionIcon />
            <Typography>{t('common.comingSoon', { phase })}</Typography>
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
