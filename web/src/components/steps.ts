import { useTranslation } from 'react-i18next'

/** One step of a guide: its text, and optionally a link that takes the admin where the step is done. */
export interface GuideStep { text: string; action?: string; onAction?: () => void }

/** Steps from i18n (an array of strings under key), with links for some of them: actions[i] = [label, handler]. */
export function useSteps(key: string, actions: Record<number, [string, () => void]> = {}): GuideStep[] {
  const { t } = useTranslation()
  const list = t(key, { returnObjects: true }) as unknown
  return (Array.isArray(list) ? (list as string[]) : []).map((text, i) => ({ text, action: actions[i]?.[0], onAction: actions[i]?.[1] }))
}
