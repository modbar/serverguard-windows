import { useQuery } from '@tanstack/react-query'
import { api, type SlaOverview } from '../api'

/** Each ticket's SLA by ticket id (empty when SLA is off or the service desk module is not there). */
export function useSla() {
  const q = useQuery({ queryKey: ['sla'], queryFn: () => api.get<SlaOverview>('/api/servicedesk/sla'), refetchInterval: 60_000, retry: false })
  return new Map((q.data?.settings.enabled ? q.data.tickets : []).map(s => [s.ticketId, s]))
}
