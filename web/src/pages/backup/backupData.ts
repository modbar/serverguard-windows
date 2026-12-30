import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, type AgentSummary, type BackupSetState, type BackupSetView } from '../../api'
import { atLeast } from '../resetJoin/helpers'

export const MIN_BACKUP_AGENT = '1.27.0'

export const backupStateColor = (s: BackupSetState) => (s === 'ok' ? 'success' : s === 'old-home' ? 'default' : s === 'late' ? 'warning' : 'error')

/** The branch backup sets a device page offers (its own first), once the device can back up. */
export function useDeviceBackups(s: AgentSummary, enabled = true) {
  const q = useQuery({
    queryKey: ['device-backup', s.id], queryFn: () => api.get<BackupSetView[]>(`/api/agents/${s.id}/backup`),
    enabled: enabled && atLeast(s.agentVersion, MIN_BACKUP_AGENT),
  })
  const own = useMemo(() => (q.data ?? []).filter(b => b.machine.toUpperCase() === s.machineName.toUpperCase() && b.state !== 'old-home')
    .sort((a, b) => (b.lastUtc ?? '').localeCompare(a.lastUtc ?? ''))[0], [q.data, s.machineName])
  return { ...q, own: own && own.snapshots.length > 0 ? own : undefined }
}
