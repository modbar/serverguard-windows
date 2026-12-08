// Mirrors ServerGuard.Core.Security.Policies.Matrix (the server enforces it; this only hides buttons).
const matrix = {
  manageDomain: ['SuperAdmin'],
  joinDevices: ['SuperAdmin'],
  manageDirectory: ['SuperAdmin', 'DirectoryOperator'],
  resetPasswords: ['SuperAdmin', 'DirectoryOperator', 'Helpdesk'],
  viewActivity: ['SuperAdmin'],
  manageSecurity: ['SuperAdmin', 'SecurityOperator'],
  viewAudit: ['SuperAdmin', 'Auditor', 'SecurityOperator'],
} as const

export type Permission = keyof typeof matrix

export const can = (roles: string[], p: Permission) => matrix[p].some(r => roles.includes(r))
