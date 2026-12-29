export function atLeast(version: string | undefined, min: string) {
  if (!version) return false
  const a = version.split(/[-+]/)[0].split('.').map(Number), b = min.split('.').map(Number)
  for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) > b[i]
  return true
}

export function inSubnet(ip: string | undefined, cidr: string) {
  if (!ip) return false
  const [net, bitsText] = cidr.split('/')
  const bits = Number(bitsText)
  const n = (s: string) => s.split('.').reduce((acc, x) => (acc << 8) + Number(x), 0) >>> 0
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
  return ((n(ip) & mask) >>> 0) === ((n(net) & mask) >>> 0)
}

/** The drive the agent will copy the users' folders to (it checks again): D: first, else another drive than C:. */
export function dataDrive(disks: { name: string }[]) {
  const letters = disks.map(d => d.name.replace(/\\$/, '').toUpperCase()).filter(l => /^[A-Z]:$/.test(l) && l !== 'C:')
  return letters.includes('D:') ? 'D:' : letters[0] ?? null
}
