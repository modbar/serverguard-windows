import { useState, type ReactNode } from 'react'
import { NavLink, Outlet, matchPath, useLocation } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import {
  AppBar, Box, Button, Chip, Collapse, Divider, Drawer, IconButton, InputAdornment, List, ListItemButton, ListItemIcon,
  ListItemText, TextField, Toolbar, Typography, useMediaQuery, useTheme,
} from '@mui/material'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import SearchIcon from '@mui/icons-material/Search'
import MenuIcon from '@mui/icons-material/Menu'
import DashboardIcon from '@mui/icons-material/SpaceDashboard'
import DomainIcon from '@mui/icons-material/AccountTree'
import PeopleIcon from '@mui/icons-material/People'
import ComputerIcon from '@mui/icons-material/Computer'
import TimeIcon from '@mui/icons-material/Schedule'
import PolicyIcon from '@mui/icons-material/Policy'
import FolderSharedIcon from '@mui/icons-material/FolderShared'
import ShieldIcon from '@mui/icons-material/Shield'
import BackupIcon from '@mui/icons-material/Backup'
import CloudIcon from '@mui/icons-material/Cloud'
import RestoreIcon from '@mui/icons-material/SettingsBackupRestore'
import HistoryIcon from '@mui/icons-material/History'
import TranslateIcon from '@mui/icons-material/Translate'
import SettingsIcon from '@mui/icons-material/Settings'
import ActivityIcon from '@mui/icons-material/ManageSearch'
import JoinIcon from '@mui/icons-material/AddToQueue'
import InsightsIcon from '@mui/icons-material/Insights'
import AgentIcon from '@mui/icons-material/SmartToy'
import WebPolicyIcon from '@mui/icons-material/VpnLock'
import SoftwareIcon from '@mui/icons-material/Apps'
import LapsIcon from '@mui/icons-material/Key'
import BitLockerIcon from '@mui/icons-material/EnhancedEncryption'
import AppControlIcon from '@mui/icons-material/AppBlocking'
import CredProtectIcon from '@mui/icons-material/Key'
import HoneyIcon from '@mui/icons-material/PestControl'
import AttackPathIcon from '@mui/icons-material/Route'
import SysmonIcon from '@mui/icons-material/Visibility'
import CodeSigningIcon from '@mui/icons-material/Verified'
import ScoreIcon from '@mui/icons-material/GppGood'
import UpdatesIcon from '@mui/icons-material/SystemUpdateAlt'
import LifecycleIcon from '@mui/icons-material/PersonAddAlt1'
import ApprovalIcon from '@mui/icons-material/HowToReg'
import PrivilegedIcon from '@mui/icons-material/AdminPanelSettings'
import HelpdeskIcon from '@mui/icons-material/SupportAgent'
import AssetsIcon from '@mui/icons-material/Inventory2'
import BranchIcon from '@mui/icons-material/Store'
import NetworkIcon from '@mui/icons-material/Router'
import CertIcon from '@mui/icons-material/VerifiedUser'
import ReportIcon from '@mui/icons-material/Assessment'
import BranchAdminIcon from '@mui/icons-material/ManageAccounts'
import M365Icon from '@mui/icons-material/Business'
import StandbyIcon from '@mui/icons-material/SyncAlt'
import ReviewIcon from '@mui/icons-material/FactCheck'
import { can, type Permission } from '../perm'
import { setLanguage } from '../i18n'
import type { Me } from '../api'

const DRAWER = 260

type NavItem = { path: string; key: string; icon: ReactNode; phase?: string; perm?: Permission; branch?: boolean }
type NavGroup = { key: string; icon: ReactNode; items: NavItem[] }

// Shared with the router; only affects dev hot-reload granularity.
// eslint-disable-next-line react-refresh/only-export-components
export const navGroups: NavGroup[] = [
  {
    key: 'overview', icon: <DashboardIcon />, items: [
      { path: '/', key: 'dashboard', icon: <DashboardIcon /> },
      { path: '/my-branch', key: 'myBranch', icon: <BranchIcon />, branch: true },
      { path: '/approvals', key: 'approvals', icon: <ApprovalIcon /> },
      { path: '/reports', key: 'reports', icon: <ReportIcon />, perm: 'manageSecurity' },
    ],
  },
  {
    key: 'identity', icon: <DomainIcon />, items: [
      { path: '/domain', key: 'domain', icon: <DomainIcon /> },
      { path: '/users', key: 'users', icon: <PeopleIcon /> },
      { path: '/lifecycle', key: 'lifecycle', icon: <LifecycleIcon />, perm: 'resetPasswords' },
      { path: '/gpo', key: 'gpo', icon: <PolicyIcon /> },
      { path: '/privileged', key: 'privileged', icon: <PrivilegedIcon /> },
      { path: '/access-reviews', key: 'accessReviews', icon: <ReviewIcon />, perm: 'viewAudit' },
      { path: '/m365', key: 'm365', icon: <M365Icon />, perm: 'manageDomain' },
    ],
  },
  {
    key: 'devices', icon: <ComputerIcon />, items: [
      { path: '/devices', key: 'devices', icon: <ComputerIcon /> },
      { path: '/join', key: 'join', icon: <JoinIcon />, perm: 'joinDevices' },
      { path: '/helpdesk', key: 'helpdesk', icon: <HelpdeskIcon />, perm: 'resetPasswords' },
      { path: '/assets', key: 'assets', icon: <AssetsIcon />, perm: 'resetPasswords' },
      { path: '/time', key: 'time', icon: <TimeIcon />, perm: 'manageDomain' },
    ],
  },
  {
    key: 'software', icon: <UpdatesIcon />, items: [
      { path: '/updates', key: 'updates', icon: <UpdatesIcon />, perm: 'manageSecurity' },
      { path: '/software', key: 'software', icon: <SoftwareIcon />, perm: 'manageDomain' },
      { path: '/app-control', key: 'appControl', icon: <AppControlIcon />, perm: 'manageSecurity' },
      { path: '/code-signing', key: 'codeSigning', icon: <CodeSigningIcon />, perm: 'manageSecurity' },
    ],
  },
  {
    key: 'security', icon: <ShieldIcon />, items: [
      { path: '/security', key: 'security', icon: <ShieldIcon /> },
      { path: '/assessment', key: 'assessment', icon: <ScoreIcon />, perm: 'manageSecurity' },
      { path: '/attack-paths', key: 'attackPaths', icon: <AttackPathIcon />, perm: 'manageSecurity' },
      { path: '/credential-protection', key: 'credProtect', icon: <CredProtectIcon />, perm: 'manageSecurity' },
      { path: '/laps', key: 'laps', icon: <LapsIcon />, perm: 'manageSecurity' },
      { path: '/bitlocker', key: 'bitlocker', icon: <BitLockerIcon />, perm: 'manageSecurity' },
      { path: '/decoys', key: 'honey', icon: <HoneyIcon />, perm: 'manageSecurity' },
      { path: '/sysmon', key: 'sysmon', icon: <SysmonIcon />, perm: 'manageSecurity' },
    ],
  },
  {
    key: 'network', icon: <NetworkIcon />, items: [
      { path: '/network', key: 'network', icon: <NetworkIcon /> },
      { path: '/branch-admins', key: 'branchAdmins', icon: <BranchAdminIcon />, perm: 'manageDomain' },
      { path: '/shares', key: 'shares', icon: <FolderSharedIcon /> },
      { path: '/certificates', key: 'certificates', icon: <CertIcon />, perm: 'manageSecurity' },
      { path: '/webpolicy', key: 'webpolicy', icon: <WebPolicyIcon />, perm: 'manageDomain' },
      { path: '/activity', key: 'activity', icon: <ActivityIcon />, perm: 'viewActivity' },
      { path: '/insights', key: 'insights', icon: <InsightsIcon />, perm: 'viewActivity' },
    ],
  },
  {
    key: 'backup', icon: <BackupIcon />, items: [
      { path: '/backup', key: 'backup', icon: <BackupIcon /> },
      { path: '/cloud', key: 'cloud', icon: <CloudIcon /> },
      { path: '/recovery', key: 'recovery', icon: <RestoreIcon /> },
      { path: '/standby', key: 'standby', icon: <StandbyIcon />, perm: 'manageDomain' },
    ],
  },
  {
    key: 'system', icon: <SettingsIcon />, items: [
      { path: '/settings', key: 'settings', icon: <SettingsIcon /> },
      { path: '/audit', key: 'audit', icon: <HistoryIcon /> },
      { path: '/ai', key: 'ai', icon: <AgentIcon />, perm: 'manageDomain' },
    ],
  },
]

// eslint-disable-next-line react-refresh/only-export-components
export const navItems: NavItem[] = navGroups.flatMap(g => g.items)

export function Layout({ me }: { me: Me }) {
  const { t, i18n } = useTranslation()
  const theme = useTheme()
  const desktop = useMediaQuery(theme.breakpoints.up('md'))
  const [open, setOpen] = useState(false)
  const drawer = <NavMenu me={me} onNavigate={() => setOpen(false)} />

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <AppBar position="fixed" color="inherit" elevation={0}
        sx={{ borderBottom: 1, borderColor: 'divider', width: { md: `calc(100% - ${DRAWER}px)` }, ml: { md: `${DRAWER}px` } }}>
        <Toolbar sx={{ gap: 1 }}>
          {!desktop && <IconButton edge="start" onClick={() => setOpen(true)} aria-label="menu"><MenuIcon /></IconButton>}
          <Typography variant="subtitle1" sx={{ flexGrow: 1, minWidth: 0 }} noWrap>{t('app.tagline')}</Typography>
          <Chip size="small" label={me.user} />
          <Button size="small" startIcon={<TranslateIcon />}
            onClick={() => setLanguage(i18n.language === 'ar' ? 'en' : 'ar')}>
            {t('common.language')}
          </Button>
        </Toolbar>
      </AppBar>

      <Box component="nav" sx={{ width: { md: DRAWER }, flexShrink: { md: 0 } }}>
        <Drawer variant={desktop ? 'permanent' : 'temporary'} open={desktop || open} onClose={() => setOpen(false)}
          sx={{ '& .MuiDrawer-paper': { width: DRAWER, boxSizing: 'border-box' } }}>
          {drawer}
        </Drawer>
      </Box>

      <Box component="main" sx={{ flexGrow: 1, minWidth: 0, p: { xs: 2, md: 3 }, width: { md: `calc(100% - ${DRAWER}px)` } }}>
        <Toolbar />
        <Outlet />
      </Box>
    </Box>
  )
}

const OPEN_KEY = 'sg.nav.open'
const readOpen = (): string[] => {
  try { return JSON.parse(localStorage.getItem(OPEN_KEY) ?? '[]') as string[] } catch { return [] }
}

function groupOf(pathname: string) {
  return navGroups.find(g => g.items.some(i => matchPath({ path: i.path, end: i.path === '/' }, pathname)))?.key
}

function NavMenu({ me, onNavigate }: { me: Me; onNavigate: () => void }) {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const [query, setQuery] = useState('')
  const [expanded, setExpanded] = useState<string[]>(() => {
    const g = groupOf(pathname)
    const saved = readOpen()
    return g && !saved.includes(g) ? [...saved, g] : saved
  })
  // Open the current page's section whenever the route changes (state adjusted during render, not in an effect).
  const [seenPath, setSeenPath] = useState(pathname)
  if (seenPath !== pathname) {
    setSeenPath(pathname)
    const g = groupOf(pathname)
    if (g && !expanded.includes(g)) setExpanded([...expanded, g])
  }

  const toggle = (key: string) => {
    const next = expanded.includes(key) ? expanded.filter(k => k !== key) : [...expanded, key]
    setExpanded(next)
    try { localStorage.setItem(OPEN_KEY, JSON.stringify(next)) } catch { /* storage unavailable */ }
  }

  const visible = (item: NavItem) => item.branch ? !!me.branchAdmin : me.roles.length > 0 && (!item.perm || can(me.roles, item.perm))
  const q = query.trim().toLowerCase()
  const matches = (item: NavItem) => !q || t(`nav.${item.key}`).toLowerCase().includes(q) || item.key.toLowerCase().includes(q)
  const groups = navGroups
    .map(g => ({ ...g, items: g.items.filter(i => visible(i) && matches(i)) }))
    .filter(g => g.items.length > 0)
  const activeGroup = groupOf(pathname)
  const showSearch = navGroups.reduce((n, g) => n + g.items.filter(visible).length, 0) > 8

  const link = (item: NavItem) => (
    <ListItemButton
      key={item.path}
      component={NavLink}
      to={item.path}
      end={item.path === '/'}
      onClick={onNavigate}
      sx={{
        mx: 1, my: 0.25, borderRadius: 2, py: 0.5,
        '& .MuiListItemIcon-root': { color: 'text.secondary' },
        '&.active': { bgcolor: 'action.selected', '& .MuiListItemText-primary': { fontWeight: 600 }, '& .MuiListItemIcon-root': { color: 'primary.main' } },
      }}
    >
      <ListItemIcon sx={{ minWidth: 36, '& svg': { fontSize: 20 } }}>{item.icon}</ListItemIcon>
      <ListItemText primary={t(`nav.${item.key}`)} slotProps={{ primary: { variant: 'body2', noWrap: true } }} />
    </ListItemButton>
  )

  return (
    <Box sx={{ width: '100%', display: 'flex', flexDirection: 'column', height: '100%' }}>
      <Toolbar>
        <ShieldIcon color="primary" sx={{ mr: 1 }} />
        <Typography variant="h6" fontWeight={700}>{t('app.name')}</Typography>
      </Toolbar>
      <Divider />
      {showSearch && (
        <Box sx={{ px: 1.5, pt: 1.5, pb: 0.5 }}>
          <TextField
            size="small" fullWidth value={query} onChange={e => setQuery(e.target.value)}
            placeholder={t('navGroup.search')}
            slotProps={{
              input: { startAdornment: <InputAdornment position="start"><SearchIcon fontSize="small" /></InputAdornment> },
              htmlInput: { 'aria-label': t('navGroup.search') },
            }}
          />
        </Box>
      )}
      <Box sx={{ flexGrow: 1, overflowY: 'auto', overflowX: 'hidden', pb: 2 }}>
        {groups.length === 0 && (
          <Typography variant="body2" color="text.secondary" sx={{ px: 2, py: 2 }}>{t('navGroup.noMatch')}</Typography>
        )}
        {groups.map(g => {
          // Overview stays flat at the top; while searching, every matching section is shown open.
          if (g.key === 'overview') return <List key={g.key} dense sx={{ pb: 0 }}>{g.items.map(link)}</List>
          const isOpen = !!q || expanded.includes(g.key)
          const holdsActive = g.key === activeGroup
          return (
            <List key={g.key} dense disablePadding sx={{ mt: 0.5 }}>
              <ListItemButton
                onClick={() => toggle(g.key)} aria-expanded={isOpen}
                sx={{ mx: 1, borderRadius: 2, py: 0.5, color: holdsActive ? 'primary.main' : 'text.secondary' }}
              >
                <ListItemIcon sx={{ minWidth: 36, color: 'inherit', '& svg': { fontSize: 20 } }}>{g.icon}</ListItemIcon>
                <ListItemText
                  primary={t(`navGroup.${g.key}`)}
                  slotProps={{ primary: { variant: 'body2', fontWeight: 700, noWrap: true } }}
                />
                <ExpandMoreIcon fontSize="small" sx={{ transition: 'transform .2s', transform: isOpen ? 'rotate(180deg)' : 'none' }} />
              </ListItemButton>
              <Collapse in={isOpen} timeout="auto" unmountOnExit>
                <Box sx={{ ml: 2, borderInlineStart: 1, borderColor: 'divider' }}>
                  {g.items.map(link)}
                </Box>
              </Collapse>
            </List>
          )
        })}
      </Box>
    </Box>
  )
}
