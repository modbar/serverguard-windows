import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Box, CircularProgress, Collapse, IconButton, List, ListItemButton, ListItemIcon, ListItemText, Typography, useTheme } from '@mui/material'
import FolderIcon from '@mui/icons-material/Folder'
import FolderSharedIcon from '@mui/icons-material/FolderShared'
import LockIcon from '@mui/icons-material/Lock'
import ExpandMore from '@mui/icons-material/ExpandMore'
import ChevronRight from '@mui/icons-material/ChevronRight'
import ChevronLeft from '@mui/icons-material/ChevronLeft'
import { api, type FolderList } from '../../api'

const folderUrl = (share: string, path: string) =>
  `/api/files/share/folders?name=${encodeURIComponent(share)}&path=${encodeURIComponent(path)}`

/** Folders inside a share, loaded one level at a time when a folder is opened. "" is the share's own folder. */
export function FolderTree({ share, selected, onSelect }: { share: string; selected: string; onSelect: (path: string) => void }) {
  return (
    <List dense disablePadding sx={{ overflow: 'auto', maxHeight: { md: 460 } }}>
      <ListItemButton selected={selected === ''} onClick={() => onSelect('')} sx={{ borderRadius: 1 }}>
        <ListItemIcon sx={{ minWidth: 32 }}><FolderSharedIcon fontSize="small" color="primary" /></ListItemIcon>
        <ListItemText primary={share} slotProps={{ primary: { fontWeight: 600, dir: 'ltr', sx: { textAlign: 'start' } } }} />
      </ListItemButton>
      <Children share={share} path="" depth={1} selected={selected} onSelect={onSelect} />
    </List>
  )
}

function Children({ share, path, depth, selected, onSelect }: { share: string; path: string; depth: number; selected: string; onSelect: (p: string) => void }) {
  const { t } = useTranslation()
  const q = useQuery({ queryKey: ['share-folders', share, path], queryFn: () => api.get<FolderList>(folderUrl(share, path)) })
  if (q.isLoading) return <Box sx={{ pl: depth * 2, py: 0.5 }}><CircularProgress size={16} /></Box>
  if (q.isError) return <Typography variant="caption" color="error" sx={{ pl: depth * 2 }}>{q.error.message}</Typography>
  return (
    <>
      {q.data?.folders.map(f => (
        <Node key={f.relativePath} share={share} node={f} depth={depth} selected={selected} onSelect={onSelect} />
      ))}
      {q.data?.truncated && <Typography variant="caption" color="text.secondary" sx={{ pl: depth * 2 + 1 }}>{t('shares.moreFolders')}</Typography>}
    </>
  )
}

function Node({ share, node, depth, selected, onSelect }: {
  share: string; node: FolderList['folders'][number]; depth: number; selected: string; onSelect: (p: string) => void
}) {
  const [open, setOpen] = useState(false)
  const rtl = useTheme().direction === 'rtl'
  return (
    <>
      <ListItemButton selected={selected === node.relativePath} onClick={() => onSelect(node.relativePath)} sx={{ pl: depth * 2, borderRadius: 1 }}>
        <IconButton size="small" sx={{ visibility: node.hasChildren ? 'visible' : 'hidden', mr: 0.5, p: 0.25 }}
          onClick={e => { e.stopPropagation(); setOpen(!open) }}>
          {open ? <ExpandMore fontSize="small" /> : (rtl ? <ChevronLeft fontSize="small" /> : <ChevronRight fontSize="small" />)}
        </IconButton>
        <ListItemIcon sx={{ minWidth: 28 }}><FolderIcon fontSize="small" color={node.hasExplicitRules ? 'primary' : 'action'} /></ListItemIcon>
        <ListItemText primary={node.name} slotProps={{ primary: { noWrap: true } }} />
        {!node.inheritanceEnabled && <LockIcon fontSize="inherit" color="success" />}
      </ListItemButton>
      <Collapse in={open} unmountOnExit>
        <Children share={share} path={node.relativePath} depth={depth + 1} selected={selected} onSelect={onSelect} />
      </Collapse>
    </>
  )
}
