import { FormEvent, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  AppBar,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Container,
  CssBaseline,
  Drawer,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Snackbar,
  Stack,
  TextField,
  ThemeProvider,
  Toolbar,
  Tooltip,
  Typography,
  useMediaQuery,
} from '@mui/material';
import DashboardRoundedIcon from '@mui/icons-material/DashboardRounded';
import StorageRoundedIcon from '@mui/icons-material/StorageRounded';
import FolderSpecialRoundedIcon from '@mui/icons-material/FolderSpecialRounded';
import KeyRoundedIcon from '@mui/icons-material/KeyRounded';
import FolderOpenRoundedIcon from '@mui/icons-material/FolderOpenRounded';
import SettingsRoundedIcon from '@mui/icons-material/SettingsRounded';
import DarkModeRoundedIcon from '@mui/icons-material/DarkModeRounded';
import LightModeRoundedIcon from '@mui/icons-material/LightModeRounded';
import LogoutRoundedIcon from '@mui/icons-material/LogoutRounded';
import MenuRoundedIcon from '@mui/icons-material/MenuRounded';

import { api } from './api';
import { createExpressiveTheme } from './theme';
import KumaLogo from './components/KumaLogo';
import Dashboard from './pages/Dashboard';
import Channels from './pages/Channels';
import Mounts from './pages/Mounts';
import Credentials from './pages/Credentials';
import Explorer from './pages/Explorer';
import SettingsAndAudit from './pages/SettingsAndAudit';

const DRAWER_WIDTH = 248;

type PageKey = 'dashboard' | 'channels' | 'mounts' | 'credentials' | 'explorer' | 'settings';

const NAV_ITEMS: { key: PageKey; label: string; icon: JSX.Element }[] = [
  { key: 'dashboard', label: '总览监控', icon: <DashboardRoundedIcon /> },
  { key: 'channels', label: '存储通道', icon: <StorageRoundedIcon /> },
  { key: 'mounts', label: '虚拟挂载', icon: <FolderSpecialRoundedIcon /> },
  { key: 'credentials', label: '访问凭证', icon: <KeyRoundedIcon /> },
  { key: 'explorer', label: '文件浏览', icon: <FolderOpenRoundedIcon /> },
  { key: 'settings', label: '设置与审计', icon: <SettingsRoundedIcon /> },
];

export default function App() {
  const prefersDark = useMediaQuery('(prefers-color-scheme: dark)');
  const [mode, setMode] = useState<'light' | 'dark'>(() => {
    const saved = localStorage.getItem('kumafs_theme');
    return saved === 'light' || saved === 'dark' ? saved : prefersDark ? 'dark' : 'light';
  });
  const theme = useMemo(() => createExpressiveTheme(mode), [mode]);

  const [checking, setChecking] = useState(true);
  const [user, setUser] = useState<string | null>(null);
  const [page, setPage] = useState<PageKey>('dashboard');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [loginUser, setLoginUser] = useState('admin');
  const [loginPass, setLoginPass] = useState('');
  const [loginErr, setLoginErr] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);

  const [snack, setSnack] = useState<{ msg: string; severity: 'success' | 'error' | 'info' } | null>(null);
  const notify = (msg: string, severity: 'success' | 'error' | 'info' = 'info') => {
    setSnack({ msg, severity });
  };

  useEffect(() => {
    api.me()
      .then((res) => setUser(res.username))
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, []);

  const toggleTheme = () => {
    const next = mode === 'dark' ? 'light' : 'dark';
    setMode(next);
    localStorage.setItem('kumafs_theme', next);
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setLoggingIn(true);
    try {
      const res = await api.login(loginUser, loginPass);
      setUser(res.username);
      setLoginPass('');
    } catch (err: any) {
      setLoginErr(err.message);
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
  };

  const drawerContent = (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', px: 2, py: 2.5 }}>
      <Stack direction="row" spacing={1.5} alignItems="center" sx={{ px: 1.25, pt: 1, pb: 2.5 }}>
        <KumaLogo size={38} />
        <Typography variant="h6" sx={{ fontWeight: 700, fontSize: '1.15rem', letterSpacing: '-0.02em' }}>
          KumaFS
        </Typography>
      </Stack>

      <List sx={{ flexGrow: 1, p: 0 }}>
        {NAV_ITEMS.map((item) => (
          <ListItemButton
            key={item.key}
            selected={page === item.key}
            onClick={() => {
              setPage(item.key);
              setMobileOpen(false);
            }}
          >
            <ListItemIcon sx={{ minWidth: 38 }}>{item.icon}</ListItemIcon>
            <ListItemText
              primary={item.label}
              primaryTypographyProps={{ fontWeight: page === item.key ? 600 : 500, fontSize: '0.925rem' }}
            />
          </ListItemButton>
        ))}
      </List>

      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="center"
        sx={{ px: 1.25, pt: 1.5, borderTop: `1px solid ${theme.palette.md3.outlineVariant}` }}
      >
        <Typography variant="body2" color="text.secondary" fontWeight={500} noWrap>
          {user}
        </Typography>
        <Stack direction="row" spacing={0.25}>
          <Tooltip title={mode === 'dark' ? '浅色模式' : '深色模式'}>
            <IconButton size="small" onClick={toggleTheme}>
              {mode === 'dark' ? <LightModeRoundedIcon fontSize="small" /> : <DarkModeRoundedIcon fontSize="small" />}
            </IconButton>
          </Tooltip>
          <Tooltip title="退出登录">
            <IconButton size="small" onClick={handleLogout}>
              <LogoutRoundedIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Stack>
      </Stack>
    </Box>
  );

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      {checking ? (
        <Box
          sx={{
            minHeight: '100vh',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            gap: 2.5,
            bgcolor: theme.palette.md3.surface,
          }}
        >
          <KumaLogo size={56} />
          <CircularProgress size={28} thickness={4} />
        </Box>
      ) : !user ? (
        <Box
          sx={{
            minHeight: '100vh',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            p: 2,
            bgcolor: theme.palette.md3.surface,
          }}
        >
          <Card className="md3-page" sx={{ width: '100%', maxWidth: 400, p: 1 }}>
            <CardContent sx={{ p: 3.5 }}>
              <Stack spacing={2.5} component="form" onSubmit={handleLogin}>
                <Stack direction="row" justifyContent="space-between" alignItems="center">
                  <Stack direction="row" spacing={1.5} alignItems="center">
                    <KumaLogo size={44} />
                    <Typography variant="h5" fontWeight={700}>
                      KumaFS
                    </Typography>
                  </Stack>
                  <IconButton onClick={toggleTheme}>
                    {mode === 'dark' ? <LightModeRoundedIcon /> : <DarkModeRoundedIcon />}
                  </IconButton>
                </Stack>

                {loginErr && <Alert severity="error" sx={{ borderRadius: 3 }}>{loginErr}</Alert>}

                <TextField
                  fullWidth
                  size="small"
                  label="管理员用户名"
                  value={loginUser}
                  onChange={(e) => setLoginUser(e.target.value)}
                />
                <TextField
                  fullWidth
                  size="small"
                  label="密码"
                  type="password"
                  value={loginPass}
                  onChange={(e) => setLoginPass(e.target.value)}
                  autoFocus
                />
                <Button fullWidth type="submit" variant="contained" size="large" disabled={loggingIn}>
                  {loggingIn ? <CircularProgress size={20} color="inherit" /> : '登录'}
                </Button>
                <Typography variant="caption" color="text.secondary" textAlign="center">
                  默认初始账密：admin / kumafs123
                </Typography>
              </Stack>
            </CardContent>
          </Card>
        </Box>
      ) : (
        <Box sx={{ display: 'flex', minHeight: '100vh' }}>
          <AppBar
            position="fixed"
            elevation={0}
            sx={{
              display: { md: 'none' },
              bgcolor: theme.palette.md3.surfaceContainer,
              color: theme.palette.md3.onSurface,
              borderBottom: `1px solid ${theme.palette.md3.outlineVariant}`,
            }}
          >
            <Toolbar>
              <IconButton edge="start" onClick={() => setMobileOpen(true)} sx={{ mr: 1 }}>
                <MenuRoundedIcon />
              </IconButton>
              <Stack direction="row" spacing={1} alignItems="center" sx={{ flexGrow: 1 }}>
                <KumaLogo size={28} />
                <Typography variant="h6" fontWeight={700}>KumaFS</Typography>
              </Stack>
              <IconButton onClick={toggleTheme}>
                {mode === 'dark' ? <LightModeRoundedIcon /> : <DarkModeRoundedIcon />}
              </IconButton>
            </Toolbar>
          </AppBar>

          <Box component="nav" sx={{ width: { md: DRAWER_WIDTH }, flexShrink: { md: 0 } }}>
            <Drawer
              variant="temporary"
              open={mobileOpen}
              onClose={() => setMobileOpen(false)}
              ModalProps={{ keepMounted: true }}
              sx={{
                display: { xs: 'block', md: 'none' },
                '& .MuiDrawer-paper': { width: DRAWER_WIDTH, boxSizing: 'border-box' },
              }}
            >
              {drawerContent}
            </Drawer>
            <Drawer
              variant="permanent"
              open
              sx={{
                display: { xs: 'none', md: 'block' },
                '& .MuiDrawer-paper': {
                  width: DRAWER_WIDTH,
                  boxSizing: 'border-box',
                  borderRight: `1px solid ${theme.palette.md3.outlineVariant}`,
                },
              }}
            >
              {drawerContent}
            </Drawer>
          </Box>

          <Box
            component="main"
            sx={{
              flexGrow: 1,
              px: { xs: 2, sm: 3, md: 4.5 },
              pt: { xs: 3, md: 5 },
              pb: 5,
              mt: { xs: 7, md: 0 },
              minWidth: 0,
            }}
          >
            <Container maxWidth="xl" disableGutters key={page} className="md3-page">
              {page === 'dashboard' && <Dashboard />}
              {page === 'channels' && <Channels notify={notify} />}
              {page === 'mounts' && <Mounts notify={notify} />}
              {page === 'credentials' && <Credentials notify={notify} />}
              {page === 'explorer' && <Explorer notify={notify} />}
              {page === 'settings' && (
                <SettingsAndAudit
                  notify={notify}
                  currentUser={user}
                  onUserRenamed={(newName) => setUser(newName)}
                />
              )}
            </Container>
          </Box>
        </Box>
      )}

      <Snackbar
        open={Boolean(snack)}
        autoHideDuration={4000}
        onClose={() => setSnack(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      >
        <Alert
          onClose={() => setSnack(null)}
          severity={snack?.severity || 'info'}
          variant="filled"
          sx={{ borderRadius: 9999 }}
        >
          {snack?.msg}
        </Alert>
      </Snackbar>
    </ThemeProvider>
  );
}
