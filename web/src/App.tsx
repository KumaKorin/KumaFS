import { FormEvent, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  AppBar,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Container,
  CssBaseline,
  Divider,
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
  ToggleButton,
  ToggleButtonGroup,
  Toolbar,
  Tooltip,
  Typography,
  useMediaQuery,
} from '@mui/material';
import { alpha } from '@mui/material/styles';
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
import WorkspacesRoundedIcon from '@mui/icons-material/WorkspacesRounded';
import AdminPanelSettingsRoundedIcon from '@mui/icons-material/AdminPanelSettingsRounded';
import GroupRoundedIcon from '@mui/icons-material/GroupRounded';
import Inventory2RoundedIcon from '@mui/icons-material/Inventory2Rounded';
import TuneRoundedIcon from '@mui/icons-material/TuneRounded';
import InsightsRoundedIcon from '@mui/icons-material/InsightsRounded';
import VerifiedUserRoundedIcon from '@mui/icons-material/VerifiedUserRounded';

import { api, AuthConfig, AuthUser } from './api';
import { createExpressiveTheme } from './theme';
import KumaLogo from './components/KumaLogo';
import Dashboard from './pages/Dashboard';
import Channels from './pages/Channels';
import Mounts from './pages/Mounts';
import Credentials from './pages/Credentials';
import Explorer from './pages/Explorer';
import SettingsAndAudit from './pages/SettingsAndAudit';
import AdminOverview from './pages/AdminOverview';
import AdminUsers from './pages/AdminUsers';
import AdminResources from './pages/AdminResources';
import AdminSettingsAndAudit from './pages/AdminSettingsAndAudit';

const DRAWER_WIDTH = 252;

type PanelMode = 'user' | 'admin';
type UserPageKey = 'dashboard' | 'channels' | 'mounts' | 'credentials' | 'explorer' | 'settings';
type AdminPageKey = 'admin-overview' | 'admin-users' | 'admin-resources' | 'admin-settings';

const USER_NAV_ITEMS: { key: UserPageKey; label: string; icon: JSX.Element }[] = [
  { key: 'dashboard', label: '总览监控', icon: <DashboardRoundedIcon /> },
  { key: 'channels', label: '存储通道', icon: <StorageRoundedIcon /> },
  { key: 'mounts', label: '虚拟挂载', icon: <FolderSpecialRoundedIcon /> },
  { key: 'credentials', label: '访问凭证', icon: <KeyRoundedIcon /> },
  { key: 'explorer', label: '文件浏览', icon: <FolderOpenRoundedIcon /> },
  { key: 'settings', label: '账号与审计', icon: <SettingsRoundedIcon /> },
];

const ADMIN_NAV_ITEMS: { key: AdminPageKey; label: string; icon: JSX.Element }[] = [
  { key: 'admin-overview', label: '全局概览', icon: <InsightsRoundedIcon /> },
  { key: 'admin-users', label: '账号管理', icon: <GroupRoundedIcon /> },
  { key: 'admin-resources', label: '全站资源', icon: <Inventory2RoundedIcon /> },
  { key: 'admin-settings', label: '系统设置与审计', icon: <TuneRoundedIcon /> },
];

export default function App() {
  const prefersDark = useMediaQuery('(prefers-color-scheme: dark)');
  const [mode, setMode] = useState<'light' | 'dark'>(() => {
    const saved = localStorage.getItem('kumafs_theme');
    return saved === 'light' || saved === 'dark' ? saved : prefersDark ? 'dark' : 'light';
  });
  const theme = useMemo(() => createExpressiveTheme(mode), [mode]);

  const [checking, setChecking] = useState(true);
  const [authConfig, setAuthConfig] = useState<AuthConfig>({
    has_users: true,
    needs_setup: false,
    allow_registration: false,
    registration_open: false,
    passport_enabled: false,
  });
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');

  const [user, setUser] = useState<AuthUser | null>(null);
  const [panelMode, setPanelMode] = useState<PanelMode>(() => {
    const saved = localStorage.getItem('kumafs_panel_mode');
    return saved === 'admin' ? 'admin' : 'user';
  });
  const [userPage, setUserPage] = useState<UserPageKey>('dashboard');
  const [adminPage, setAdminPage] = useState<AdminPageKey>('admin-overview');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [loginUser, setLoginUser] = useState('');
  const [loginDisplayName, setLoginDisplayName] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [loginErr, setLoginErr] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);

  const [snack, setSnack] = useState<{ msg: string; severity: 'success' | 'error' | 'info' } | null>(null);
  const notify = (msg: string, severity: 'success' | 'error' | 'info' = 'info') => {
    setSnack({ msg, severity });
  };

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const pErr = params.get('passport_error');
    const pNotice = params.get('passport_notice');
    if (pErr) {
      setLoginErr(pErr);
      setSnack({ msg: pErr, severity: 'error' });
    } else if (pNotice === 'bound') {
      setSnack({ msg: 'MIAOMC Passport 绑定成功', severity: 'success' });
      setUserPage('settings');
    }
    if (pErr || pNotice) {
      window.history.replaceState({}, '', window.location.pathname);
    }

    Promise.allSettled([api.authConfig(), api.me()])
      .then(([cfgRes, meRes]) => {
        if (cfgRes.status === 'fulfilled') {
          setAuthConfig(cfgRes.value);
          if (cfgRes.value.needs_setup) {
            setAuthMode('register');
          }
        }
        if (meRes.status === 'fulfilled') {
          setUser(meRes.value);
          if (meRes.value.role !== 'admin') {
            setPanelMode('user');
          }
        } else {
          setUser(null);
        }
      })
      .finally(() => setChecking(false));
  }, []);

  const isAdmin = user?.role === 'admin';
  const effectivePanel: PanelMode = isAdmin ? panelMode : 'user';

  const switchPanel = (next: PanelMode, targetAdminPage?: AdminPageKey) => {
    if (!isAdmin && next === 'admin') return;
    setPanelMode(next);
    localStorage.setItem('kumafs_panel_mode', next);
    if (next === 'admin' && targetAdminPage) {
      setAdminPage(targetAdminPage);
    }
  };

  const toggleTheme = () => {
    const next = mode === 'dark' ? 'light' : 'dark';
    setMode(next);
    localStorage.setItem('kumafs_theme', next);
  };

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setLoggingIn(true);
    try {
      const res =
        authMode === 'register'
          ? await api.register({
              username: loginUser.trim(),
              display_name: loginDisplayName.trim(),
              password: loginPass,
            })
          : await api.login(loginUser, loginPass);
      setUser({
        id: res.id,
        username: res.username,
        display_name: res.display_name,
        role: res.role,
        has_password: res.has_password,
        passport_subject_id: res.passport_subject_id,
        passport_subject_type: res.passport_subject_type,
        passport_subject_name: res.passport_subject_name,
      });
      setAuthConfig((prev) => ({
        ...prev,
        has_users: true,
        needs_setup: false,
        registration_open: prev.allow_registration,
      }));
      if (res.role !== 'admin') {
        setPanelMode('user');
        localStorage.setItem('kumafs_panel_mode', 'user');
      }
      setUserPage('dashboard');
      setLoginPass('');
      setLoginDisplayName('');
    } catch (err: any) {
      setLoginErr(err.message);
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
    const cfg = await api.authConfig().catch(() => null);
    if (cfg) {
      setAuthConfig(cfg);
      setAuthMode(cfg.needs_setup ? 'register' : 'login');
    } else {
      setAuthMode('login');
    }
  };

  const currentNav = effectivePanel === 'admin' ? ADMIN_NAV_ITEMS : USER_NAV_ITEMS;
  const activeKey = effectivePanel === 'admin' ? adminPage : userPage;

  const drawerContent = (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', px: 2, py: 2.5 }}>
      <Stack direction="row" spacing={1.5} alignItems="center" sx={{ px: 1.25, pt: 1, pb: isAdmin ? 1.75 : 2.5 }}>
        <KumaLogo size={38} />
        <Typography variant="h6" sx={{ fontWeight: 700, fontSize: '1.15rem', letterSpacing: '-0.02em' }}>
          KumaFS
        </Typography>
      </Stack>

      {isAdmin && (
        <ToggleButtonGroup
          exclusive
          fullWidth
          size="small"
          value={effectivePanel}
          onChange={(_, val) => {
            if (val === 'user' || val === 'admin') {
              switchPanel(val);
            }
          }}
          sx={{
            mb: 2,
            p: 0.5,
            borderRadius: 9999,
            bgcolor: theme.palette.md3.surfaceContainerHighest,
            '& .MuiToggleButton-root': {
              border: 'none',
              borderRadius: '9999px !important',
              py: 0.65,
              px: 1,
              gap: 0.5,
              fontSize: '0.78rem',
              fontWeight: 600,
              color: theme.palette.md3.onSurfaceVariant,
              textTransform: 'none',
              transition: 'all 220ms cubic-bezier(0.34, 1.36, 0.64, 1)',
              '&.Mui-selected': {
                bgcolor: effectivePanel === 'admin' ? theme.palette.md3.tertiaryContainer : theme.palette.md3.primaryContainer,
                color: effectivePanel === 'admin' ? theme.palette.md3.onTertiaryContainer : theme.palette.md3.onPrimaryContainer,
                '&:hover': {
                  bgcolor: effectivePanel === 'admin' ? theme.palette.md3.tertiaryContainer : theme.palette.md3.primaryContainer,
                },
              },
            },
          }}
        >
          <ToggleButton value="user">
            <WorkspacesRoundedIcon sx={{ fontSize: 16 }} />
            用户面板
          </ToggleButton>
          <ToggleButton value="admin">
            <AdminPanelSettingsRoundedIcon sx={{ fontSize: 16 }} />
            管理后台
          </ToggleButton>
        </ToggleButtonGroup>
      )}

      <List sx={{ flexGrow: 1, p: 0 }}>
        {currentNav.map((item) => (
          <ListItemButton
            key={item.key}
            selected={activeKey === item.key}
            onClick={() => {
              if (effectivePanel === 'admin') {
                setAdminPage(item.key as AdminPageKey);
              } else {
                setUserPage(item.key as UserPageKey);
              }
              setMobileOpen(false);
            }}
          >
            <ListItemIcon sx={{ minWidth: 38 }}>{item.icon}</ListItemIcon>
            <ListItemText
              primary={item.label}
              primaryTypographyProps={{ fontWeight: activeKey === item.key ? 600 : 500, fontSize: '0.925rem' }}
            />
          </ListItemButton>
        ))}
      </List>

      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="center"
        spacing={1}
        sx={{ px: 1, pt: 1.5, borderTop: `1px solid ${alpha(theme.palette.md3.outlineVariant, 0.7)}` }}
      >
        <Stack direction="row" spacing={0.75} alignItems="center" sx={{ minWidth: 0 }}>
          <Typography variant="body2" color="text.secondary" fontWeight={600} noWrap>
            {user?.display_name || user?.username}
          </Typography>
          <Chip
            size="small"
            label={isAdmin ? '管理员' : '用户'}
            sx={{
              height: 20,
              fontSize: 10.5,
              flexShrink: 0,
              bgcolor: isAdmin ? theme.palette.md3.tertiaryContainer : theme.palette.md3.secondaryContainer,
              color: isAdmin ? theme.palette.md3.onTertiaryContainer : theme.palette.md3.onSecondaryContainer,
            }}
          />
        </Stack>
        <Stack direction="row" spacing={0.25} sx={{ flexShrink: 0 }}>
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
          <Card className="md3-page md3-card-hover" sx={{ width: '100%', maxWidth: 400, p: 1 }}>
            <CardContent sx={{ p: 3.5 }}>
              <Stack spacing={2.5} component="form" onSubmit={handleAuthSubmit}>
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

                {authConfig.needs_setup && (
                  <Alert severity="info" sx={{ borderRadius: 3 }}>
                    初始化系统：当前尚无账号，首个注册的账号将自动成为管理员
                  </Alert>
                )}

                {!authConfig.needs_setup && authConfig.allow_registration && (
                  <ToggleButtonGroup
                    exclusive
                    fullWidth
                    size="small"
                    value={authMode}
                    onChange={(_, val) => {
                      if (val === 'login' || val === 'register') {
                        setAuthMode(val);
                        setLoginErr('');
                      }
                    }}
                    sx={{
                      p: 0.4,
                      borderRadius: 9999,
                      bgcolor: theme.palette.md3.surfaceContainerHighest,
                      '& .MuiToggleButton-root': {
                        border: 'none',
                        borderRadius: '9999px !important',
                        fontWeight: 600,
                        textTransform: 'none',
                        '&.Mui-selected': {
                          bgcolor: theme.palette.md3.primaryContainer,
                          color: theme.palette.md3.onPrimaryContainer,
                        },
                      },
                    }}
                  >
                    <ToggleButton value="login">登录</ToggleButton>
                    <ToggleButton value="register">注册账号</ToggleButton>
                  </ToggleButtonGroup>
                )}

                {loginErr && <Alert severity="error" sx={{ borderRadius: 3 }}>{loginErr}</Alert>}

                <TextField
                  fullWidth
                  size="small"
                  label="用户名"
                  value={loginUser}
                  onChange={(e) => setLoginUser(e.target.value)}
                />
                {authMode === 'register' && (
                  <TextField
                    fullWidth
                    size="small"
                    label="显示名称（可选）"
                    value={loginDisplayName}
                    onChange={(e) => setLoginDisplayName(e.target.value)}
                  />
                )}
                <TextField
                  fullWidth
                  size="small"
                  label={authMode === 'register' ? '密码（至少 6 位）' : '密码'}
                  type="password"
                  value={loginPass}
                  onChange={(e) => setLoginPass(e.target.value)}
                  autoFocus
                />
                <Button fullWidth type="submit" variant="contained" size="large" disabled={loggingIn}>
                  {loggingIn ? (
                    <CircularProgress size={20} color="inherit" />
                  ) : authConfig.needs_setup ? (
                    '创建管理员账号'
                  ) : authMode === 'register' ? (
                    '注册并登录'
                  ) : (
                    '登录'
                  )}
                </Button>

                {authConfig.passport_enabled && (
                  <>
                    <Divider sx={{ fontSize: 12, color: 'text.secondary' }}>或</Divider>
                    <Button
                      fullWidth
                      variant="outlined"
                      size="large"
                      startIcon={<VerifiedUserRoundedIcon />}
                      onClick={() => {
                        window.location.href = '/api/v1/auth/passport/login';
                      }}
                    >
                      {authConfig.needs_setup ? '使用 MIAOMC Passport 初始化管理员' : '使用 MIAOMC Passport 登录'}
                    </Button>
                  </>
                )}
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
            <Container
              maxWidth="xl"
              disableGutters
              key={`${effectivePanel}-${activeKey}`}
              className="md3-page"
            >
              {effectivePanel === 'admin' ? (
                <>
                  {adminPage === 'admin-overview' && <AdminOverview />}
                  {adminPage === 'admin-users' && <AdminUsers notify={notify} currentUser={user} />}
                  {adminPage === 'admin-resources' && <AdminResources notify={notify} />}
                  {adminPage === 'admin-settings' && <AdminSettingsAndAudit notify={notify} />}
                </>
              ) : (
                <>
                  {userPage === 'dashboard' && <Dashboard />}
                  {userPage === 'channels' && <Channels notify={notify} />}
                  {userPage === 'mounts' && <Mounts notify={notify} />}
                  {userPage === 'credentials' && <Credentials notify={notify} />}
                  {userPage === 'explorer' && <Explorer notify={notify} />}
                  {userPage === 'settings' && (
                    <SettingsAndAudit
                      notify={notify}
                      user={user}
                      onUserUpdated={(updated) => setUser(updated)}
                      onSwitchToAdmin={isAdmin ? () => switchPanel('admin', 'admin-settings') : undefined}
                    />
                  )}
                </>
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
