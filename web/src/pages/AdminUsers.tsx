import { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Checkbox,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Fab,
  FormControlLabel,
  IconButton,
  MenuItem,
  Skeleton,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
  useTheme,
} from '@mui/material';
import AddRoundedIcon from '@mui/icons-material/AddRounded';
import EditRoundedIcon from '@mui/icons-material/EditRounded';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import { api, AuthUser, UserWithCounts } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
  currentUser: AuthUser;
}

export default function AdminUsers({ notify, currentUser }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [users, setUsers] = useState<UserWithCounts[]>([]);
  const [query, setQuery] = useState('');

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<UserWithCounts | null>(null);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [role, setRole] = useState<'admin' | 'user'>('user');
  const [enabled, setEnabled] = useState(true);
  const [password, setPassword] = useState('');
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<UserWithCounts | null>(null);
  const [cascadeDelete, setCascadeDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const load = async () => {
    try {
      const list = await api.adminUsers();
      setUsers(list || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load().catch((e) => notify(e.message, 'error'));
  }, []);

  const filteredUsers = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.username.toLowerCase().includes(q) ||
        (u.display_name || '').toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q)
    );
  }, [users, query]);

  const openCreate = () => {
    setEditing(null);
    setUsername('');
    setDisplayName('');
    setRole('user');
    setEnabled(true);
    setPassword('');
    setDialogOpen(true);
  };

  const openEdit = (u: UserWithCounts) => {
    setEditing(u);
    setUsername(u.username);
    setDisplayName(u.display_name || '');
    setRole(u.role);
    setEnabled(u.enabled);
    setPassword('');
    setDialogOpen(true);
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      if (editing) {
        await api.adminUpdateUser(editing.id, {
          username: username.trim(),
          display_name: displayName.trim(),
          password: password || undefined,
          role,
          enabled,
        });
        notify(`已更新账号 ${username.trim()}`, 'success');
      } else {
        await api.adminCreateUser({
          username: username.trim(),
          display_name: displayName.trim(),
          password,
          role,
          enabled,
        });
        notify(`已创建账号 ${username.trim()}`, 'success');
      }
      setDialogOpen(false);
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (u: UserWithCounts) => {
    try {
      await api.adminUpdateUser(u.id, {
        username: u.username,
        display_name: u.display_name,
        role: u.role,
        enabled: !u.enabled,
      });
      notify(`${u.username} 已${!u.enabled ? '启用' : '禁用'}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.adminDeleteUser(deleteTarget.id, cascadeDelete);
      notify(`已删除账号 ${deleteTarget.username}`, 'success');
      setDeleteTarget(null);
      setCascadeDelete(false);
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setDeleting(false);
    }
  };

  const deleteOwnedCount = deleteTarget
    ? deleteTarget.counts.channels + deleteTarget.counts.mounts + deleteTarget.counts.credentials
    : 0;

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">账号管理</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            创建与管理多租户用户账号、角色权限与资源归属（禁用账号将同步吊销其所有协议凭证）
          </Typography>
        </Box>
        <Stack direction="row" spacing={1.5} alignItems="center">
          <TextField
            size="small"
            placeholder="搜索用户名 / 昵称..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            sx={{ minWidth: 200 }}
            InputProps={{
              startAdornment: <SearchRoundedIcon fontSize="small" sx={{ mr: 0.75, color: 'text.secondary' }} />,
            }}
          />
          <Fab variant="extended" size="medium" color="primary" onClick={openCreate}>
            <AddRoundedIcon sx={{ mr: 0.5 }} /> 新建账号
          </Fab>
        </Stack>
      </Stack>

      <Card className="md3-card-hover">
        <CardContent sx={{ p: 3 }}>
          {loading ? (
            <Stack spacing={1.25}>
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} variant="rounded" height={48} />
              ))}
            </Stack>
          ) : (
            <TableContainer>
              <Table size="small" sx={{ '& .MuiTableCell-root': { py: 1.35 } }}>
                <TableHead>
                  <TableRow>
                    <TableCell>账号</TableCell>
                    <TableCell>角色</TableCell>
                    <TableCell>状态</TableCell>
                    <TableCell>名下资源</TableCell>
                    <TableCell>创建时间</TableCell>
                    <TableCell align="right">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {filteredUsers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                        没有匹配的账号
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredUsers.map((u) => {
                      const isSelf = u.id === currentUser.id;
                      return (
                        <TableRow key={u.id} hover>
                          <TableCell>
                            <Stack spacing={0.25}>
                              <Stack direction="row" spacing={0.75} alignItems="center">
                                <Typography variant="subtitle2">
                                  {u.display_name || u.username}
                                </Typography>
                                {isSelf && (
                                  <Chip size="small" label="当前" variant="outlined" sx={{ height: 20, fontSize: 11 }} />
                                )}
                                {u.passport_subject_id && (
                                  <Chip
                                    size="small"
                                    label="Passport"
                                    sx={{
                                      height: 20,
                                      fontSize: 10.5,
                                      bgcolor: md3.tertiaryContainer,
                                      color: md3.onTertiaryContainer,
                                    }}
                                  />
                                )}
                              </Stack>
                              <Typography variant="caption" color="text.secondary" sx={{ fontFamily: "'JetBrains Mono', monospace" }}>
                                @{u.username}
                              </Typography>
                            </Stack>
                          </TableCell>
                          <TableCell>
                            <Chip
                              size="small"
                              label={u.role === 'admin' ? '管理员' : '普通用户'}
                              sx={{
                                bgcolor: u.role === 'admin' ? md3.primaryContainer : md3.secondaryContainer,
                                color: u.role === 'admin' ? md3.onPrimaryContainer : md3.onSecondaryContainer,
                              }}
                            />
                          </TableCell>
                          <TableCell>
                            <Chip
                              size="small"
                              label={u.enabled ? '正常' : '已禁用'}
                              sx={{
                                bgcolor: u.enabled ? md3.successContainer : md3.errorContainer,
                                color: u.enabled ? md3.onSuccessContainer : md3.onErrorContainer,
                              }}
                            />
                          </TableCell>
                          <TableCell>
                            <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
                              <Chip size="small" variant="outlined" label={`通道 ${u.counts.channels}`} />
                              <Chip size="small" variant="outlined" label={`挂载 ${u.counts.mounts}`} />
                              <Chip size="small" variant="outlined" label={`凭证 ${u.counts.credentials}`} />
                            </Stack>
                          </TableCell>
                          <TableCell sx={{ fontSize: 12.5, whiteSpace: 'nowrap', color: 'text.secondary' }}>
                            {new Date(u.created_at).toLocaleString()}
                          </TableCell>
                          <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                            <Tooltip title={u.enabled ? '禁用账号' : '启用账号'}>
                              <Switch
                                checked={u.enabled}
                                disabled={isSelf}
                                onChange={() => handleToggleEnabled(u)}
                                sx={{ mr: 1, verticalAlign: 'middle' }}
                              />
                            </Tooltip>
                            <Tooltip title="编辑 / 重置密码">
                              <IconButton size="small" onClick={() => openEdit(u)}>
                                <EditRoundedIcon fontSize="small" />
                              </IconButton>
                            </Tooltip>
                            <Tooltip title={isSelf ? '不能删除当前登录账号' : '删除账号'}>
                              <span>
                                <IconButton
                                  size="small"
                                  color="error"
                                  disabled={isSelf}
                                  onClick={() => {
                                    setDeleteTarget(u);
                                    setCascadeDelete(false);
                                  }}
                                >
                                  <DeleteRoundedIcon fontSize="small" />
                                </IconButton>
                              </span>
                            </Tooltip>
                          </TableCell>
                        </TableRow>
                      );
                    })
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit User Dialog */}
      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>{editing ? `编辑账号 · @${editing.username}` : '新建账号'}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.25}>
            <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 2 }}>
              <TextField
                fullWidth
                size="small"
                label="用户名"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="例如 alice"
              />
              <TextField
                fullWidth
                size="small"
                label="显示名称（可选）"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="例如 Alice"
              />
            </Box>
            <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr auto' }, gap: 2, alignItems: 'center' }}>
              <TextField
                fullWidth
                size="small"
                select
                label="账号角色"
                value={role}
                onChange={(e) => setRole(e.target.value as 'admin' | 'user')}
              >
                <MenuItem value="user">普通用户（独立租户空间）</MenuItem>
                <MenuItem value="admin">管理员（可访问管理后台）</MenuItem>
              </TextField>
              <FormControlLabel
                sx={{ mr: 0 }}
                control={<Switch checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />}
                label="启用账号"
              />
            </Box>
            <TextField
              fullWidth
              size="small"
              type="password"
              label={editing ? '重置密码（留空则保持不变）' : '登录密码（至少 6 位）'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialogOpen(false)}>取消</Button>
          <Button
            variant="contained"
            disabled={saving || username.trim().length < 2 || (!editing && password.length < 6)}
            onClick={handleSave}
          >
            保存
          </Button>
        </DialogActions>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog open={Boolean(deleteTarget)} onClose={() => setDeleteTarget(null)} maxWidth="xs" fullWidth>
        <DialogTitle>删除账号 · @{deleteTarget?.username}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2}>
            <Typography variant="body2">
              确定永久删除账号 <strong>{deleteTarget?.display_name || deleteTarget?.username}</strong> 吗？
            </Typography>
            {deleteOwnedCount > 0 && (
              <>
                <Alert severity="warning" sx={{ borderRadius: 3 }}>
                  该账号名下仍有 <strong>{deleteTarget?.counts.channels}</strong> 个通道、
                  <strong>{deleteTarget?.counts.mounts}</strong> 个挂载、
                  <strong>{deleteTarget?.counts.credentials}</strong> 个凭证。
                </Alert>
                <FormControlLabel
                  control={
                    <Checkbox
                      checked={cascadeDelete}
                      onChange={(e) => setCascadeDelete(e.target.checked)}
                      color="error"
                    />
                  }
                  label="连同该账号名下的通道、挂载与凭证一并删除"
                />
              </>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDeleteTarget(null)}>取消</Button>
          <Button
            variant="contained"
            color="error"
            disabled={deleting || (deleteOwnedCount > 0 && !cascadeDelete)}
            onClick={confirmDelete}
          >
            确认删除
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
