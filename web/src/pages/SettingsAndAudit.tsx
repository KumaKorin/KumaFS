import { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  LinearProgress,
  MenuItem,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TablePagination,
  TableRow,
  TextField,
  Typography,
  useTheme,
} from '@mui/material';
import AdminPanelSettingsRoundedIcon from '@mui/icons-material/AdminPanelSettingsRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import VerifiedUserRoundedIcon from '@mui/icons-material/VerifiedUserRounded';
import LinkOffRoundedIcon from '@mui/icons-material/LinkOffRounded';
import { api, AuditLog, AuthUser, formatBytes, SettingsData } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
  user: AuthUser;
  onUserUpdated: (u: AuthUser) => void;
  onSwitchToAdmin?: () => void;
}

export default function SettingsAndAudit({ notify, user, onUserUpdated, onSwitchToAdmin }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [info, setInfo] = useState<SettingsData | null>(null);

  const [newUsername, setNewUsername] = useState(user.username);
  const [displayName, setDisplayName] = useState(user.display_name || '');
  const [curPwd, setCurPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(20);
  const [auditLoading, setAuditLoading] = useState(false);
  const [protoFilter, setProtoFilter] = useState('');

  useEffect(() => {
    setNewUsername(user.username);
    setDisplayName(user.display_name || '');
  }, [user.username, user.display_name]);

  const loadSettings = async () => {
    const s = await api.settings();
    setInfo(s);
  };

  const loadAudit = async (proto = protoFilter, targetPage = page, targetSize = rowsPerPage) => {
    setAuditLoading(true);
    try {
      const res = await api.audit(proto, '', targetPage + 1, targetSize, 'mine');
      const items = res.items || [];
      const total = res.total || 0;
      if (targetPage > 0 && items.length === 0 && total > 0) {
        const lastPage = Math.max(0, Math.ceil(total / targetSize) - 1);
        const clamped = await api.audit(proto, '', lastPage + 1, targetSize, 'mine');
        setPage(lastPage);
        setLogs(clamped.items || []);
        setAuditTotal(clamped.total || 0);
        return;
      }
      setLogs(items);
      setAuditTotal(total);
    } finally {
      setAuditLoading(false);
    }
  };

  useEffect(() => {
    Promise.all([loadSettings(), loadAudit()])
      .catch((e) => notify(e.message, 'error'))
      .finally(() => setLoading(false));
  }, []);

  const saveProfile = async () => {
    try {
      const res = await api.updateProfile({
        current_password: curPwd,
        new_username: newUsername.trim(),
        display_name: displayName.trim(),
        new_password: newPwd,
      });
      setCurPwd('');
      setNewPwd('');
      onUserUpdated({
        id: res.id,
        username: res.username,
        display_name: res.display_name,
        role: res.role,
        has_password: res.has_password,
        passport_subject_id: res.passport_subject_id,
        passport_subject_type: res.passport_subject_type,
        passport_subject_name: res.passport_subject_name,
        version: user.version,
      });
      notify(`账号信息已更新（${res.username}）`, 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const startPassportBind = async () => {
    try {
      const res = await api.passportBindStart();
      window.location.href = res.redirect_to;
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const unbindPassport = async () => {
    if (!window.confirm('确定解除 MIAOMC Passport 绑定吗？解除后将仅能使用本地密码登录。')) return;
    try {
      await api.passportUnbind();
      onUserUpdated({
        ...user,
        passport_subject_id: '',
        passport_subject_type: '',
        passport_subject_name: '',
      });
      notify('已解除 MIAOMC Passport 绑定', 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const hasPassword = user.has_password !== false;
  const protoChipSx = (proto: string) => {
    const p = proto.toLowerCase();
    if (p === 'admin') return { bgcolor: md3.tertiaryContainer, color: md3.onTertiaryContainer };
    if (p === 's3') return { bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer };
    return { bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer };
  };

  const profileChanged =
    newUsername.trim() !== user.username ||
    displayName.trim() !== (user.display_name || '') ||
    newPwd.length >= 6;
  const canSaveProfile = (!hasPassword || Boolean(curPwd)) && newUsername.trim().length >= 2 && profileChanged;

  return (
    <Stack spacing={3}>
      <Box>
        <Typography variant="h4">账号与审计</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
          个人资料与密码安全、网关接入信息与个人操作审计记录
        </Typography>
      </Box>

      {loading ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '6fr 6fr' }, gap: 2.5 }}>
          <Skeleton variant="rounded" height={260} sx={{ borderRadius: '20px' }} />
          <Skeleton variant="rounded" height={260} sx={{ borderRadius: '20px' }} />
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '6fr 6fr' }, gap: 2.5 }}>
          <Card className="md3-card-hover">
            <CardContent sx={{ p: 3 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="center" mb={2}>
                <Typography variant="subtitle1">个人账号与密码</Typography>
                <Chip
                  size="small"
                  label={user.role === 'admin' ? '管理员' : '普通用户'}
                  sx={{
                    bgcolor: user.role === 'admin' ? md3.primaryContainer : md3.secondaryContainer,
                    color: user.role === 'admin' ? md3.onPrimaryContainer : md3.onSecondaryContainer,
                  }}
                />
              </Stack>
              <Stack spacing={2}>
                <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 2 }}>
                  <TextField
                    size="small"
                    label="用户名"
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                  />
                  <TextField
                    size="small"
                    label="显示名称"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                </Box>
                {hasPassword && (
                  <TextField
                    size="small"
                    type="password"
                    label="当前密码（验证身份）"
                    value={curPwd}
                    onChange={(e) => setCurPwd(e.target.value)}
                  />
                )}
                <TextField
                  size="small"
                  type="password"
                  label={hasPassword ? '新密码（留空则不修改密码）' : '设置本地登录密码（至少 6 位，设置后可解绑 Passport）'}
                  value={newPwd}
                  onChange={(e) => setNewPwd(e.target.value)}
                />
                <Button
                  variant="contained"
                  color="secondary"
                  disabled={!canSaveProfile}
                  sx={{ alignSelf: 'flex-start' }}
                  onClick={saveProfile}
                >
                  保存账号修改
                </Button>

                <Box sx={{ pt: 1.5, borderTop: `1px solid ${theme.palette.divider}` }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1}>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <VerifiedUserRoundedIcon fontSize="small" color={user.passport_subject_id ? 'success' : 'action'} />
                      <Typography variant="subtitle2">MIAOMC Passport</Typography>
                      {user.passport_subject_id && (
                        <Chip
                          size="small"
                          label={`已绑定: ${user.passport_subject_name || user.passport_subject_id}`}
                          sx={{ bgcolor: md3.successContainer, color: md3.onSuccessContainer }}
                        />
                      )}
                    </Stack>
                    {user.passport_subject_id ? (
                      <Button
                        size="small"
                        variant="outlined"
                        color="error"
                        startIcon={<LinkOffRoundedIcon />}
                        disabled={!hasPassword}
                        onClick={unbindPassport}
                      >
                        解除绑定
                      </Button>
                    ) : info?.passport_enabled ? (
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<VerifiedUserRoundedIcon />}
                        onClick={startPassportBind}
                      >
                        绑定账号
                      </Button>
                    ) : (
                      <Typography variant="caption" color="text.secondary">
                        未启用
                      </Typography>
                    )}
                  </Stack>
                </Box>
              </Stack>
            </CardContent>
          </Card>

          <Card className="md3-card-hover">
            <CardContent sx={{ p: 3 }}>
              <Typography variant="subtitle1" mb={2}>
                网关接入信息
              </Typography>
              <Stack spacing={2}>
                <Box>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.75 }}>
                    可用协议端点
                  </Typography>
                  <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                    {info?.s3_listen && <Chip size="small" label={`S3: ${info.s3_listen}`} sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }} />}
                    {info?.webdav_listen && <Chip size="small" label={`WebDAV: ${info.webdav_listen}`} sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }} />}
                    {info?.sftp_listen && <Chip size="small" label={`SFTP: ${info.sftp_listen}`} sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }} />}
                    {info?.s3_region && <Chip size="small" variant="outlined" label={`Region: ${info.s3_region}`} />}
                  </Stack>
                </Box>

                <Box>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.75 }}>
                    S3 虚拟主机基础域名
                  </Typography>
                  <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                    {(info?.s3_base_domains || []).map((d) => (
                      <Chip
                        key={d}
                        size="small"
                        label={`*.${d}`}
                        sx={{ fontFamily: "'JetBrains Mono', monospace", bgcolor: md3.surfaceContainerHighest }}
                      />
                    ))}
                  </Stack>
                  {info?.s3_base_domains?.[0] && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                      访问预览：<code>https://&lt;bucket&gt;.{info.s3_base_domains[0]}/object-key</code>（未命中时自动回退 Path-Style）
                    </Typography>
                  )}
                </Box>

                {user.role === 'admin' && onSwitchToAdmin && (
                  <Button
                    variant="outlined"
                    startIcon={<AdminPanelSettingsRoundedIcon />}
                    sx={{ alignSelf: 'flex-start', mt: 0.5 }}
                    onClick={onSwitchToAdmin}
                  >
                    前往管理后台修改全局设置
                  </Button>
                )}
              </Stack>
            </CardContent>
          </Card>
        </Box>
      )}

      <Card>
        <CardContent sx={{ p: 3, pb: 2 }}>
          <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2} mb={2}>
            <Box>
              <Stack direction="row" spacing={1} alignItems="center">
                <Typography variant="subtitle1">我的审计日志</Typography>
                <Chip
                  size="small"
                  label={`共 ${auditTotal} 条`}
                  sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                />
              </Stack>
              <Typography variant="caption" color="text.secondary">
                仅展示与当前账号、名下凭证及 Bucket 相关的操作记录
              </Typography>
            </Box>
            <Stack direction="row" spacing={1}>
              <TextField
                size="small"
                select
                SelectProps={{
                  displayEmpty: true,
                  renderValue: (v) => (v === '' ? '全部协议' : String(v).toUpperCase()),
                }}
                sx={{ minWidth: 130 }}
                value={protoFilter}
                onChange={(e) => {
                  const next = e.target.value;
                  setProtoFilter(next);
                  setPage(0);
                  loadAudit(next, 0, rowsPerPage);
                }}
              >
                <MenuItem value="">全部协议</MenuItem>
                <MenuItem value="admin">ADMIN</MenuItem>
                <MenuItem value="s3">S3</MenuItem>
                <MenuItem value="webdav">WebDAV</MenuItem>
                <MenuItem value="sftp">SFTP</MenuItem>
              </TextField>
              <Button variant="outlined" size="small" startIcon={<RefreshRoundedIcon />} onClick={() => loadAudit()}>
                刷新
              </Button>
            </Stack>
          </Stack>

          <Box sx={{ height: 4, mb: 0.75 }}>
            {auditLoading && <LinearProgress sx={{ height: 4 }} />}
          </Box>

          <TableContainer sx={{ maxHeight: 480 }}>
            <Table size="small" stickyHeader sx={{ '& .MuiTableCell-root': { px: 1, py: 0.85 } }}>
              <TableHead>
                <TableRow>
                  <TableCell>时间</TableCell>
                  <TableCell>来源</TableCell>
                  <TableCell>操作</TableCell>
                  <TableCell>模式</TableCell>
                  <TableCell>目标 (Bucket / 资源)</TableCell>
                  <TableCell>操作者</TableCell>
                  <TableCell align="right">流量</TableCell>
                  <TableCell align="right">状态</TableCell>
                  <TableCell align="right">耗时</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {logs.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={9} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                      暂无审计记录
                    </TableCell>
                  </TableRow>
                ) : (
                  logs.map((l) => (
                    <TableRow key={l.id} hover>
                      <TableCell sx={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                        {new Date(l.ts).toLocaleTimeString()}
                      </TableCell>
                      <TableCell>
                        <Chip size="small" label={l.protocol.toUpperCase()} sx={protoChipSx(l.protocol)} />
                      </TableCell>
                      <TableCell
                        title={l.action}
                        sx={{
                          fontSize: 12,
                          whiteSpace: 'nowrap',
                          fontWeight: 500,
                          maxWidth: 165,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                        }}
                      >
                        {l.action}
                      </TableCell>
                      <TableCell>
                        {l.protocol === 's3' ? (
                          <Chip
                            size="small"
                            label={l.virtual_host ? 'VHost' : 'Path'}
                            sx={{
                              bgcolor: l.virtual_host ? md3.primaryContainer : md3.surfaceContainerHighest,
                              color: l.virtual_host ? md3.onPrimaryContainer : md3.onSurfaceVariant,
                            }}
                          />
                        ) : (
                          '—'
                        )}
                      </TableCell>
                      <TableCell
                        title={`${l.bucket}${l.object_key ? (l.bucket ? '/' : '') + l.object_key : ''}`}
                        sx={{
                          fontFamily: "'JetBrains Mono', monospace",
                          fontSize: 12,
                          maxWidth: 165,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {l.bucket}{l.object_key ? (l.bucket ? '/' : '') + l.object_key : ''}
                      </TableCell>
                      <TableCell
                        title={l.principal}
                        sx={{
                          fontSize: 12,
                          maxWidth: 105,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {l.principal}
                      </TableCell>
                      <TableCell align="right" sx={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                        {l.bytes > 0 ? formatBytes(l.bytes) : '—'}
                      </TableCell>
                      <TableCell align="right">
                        <Chip
                          size="small"
                          label={l.status_code}
                          sx={{
                            bgcolor: l.status_code < 400 ? md3.successContainer : md3.errorContainer,
                            color: l.status_code < 400 ? md3.onSuccessContainer : md3.onErrorContainer,
                          }}
                        />
                      </TableCell>
                      <TableCell align="right" sx={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                        {l.duration_ms}ms
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </TableContainer>

          <TablePagination
            component="div"
            count={auditTotal}
            page={page}
            rowsPerPage={rowsPerPage}
            rowsPerPageOptions={[10, 20, 50, 100]}
            showFirstButton
            showLastButton
            labelRowsPerPage="每页条数"
            labelDisplayedRows={({ from, to, count }) =>
              count === 0 ? '共 0 条' : `第 ${from}-${to} 条 / 共 ${count} 条`
            }
            onPageChange={(_, nextPage) => {
              setPage(nextPage);
              loadAudit(protoFilter, nextPage, rowsPerPage);
            }}
            onRowsPerPageChange={(e) => {
              const nextSize = parseInt(e.target.value, 10);
              setRowsPerPage(nextSize);
              setPage(0);
              loadAudit(protoFilter, 0, nextSize);
            }}
            sx={{
              mt: 0.5,
              borderTop: `1px solid ${theme.palette.divider}`,
              '& .MuiTablePagination-spacer': {
                display: 'none',
              },
              '& .MuiTablePagination-toolbar': {
                px: 1,
                justifyContent: 'flex-end',
                flexWrap: 'wrap',
              },
            }}
          />
        </CardContent>
      </Card>
    </Stack>
  );
}
