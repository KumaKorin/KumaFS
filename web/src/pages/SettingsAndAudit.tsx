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
import SaveRoundedIcon from '@mui/icons-material/SaveRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import DeleteSweepRoundedIcon from '@mui/icons-material/DeleteSweepRounded';
import { api, AuditLog, formatBytes } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
  currentUser: string;
  onUserRenamed: (newName: string) => void;
}

export default function SettingsAndAudit({ notify, currentUser, onUserRenamed }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [region, setRegion] = useState('us-east-1');
  const [domains, setDomains] = useState<string[]>([]);
  const [newDomain, setNewDomain] = useState('');
  const [corsText, setCorsText] = useState('*');

  const [newUsername, setNewUsername] = useState(currentUser);
  const [curPwd, setCurPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(20);
  const [auditLoading, setAuditLoading] = useState(false);
  const [protoFilter, setProtoFilter] = useState('');

  useEffect(() => {
    setNewUsername(currentUser);
  }, [currentUser]);

  const loadSettings = async () => {
    const s = await api.settings();
    setRegion(s.s3_region);
    setDomains(s.s3_base_domains || []);
    setCorsText((s.cors_allowed_origins || ['*']).join(', '));
  };

  const loadAudit = async (proto = protoFilter, targetPage = page, targetSize = rowsPerPage) => {
    setAuditLoading(true);
    try {
      const res = await api.audit(proto, '', targetPage + 1, targetSize);
      const items = res.items || [];
      const total = res.total || 0;
      if (targetPage > 0 && items.length === 0 && total > 0) {
        const lastPage = Math.max(0, Math.ceil(total / targetSize) - 1);
        const clamped = await api.audit(proto, '', lastPage + 1, targetSize);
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

  const addDomain = () => {
    const d = newDomain.trim().toLowerCase();
    if (!d || domains.includes(d)) return;
    setDomains([...domains, d]);
    setNewDomain('');
  };

  const saveSettings = async () => {
    try {
      const cors = corsText
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
      await api.updateSettings({
        s3_region: region,
        s3_base_domains: domains,
        cors_allowed_origins: cors,
      });
      notify('网关设置已保存并热生效', 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const saveProfile = async () => {
    try {
      const res = await api.updateProfile({
        current_password: curPwd,
        new_username: newUsername.trim(),
        new_password: newPwd,
      });
      setCurPwd('');
      setNewPwd('');
      onUserRenamed(res.username);
      notify(`管理员账号已更新（当前用户：${res.username}）`, 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const clearAudit = async () => {
    try {
      await api.clearAudit();
      setPage(0);
      await loadAudit(protoFilter, 0, rowsPerPage);
      notify('已清空历史审计日志', 'success');
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const protoChipSx = (proto: string) => {
    const p = proto.toLowerCase();
    if (p === 'admin') return { bgcolor: md3.tertiaryContainer, color: md3.onTertiaryContainer };
    if (p === 's3') return { bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer };
    return { bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer };
  };

  const canSaveProfile =
    Boolean(curPwd) &&
    newUsername.trim().length >= 2 &&
    (newUsername.trim() !== currentUser || newPwd.length >= 6);

  return (
    <Stack spacing={3}>
      <Box>
        <Typography variant="h4">设置与审计</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
          S3 虚拟域名热配置、管理员账号安全与全链路审计日志
        </Typography>
      </Box>

      {loading ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '7fr 5fr' }, gap: 2.5 }}>
          <Skeleton variant="rounded" height={280} sx={{ borderRadius: '20px' }} />
          <Skeleton variant="rounded" height={280} sx={{ borderRadius: '20px' }} />
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '7fr 5fr' }, gap: 2.5 }}>
          <Card>
            <CardContent sx={{ p: 3 }}>
              <Typography variant="subtitle1" mb={2}>
                S3 虚拟主机风格 (Virtual-Hosted Style)
              </Typography>
              <Stack spacing={2}>
                <TextField
                  size="small"
                  label="默认 S3 Region"
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                />
                <Box>
                  <Stack direction="row" spacing={1} mb={1}>
                    <TextField
                      fullWidth
                      size="small"
                      label="添加虚拟主机基础域名"
                      placeholder="例如 s3.example.com"
                      value={newDomain}
                      onChange={(e) => setNewDomain(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          addDomain();
                        }
                      }}
                    />
                    <Button variant="outlined" onClick={addDomain}>
                      添加
                    </Button>
                  </Stack>
                  <Stack direction="row" spacing={1} flexWrap="wrap">
                    {domains.map((d) => (
                      <Chip
                        key={d}
                        label={`*.${d}`}
                        onDelete={() => setDomains(domains.filter((x) => x !== d))}
                        sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }}
                      />
                    ))}
                  </Stack>
                  {domains[0] && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                      访问预览：<code>https://&lt;bucket&gt;.{domains[0]}/object-key</code>（未命中时自动回退 Path-Style）
                    </Typography>
                  )}
                </Box>
                <TextField
                  size="small"
                  label="全局允许 CORS Origin（逗号分隔）"
                  value={corsText}
                  onChange={(e) => setCorsText(e.target.value)}
                />
                <Button variant="contained" startIcon={<SaveRoundedIcon />} sx={{ alignSelf: 'flex-start' }} onClick={saveSettings}>
                  保存并热生效
                </Button>
              </Stack>
            </CardContent>
          </Card>

          <Card>
            <CardContent sx={{ p: 3 }}>
              <Typography variant="subtitle1" mb={2}>
                管理员账号与密码
              </Typography>
              <Stack spacing={2}>
                <TextField
                  size="small"
                  label="管理员用户名"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                />
                <TextField
                  size="small"
                  type="password"
                  label="当前密码（验证身份）"
                  value={curPwd}
                  onChange={(e) => setCurPwd(e.target.value)}
                />
                <TextField
                  size="small"
                  type="password"
                  label="新密码（留空则仅修改用户名）"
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
                <Typography variant="subtitle1">实时审计日志</Typography>
                <Chip
                  size="small"
                  label={`共 ${auditTotal} 条`}
                  sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                />
              </Stack>
              <Typography variant="caption" color="text.secondary">
                完整覆盖数据面（S3 / WebDAV / SFTP）与控制面（登录、创建凭证/通道/挂载、修改设置）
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
              <Button variant="outlined" size="small" color="error" startIcon={<DeleteSweepRoundedIcon />} onClick={clearAudit}>
                清空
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
