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
  Switch,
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
import { alpha } from '@mui/material/styles';
import SaveRoundedIcon from '@mui/icons-material/SaveRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import DeleteSweepRoundedIcon from '@mui/icons-material/DeleteSweepRounded';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import VerifiedUserRoundedIcon from '@mui/icons-material/VerifiedUserRounded';
import { api, AuditLog, formatBytes, SettingsData } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

export default function AdminSettingsAndAudit({ notify }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [region, setRegion] = useState('us-east-1');
  const [domains, setDomains] = useState<string[]>([]);
  const [newDomain, setNewDomain] = useState('');
  const [corsText, setCorsText] = useState('*');
  const [allowReg, setAllowReg] = useState(false);
  const [info, setInfo] = useState<SettingsData | null>(null);

  const [passportEnabled, setPassportEnabled] = useState(false);
  const [passportBaseURL, setPassportBaseURL] = useState('https://passport.miaomc.cn/api/v1');
  const [passportAppID, setPassportAppID] = useState('');
  const [passportAppSecret, setPassportAppSecret] = useState('');
  const [passportSecretConfigured, setPassportSecretConfigured] = useState(false);
  const [passportCallbackURL, setPassportCallbackURL] = useState('');

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(20);
  const [auditLoading, setAuditLoading] = useState(false);
  const [protoFilter, setProtoFilter] = useState('');
  const [principalFilter, setPrincipalFilter] = useState('');

  const loadSettings = async () => {
    const s = await api.settings();
    setInfo(s);
    setRegion(s.s3_region);
    setDomains(s.s3_base_domains || []);
    setCorsText((s.cors_allowed_origins || ['*']).join(', '));
    setAllowReg(Boolean(s.allow_registration));
    setPassportEnabled(Boolean(s.passport_enabled));
    setPassportBaseURL(s.passport_base_url || 'https://passport.miaomc.cn/api/v1');
    setPassportAppID(s.passport_app_id || '');
    setPassportCallbackURL(s.passport_callback_url || '');
    setPassportSecretConfigured(Boolean(s.passport_secret_configured));
    setPassportAppSecret('');
  };

  const loadAudit = async (
    proto = protoFilter,
    principal = principalFilter,
    targetPage = page,
    targetSize = rowsPerPage
  ) => {
    setAuditLoading(true);
    try {
      const res = await api.adminAudit(proto, '', principal, targetPage + 1, targetSize);
      const items = res.items || [];
      const total = res.total || 0;
      if (targetPage > 0 && items.length === 0 && total > 0) {
        const lastPage = Math.max(0, Math.ceil(total / targetSize) - 1);
        const clamped = await api.adminAudit(proto, '', principal, lastPage + 1, targetSize);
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

  const saveSettings = async (nextAllowReg = allowReg) => {
    try {
      const cors = corsText
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
      await api.updateSettings({
        s3_region: region,
        s3_base_domains: domains,
        cors_allowed_origins: cors,
        allow_registration: nextAllowReg,
      });
      notify('全局网关设置已保存并热生效', 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const savePassportSettings = async () => {
    try {
      const cors = corsText
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
      const res = await api.updateSettings({
        s3_region: region,
        s3_base_domains: domains,
        cors_allowed_origins: cors,
        allow_registration: allowReg,
        passport_enabled: passportEnabled,
        passport_base_url: passportBaseURL.trim(),
        passport_app_id: passportAppID.trim(),
        passport_app_secret: passportAppSecret.trim() || undefined,
        passport_callback_url: passportCallbackURL.trim(),
      });
      setPassportSecretConfigured(Boolean(res.passport_secret_configured));
      setPassportAppSecret('');
      notify('MIAOMC Passport 配置已保存并生效', 'success');
      await loadAudit();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const defaultCallbackURL = `${window.location.origin}/api/v1/auth/passport/callback`;

  const clearAudit = async () => {
    if (!window.confirm('确定清空全站历史审计日志吗？')) return;
    try {
      await api.clearAudit();
      setPage(0);
      await loadAudit(protoFilter, principalFilter, 0, rowsPerPage);
      notify('已清空全站历史审计日志', 'success');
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

  return (
    <Stack spacing={3}>
      <Box>
        <Typography variant="h4">系统设置与审计</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
          全局 S3 虚拟域名热配置、自助注册开关与全站审计日志
        </Typography>
      </Box>

      {loading ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '7fr 5fr' }, gap: 2.5 }}>
          <Skeleton variant="rounded" height={280} sx={{ borderRadius: '20px' }} />
          <Skeleton variant="rounded" height={280} sx={{ borderRadius: '20px' }} />
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '7fr 5fr' }, gap: 2.5 }}>
          <Card className="md3-card-hover">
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
                  <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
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
                <Button variant="contained" startIcon={<SaveRoundedIcon />} sx={{ alignSelf: 'flex-start' }} onClick={() => saveSettings()}>
                  保存并热生效
                </Button>
              </Stack>
            </CardContent>
          </Card>

          <Card className="md3-card-hover">
            <CardContent sx={{ p: 3 }}>
              <Typography variant="subtitle1" mb={2}>
                账号注册与网关端口
              </Typography>
              <Stack spacing={2.5}>
                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    px: 2,
                    py: 1.5,
                    borderRadius: 3.5,
                    border: `1px solid ${alpha(md3.outlineVariant, 0.72)}`,
                  }}
                >
                  <Box sx={{ pr: 2 }}>
                    <Typography variant="body2" fontWeight={600}>
                      开放新用户自助注册
                    </Typography>
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.25 }}>
                      无账号时默认开放注册且首个账号为管理员；已有账号后受此开关控制（默认关闭）
                    </Typography>
                  </Box>
                  <Switch
                    checked={allowReg}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setAllowReg(next);
                      saveSettings(next);
                    }}
                  />
                </Box>

                <Box>
                  <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
                    当前运行监听端口与存储后端
                  </Typography>
                  <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                    {info?.admin_listen && <Chip size="small" variant="outlined" label={`Web: ${info.admin_listen}`} />}
                    {info?.s3_listen && <Chip size="small" variant="outlined" label={`S3: ${info.s3_listen}`} />}
                    {info?.webdav_listen && <Chip size="small" variant="outlined" label={`WebDAV: ${info.webdav_listen}`} />}
                    {info?.sftp_listen && <Chip size="small" variant="outlined" label={`SFTP: ${info.sftp_listen}`} />}
                    {info?.db_driver && <Chip size="small" label={`DB: ${info.db_driver.toUpperCase()}`} sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }} />}
                    {info?.multipart_store && <Chip size="small" label={`分片元数据: ${info.multipart_store.toUpperCase()}`} sx={{ bgcolor: md3.tertiaryContainer, color: md3.onTertiaryContainer }} />}
                  </Stack>
                </Box>
              </Stack>
            </CardContent>
          </Card>
        </Box>
      )}

      {!loading && (
        <Card className="md3-card-hover">
          <CardContent sx={{ p: 3 }}>
            <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={1.5} mb={2.5}>
              <Stack direction="row" spacing={1.25} alignItems="center">
                <VerifiedUserRoundedIcon color="primary" />
                <Box>
                  <Typography variant="subtitle1">MIAOMC Passport 单点登录 (SSO)</Typography>
                  <Typography variant="caption" color="text.secondary">
                    对接 v1.1.0+ Ticket + Introspect HMAC-SHA256 协议（支持登录、注册初始化及账号绑定）
                  </Typography>
                </Box>
              </Stack>
              <Stack direction="row" spacing={1} alignItems="center">
                <Typography variant="body2" fontWeight={600}>
                  {passportEnabled ? '已启用' : '未启用'}
                </Typography>
                <Switch checked={passportEnabled} onChange={(e) => setPassportEnabled(e.target.checked)} />
              </Stack>
            </Stack>

            <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' }, gap: 2 }}>
              <TextField
                fullWidth
                size="small"
                label="API Base URL"
                value={passportBaseURL}
                onChange={(e) => setPassportBaseURL(e.target.value)}
                placeholder="https://passport.miaomc.cn/api/v1"
              />
              <TextField
                fullWidth
                size="small"
                label="App ID (UUID)"
                value={passportAppID}
                onChange={(e) => setPassportAppID(e.target.value)}
                placeholder="例如 550e8400-e29b-41d4-a716-446655440000"
              />
              <TextField
                fullWidth
                size="small"
                type="password"
                label="App Secret（64 位十六进制，仅写入不回显）"
                value={passportAppSecret}
                onChange={(e) => setPassportAppSecret(e.target.value)}
                placeholder={passportSecretConfigured ? '已配置，留空保持不变' : '粘贴 Passport 开放平台生成的 Secret'}
                helperText={passportSecretConfigured ? '当前数据库已安全保存 App Secret，留空将保留原密钥' : undefined}
              />
              <Stack direction="row" spacing={1} alignItems="flex-start">
                <TextField
                  fullWidth
                  size="small"
                  label="Callback URL（留空则自动按当前访问域名生成）"
                  value={passportCallbackURL}
                  onChange={(e) => setPassportCallbackURL(e.target.value)}
                  placeholder={defaultCallbackURL}
                  helperText={`建议在开放平台白名单登记：${passportCallbackURL.trim() || defaultCallbackURL}`}
                />
                <Button
                  variant="outlined"
                  size="small"
                  sx={{ mt: 0.25, px: 1.5, minWidth: 'auto' }}
                  onClick={() => {
                    navigator.clipboard
                      .writeText(passportCallbackURL.trim() || defaultCallbackURL)
                      .then(() => notify('已复制回调地址', 'success'));
                  }}
                >
                  <ContentCopyRoundedIcon fontSize="small" />
                </Button>
              </Stack>
            </Box>

            <Button
              variant="contained"
              startIcon={<SaveRoundedIcon />}
              sx={{ mt: 2.5 }}
              onClick={savePassportSettings}
            >
              保存 Passport 配置
            </Button>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardContent sx={{ p: 3, pb: 2 }}>
          <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2} mb={2}>
            <Box>
              <Stack direction="row" spacing={1} alignItems="center">
                <Typography variant="subtitle1">全站审计日志</Typography>
                <Chip
                  size="small"
                  label={`共 ${auditTotal} 条`}
                  sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                />
              </Stack>
              <Typography variant="caption" color="text.secondary">
                覆盖全站所有账号与协议的数据面及控制面操作记录
              </Typography>
            </Box>
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              <TextField
                size="small"
                placeholder="筛选操作者 / AK..."
                value={principalFilter}
                onChange={(e) => setPrincipalFilter(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    setPage(0);
                    loadAudit(protoFilter, principalFilter, 0, rowsPerPage);
                  }
                }}
                sx={{ width: 165 }}
                InputProps={{
                  startAdornment: <SearchRoundedIcon fontSize="small" sx={{ mr: 0.5, color: 'text.secondary' }} />,
                }}
              />
              <TextField
                size="small"
                select
                SelectProps={{
                  displayEmpty: true,
                  renderValue: (v) => (v === '' ? '全部协议' : String(v).toUpperCase()),
                }}
                sx={{ minWidth: 120 }}
                value={protoFilter}
                onChange={(e) => {
                  const next = e.target.value;
                  setProtoFilter(next);
                  setPage(0);
                  loadAudit(next, principalFilter, 0, rowsPerPage);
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
              loadAudit(protoFilter, principalFilter, nextPage, rowsPerPage);
            }}
            onRowsPerPageChange={(e) => {
              const nextSize = parseInt(e.target.value, 10);
              setRowsPerPage(nextSize);
              setPage(0);
              loadAudit(protoFilter, principalFilter, 0, nextSize);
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
