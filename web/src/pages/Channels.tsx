import { useEffect, useMemo, useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Autocomplete,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Fab,
  FormControlLabel,
  IconButton,
  Link,
  MenuItem,
  Skeleton,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
  useTheme,
} from '@mui/material';
import { alpha } from '@mui/material/styles';
import AddRoundedIcon from '@mui/icons-material/AddRounded';
import EditRoundedIcon from '@mui/icons-material/EditRounded';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import FileUploadRoundedIcon from '@mui/icons-material/FileUploadRounded';
import VpnKeyRoundedIcon from '@mui/icons-material/VpnKeyRounded';
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded';
import { api, Channel, OptionSchema, ProviderSchema } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

const FIELD_LABELS: Record<string, string> = {
  provider: '服务商 (Provider)',
  access_key_id: 'Access Key ID',
  secret_access_key: 'Secret Access Key',
  region: '区域 (Region)',
  endpoint: '接入点 (Endpoint)',
  force_path_style: '强制路径风格 (Path-Style)',
  url: '服务地址 (URL)',
  host: '主机地址 (Host)',
  port: '端口 (Port)',
  user: '用户名',
  pass: '密码',
  client_id: 'Client ID',
  client_secret: 'Client Secret',
  token: 'OAuth2 Token (JSON)',
  account: '存储账号 (Account)',
  key: '访问密钥 (Key)',
  sas_url: 'SAS URL',
};

const MULTILINE_FIELDS = new Set(['token', 'service_account_credentials', 'key_pem']);

/**
 * Evaluates rclone's Option.Provider filter rule against the selected sub-provider (e.g. S3 provider or WebDAV vendor).
 * Examples: "" (match all), "AWS,Minio", "!AWS,Cloudflare"
 */
function matchScore(rule: string | undefined, selected: string): number {
  const r = (rule || '').trim();
  if (!r) return 1;
  const cur = (selected || '').trim();
  const negated = r.startsWith('!');
  const list = (negated ? r.slice(1) : r)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (!cur) {
    return negated ? 1 : 0;
  }
  const hit = list.some((item) => item.toLowerCase() === cur.toLowerCase());
  if (negated) return hit ? 0 : 2;
  return hit ? 3 : 0;
}

function filterAndDedupeOptions(options: OptionSchema[], selectedSubProvider: string): OptionSchema[] {
  const best = new Map<string, { opt: OptionSchema; score: number; idx: number }>();
  options.forEach((opt, idx) => {
    const score = matchScore(opt.provider, selectedSubProvider);
    if (score === 0) return;
    const prev = best.get(opt.name);
    if (!prev || score > prev.score) {
      best.set(opt.name, { opt, score, idx: prev ? prev.idx : idx });
    }
  });
  return Array.from(best.values())
    .sort((a, b) => a.idx - b.idx)
    .map((v) => v.opt);
}

export default function Channels({ notify }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [providers, setProviders] = useState<ProviderSchema[]>([]);
  const [testingId, setTestingId] = useState<string | null>(null);

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<Channel | null>(null);
  const [name, setName] = useState('');
  const [provider, setProvider] = useState('local');
  const [rootPath, setRootPath] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [cfgValues, setCfgValues] = useState<Record<string, string>>({});
  const [advQuery, setAdvQuery] = useState('');
  const [saving, setSaving] = useState(false);

  const [oauthOpen, setOauthOpen] = useState(false);
  const [oauthAuthURL, setOauthAuthURL] = useState('');
  const [oauthHint, setOauthHint] = useState('');
  const [oauthState, setOauthState] = useState('');
  const [oauthCodeOrURL, setOauthCodeOrURL] = useState('');
  const [oauthBusy, setOauthBusy] = useState(false);

  const [importOpen, setImportOpen] = useState(false);
  const [rcloneText, setRcloneText] = useState('');

  const load = async () => {
    try {
      const [chs, provs] = await Promise.all([api.channels(), api.providers()]);
      setChannels(chs);
      setProviders(provs);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load().catch((e) => notify(e.message, 'error'));
  }, []);

  const currentSchema = useMemo(
    () => providers.find((p) => p.name === provider),
    [providers, provider]
  );

  const selectedSubProvider = cfgValues.provider || cfgValues.vendor || '';

  const { primaryOpts, advancedOpts } = useMemo(() => {
    if (!currentSchema) return { primaryOpts: [], advancedOpts: [] };
    const filtered = filterAndDedupeOptions(currentSchema.options, selectedSubProvider);
    return {
      primaryOpts: filtered.filter((o) => o.primary),
      advancedOpts: filtered.filter((o) => !o.primary),
    };
  }, [currentSchema, selectedSubProvider]);

  const filteredAdvancedOpts = useMemo(() => {
    const q = advQuery.trim().toLowerCase();
    if (!q) return advancedOpts;
    return advancedOpts.filter(
      (o) => o.name.toLowerCase().includes(q) || o.help.toLowerCase().includes(q)
    );
  }, [advancedOpts, advQuery]);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setProvider('local');
    setRootPath('');
    setEnabled(true);
    setCfgValues({});
    setAdvQuery('');
    setDialogOpen(true);
  };

  const openEdit = (ch: Channel) => {
    setEditing(ch);
    setName(ch.name);
    setProvider(ch.provider);
    setRootPath(ch.root_path);
    setEnabled(ch.enabled);
    setCfgValues({ ...(ch.config || {}) });
    setAdvQuery('');
    setDialogOpen(true);
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const cleaned: Record<string, string> = {};
      Object.entries(cfgValues).forEach(([k, v]) => {
        if (v !== undefined && v !== '') cleaned[k] = v;
      });
      const payload = { name, provider, root_path: rootPath, enabled, config: cleaned };
      if (editing) {
        await api.updateChannel(editing.id, payload);
        notify(`已更新通道 ${name}`, 'success');
      } else {
        await api.createChannel(payload);
        notify(`已创建通道 ${name}`, 'success');
      }
      setDialogOpen(false);
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (ch: Channel) => {
    if (!window.confirm(`确定删除存储通道「${ch.name}」吗？`)) return;
    try {
      await api.deleteChannel(ch.id);
      notify(`已删除通道 ${ch.name}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const handleTest = async (ch: Channel) => {
    setTestingId(ch.id);
    try {
      const res = await api.testChannel(ch.id);
      if (res.ok) {
        notify(`${ch.name} 连接正常（${res.latency_ms}ms，根目录 ${res.entries ?? 0} 项）`, 'success');
      } else {
        notify(`${ch.name} 连接失败：${res.error}`, 'error');
      }
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setTestingId(null);
    }
  };

  const handleTestDraft = async () => {
    try {
      const cleaned: Record<string, string> = {};
      Object.entries(cfgValues).forEach(([k, v]) => {
        if (v !== undefined && v !== '') cleaned[k] = v;
      });
      const res = await api.testDraftChannel({ name: name || 'draft', provider, root_path: rootPath, config: cleaned });
      if (res.ok) {
        notify(`连接测试成功（${res.latency_ms}ms，根目录 ${res.entries ?? 0} 项）`, 'success');
      } else {
        notify(`测试失败：${res.error}`, 'error');
      }
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const handleStartOAuth = async () => {
    setOauthBusy(true);
    try {
      const res = await api.oauthStart({
        provider,
        client_id: cfgValues.client_id || '',
        client_secret: cfgValues.client_secret || '',
        scope: cfgValues.scope || '',
      });
      setOauthAuthURL(res.auth_url);
      setOauthHint(res.hint);
      setOauthState(res.state || '');
      setOauthCodeOrURL('');
      setOauthOpen(true);
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setOauthBusy(false);
    }
  };

  const handleExchangeOAuth = async () => {
    setOauthBusy(true);
    try {
      const res = await api.oauthExchange({
        provider,
        client_id: cfgValues.client_id || '',
        client_secret: cfgValues.client_secret || '',
        code_or_url: oauthCodeOrURL,
        scope: cfgValues.scope || '',
        state: oauthState,
      });
      setCfgValues((prev) => ({ ...prev, token: res.token_json }));
      setOauthOpen(false);
      notify('OAuth2 Token 获取成功，已填入配置表单！', 'success');
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setOauthBusy(false);
    }
  };

  const handleImportRclone = async () => {
    try {
      const res = await api.importRclone(rcloneText);
      const okCount = res.created?.length || 0;
      const skipCount = res.skipped?.length || 0;
      notify(`导入完成：成功 ${okCount} 个，跳过 ${skipCount} 个`, okCount > 0 ? 'success' : 'info');
      setImportOpen(false);
      setRcloneText('');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const renderOption = (opt: OptionSchema) => {
    const val = cfgValues[opt.name] ?? '';
    const label = `${FIELD_LABELS[opt.name] || opt.name}${opt.required ? ' *' : ''}`;
    const helpLine = opt.help ? opt.help.split('\n')[0].slice(0, 120) : undefined;
    const defaultHint = opt.default && opt.default !== '<nil>' && opt.default !== 'false' ? `默认: ${opt.default}` : '';
    const isMultiline = MULTILINE_FIELDS.has(opt.name);

    if (opt.type === 'bool') {
      const checked = val === 'true' || (val === '' && opt.default === 'true');
      return (
        <Box
          key={opt.name}
          sx={{
            gridColumn: '1 / -1',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            px: 2,
            py: 1.1,
            borderRadius: 3.5,
            bgcolor: 'transparent',
            border: `1px solid ${alpha(md3.outlineVariant, 0.75)}`,
          }}
        >
          <Box sx={{ pr: 2, minWidth: 0 }}>
            <Typography variant="body2" fontWeight={600}>{FIELD_LABELS[opt.name] || opt.name}</Typography>
            {helpLine && <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>{helpLine}</Typography>}
          </Box>
          <Switch
            checked={checked}
            onChange={(e) => setCfgValues((prev) => ({ ...prev, [opt.name]: e.target.checked ? 'true' : 'false' }))}
          />
        </Box>
      );
    }

    if (opt.examples && opt.examples.length > 0 && !opt.is_password) {
      const choices = opt.examples.map((ex) => ex.value);
      const helpMap = new Map(opt.examples.map((ex) => [ex.value, ex.help]));
      return (
        <Autocomplete
          key={opt.name}
          freeSolo={!opt.exclusive}
          forcePopupIcon
          size="small"
          options={choices}
          value={val}
          onChange={(_, newVal) => setCfgValues((prev) => ({ ...prev, [opt.name]: newVal || '' }))}
          onInputChange={(_, newInput) => {
            if (!opt.exclusive) {
              setCfgValues((prev) => ({ ...prev, [opt.name]: newInput }));
            }
          }}
          renderOption={(props, option) => (
            <li {...props} key={option}>
              <Box>
                <Typography variant="body2" fontWeight={500}>{option}</Typography>
                {helpMap.get(option) && (
                  <Typography variant="caption" color="text.secondary">
                    {helpMap.get(option)!.slice(0, 80)}
                  </Typography>
                )}
              </Box>
            </li>
          )}
          renderInput={(params) => (
            <TextField
              {...params}
              label={label}
              placeholder={defaultHint}
              helperText={helpLine}
            />
          )}
        />
      );
    }

    return (
      <TextField
        key={opt.name}
        fullWidth
        size="small"
        label={label}
        type={opt.is_password ? 'password' : 'text'}
        value={val}
        onChange={(e) => setCfgValues((prev) => ({ ...prev, [opt.name]: e.target.value }))}
        placeholder={defaultHint}
        helperText={helpLine}
        multiline={isMultiline}
        minRows={opt.name === 'token' ? 2 : undefined}
        sx={isMultiline ? { gridColumn: '1 / -1' } : undefined}
      />
    );
  };

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">存储通道</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            管理 Local、S3、Google Drive、GCS、OneDrive、Azure Blob、WebDAV、SFTP、FTP 等后端驱动
          </Typography>
        </Box>
        <Stack direction="row" spacing={1.5}>
          <Button variant="outlined" startIcon={<FileUploadRoundedIcon />} onClick={() => setImportOpen(true)}>
            导入 rclone.conf
          </Button>
          <Fab variant="extended" size="medium" color="primary" onClick={openCreate}>
            <AddRoundedIcon sx={{ mr: 0.5 }} /> 新建通道
          </Fab>
        </Stack>
      </Stack>

      {loading ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)', xl: 'repeat(3, 1fr)' }, gap: 2.5 }}>
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} variant="rounded" height={180} sx={{ borderRadius: '20px' }} />
          ))}
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)', xl: 'repeat(3, 1fr)' }, gap: 2.5 }}>
          {channels.map((ch) => {
            const prov = providers.find((p) => p.name === ch.provider);
            const statusBg =
              ch.status === 'healthy'
                ? md3.successContainer
                : ch.status === 'error'
                ? md3.errorContainer
                : md3.surfaceContainerHighest;
            const statusFg =
              ch.status === 'healthy'
                ? md3.onSuccessContainer
                : ch.status === 'error'
                ? md3.onErrorContainer
                : md3.onSurfaceVariant;
            return (
              <Card key={ch.id} className="md3-card-hover">
                <CardContent sx={{ p: 3 }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="flex-start" mb={1.5}>
                    <Box sx={{ minWidth: 0, pr: 1 }}>
                      <Typography variant="h6" noWrap>{ch.name}</Typography>
                      <Typography variant="caption" color="text.secondary">
                        {prov?.title || ch.provider}
                      </Typography>
                    </Box>
                    <Chip
                      size="small"
                      label={ch.status === 'healthy' ? '健康' : ch.status === 'error' ? '异常' : '未测试'}
                      sx={{ bgcolor: statusBg, color: statusFg, flexShrink: 0 }}
                    />
                  </Stack>

                  <Typography
                    variant="body2"
                    color="text.secondary"
                    sx={{
                      fontFamily: "'JetBrains Mono', monospace",
                      fontSize: 12.5,
                      mb: 1,
                      overflowWrap: 'anywhere',
                      wordBreak: 'break-all',
                    }}
                  >
                    根路径：{ch.root_path || '/'}
                  </Typography>
                  {ch.status_msg && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1.5 }} noWrap>
                      {ch.status_msg}
                    </Typography>
                  )}

                  <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mt: 2 }}>
                    <Chip size="small" variant="outlined" label={ch.enabled ? '已启用' : '已停用'} />
                    <Stack direction="row" spacing={0.5}>
                      <Tooltip title="测试连通性">
                        <span>
                          <IconButton size="small" disabled={testingId === ch.id} onClick={() => handleTest(ch)}>
                            <PlayArrowRoundedIcon fontSize="small" />
                          </IconButton>
                        </span>
                      </Tooltip>
                      <Tooltip title="编辑">
                        <IconButton size="small" onClick={() => openEdit(ch)}>
                          <EditRoundedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      <Tooltip title="删除">
                        <IconButton size="small" color="error" onClick={() => handleDelete(ch)}>
                          <DeleteRoundedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </Stack>
                  </Stack>
                </CardContent>
              </Card>
            );
          })}
        </Box>
      )}

      {/* Expressive Channel Editor Dialog */}
      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>{editing ? `编辑通道 · ${editing.name}` : '新建存储通道'}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.5}>
            <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 2 }}>
              <TextField
                fullWidth
                size="small"
                label="通道名称"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如 gdrive-main"
              />
              <TextField
                fullWidth
                size="small"
                select
                label="存储驱动"
                value={provider}
                onChange={(e) => {
                  const next = e.target.value;
                  setProvider(next);
                  setCfgValues(next === 's3' ? { provider: 'Other' } : {});
                  setAdvQuery('');
                }}
              >
                {providers.map((p) => (
                  <MenuItem key={p.name} value={p.name}>
                    {p.title}
                  </MenuItem>
                ))}
              </TextField>
            </Box>

            <Stack direction="row" spacing={2} alignItems="center">
              <TextField
                sx={{ flex: 1, minWidth: 0 }}
                size="small"
                label="默认根路径 (Root Path)"
                value={rootPath}
                onChange={(e) => setRootPath(e.target.value)}
                placeholder={provider === 'local' ? '例如 P:\\Data 或 /data/files' : provider === 's3' ? 'bucket 或 bucket/prefix' : '留空表示根目录'}
              />
              <FormControlLabel
                sx={{ mr: 0 }}
                control={<Switch checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />}
                label="启用"
              />
            </Stack>

            {currentSchema?.supports_oauth && (
              <Alert
                severity="info"
                sx={{ borderRadius: 3 }}
                action={
                  <Button size="small" color="inherit" startIcon={<VpnKeyRoundedIcon />} disabled={oauthBusy} onClick={handleStartOAuth}>
                    OAuth2 授权
                  </Button>
                }
              >
                填写 <code>client_id</code> 与 <code>client_secret</code> 后可直接通过向导获取 Token。
              </Alert>
            )}

            {primaryOpts.length > 0 && (
              <Stack spacing={1.75}>
                <Typography variant="subtitle2" color="text.secondary">
                  核心连接参数
                </Typography>
                <Box
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                    columnGap: 2,
                    rowGap: 2,
                    alignItems: 'start',
                  }}
                >
                  {primaryOpts.map(renderOption)}
                </Box>
              </Stack>
            )}

            {advancedOpts.length > 0 && (
              <Accordion>
                <AccordionSummary expandIcon={<ExpandMoreRoundedIcon />}>
                  <Typography variant="subtitle2">
                    高级参数（可选 · {advancedOpts.length} 项）
                  </Typography>
                </AccordionSummary>
                <AccordionDetails>
                  <Stack spacing={2}>
                    <TextField
                      fullWidth
                      size="small"
                      placeholder="搜索高级参数名称或说明..."
                      value={advQuery}
                      onChange={(e) => setAdvQuery(e.target.value)}
                    />
                    <Stack spacing={1.75} sx={{ maxHeight: 280, overflowY: 'auto', pr: 0.5, pt: 0.5 }}>
                      {filteredAdvancedOpts.map(renderOption)}
                    </Stack>
                  </Stack>
                </AccordionDetails>
              </Accordion>
            )}
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={handleTestDraft} variant="outlined" startIcon={<PlayArrowRoundedIcon />}>
            测试连接
          </Button>
          <Box sx={{ flexGrow: 1 }} />
          <Button onClick={() => setDialogOpen(false)}>取消</Button>
          <Button variant="contained" disabled={saving || !name} onClick={handleSave}>
            保存
          </Button>
        </DialogActions>
      </Dialog>

      {/* OAuth2 Helper Dialog */}
      <Dialog open={oauthOpen} onClose={() => setOauthOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>OAuth2 授权助手</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2}>
            <Typography variant="body2">{oauthHint}</Typography>
            <Button variant="contained" color="secondary" component={Link} href={oauthAuthURL} target="_blank" rel="noreferrer">
              1. 在新窗口打开授权页面
            </Button>
            <TextField
              fullWidth
              size="small"
              label="2. 粘贴跳转后的完整 URL 或 code 值"
              value={oauthCodeOrURL}
              onChange={(e) => setOauthCodeOrURL(e.target.value)}
              placeholder="http://127.0.0.1:8787/callback?state=...&code=..."
              multiline
              minRows={2}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={() => setOauthOpen(false)}>取消</Button>
          <Button variant="contained" disabled={oauthBusy || !oauthCodeOrURL} onClick={handleExchangeOAuth}>
            换取 Token
          </Button>
        </DialogActions>
      </Dialog>

      {/* Import rclone.conf Dialog */}
      <Dialog open={importOpen} onClose={() => setImportOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>导入 rclone.conf 配置</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2}>
            <Typography variant="body2" color="text.secondary">
              粘贴标准 <code>rclone.conf</code> 内容，自动解析全部配置段并解密混淆密码。
            </Typography>
            <TextField
              fullWidth
              multiline
              minRows={9}
              value={rcloneText}
              onChange={(e) => setRcloneText(e.target.value)}
              placeholder={`[gdrive]\ntype = drive\nclient_id = ...\nclient_secret = ...\ntoken = {...}`}
              InputProps={{ sx: { fontFamily: "'JetBrains Mono', monospace", fontSize: 13 } }}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={() => setImportOpen(false)}>取消</Button>
          <Button variant="contained" disabled={!rcloneText.trim()} onClick={handleImportRclone}>
            开始导入
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
