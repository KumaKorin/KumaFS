import { useEffect, useMemo, useState } from 'react';
import {
  Autocomplete,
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
  Drawer,
  Fab,
  FormControlLabel,
  FormGroup,
  IconButton,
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
import VisibilityRoundedIcon from '@mui/icons-material/VisibilityRounded';
import VisibilityOffRoundedIcon from '@mui/icons-material/VisibilityOffRounded';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';
import AutorenewRoundedIcon from '@mui/icons-material/AutorenewRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import { api, BucketRule, Credential, Mount, SettingsData } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

export default function Credentials({ notify }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [creds, setCreds] = useState<Credential[]>([]);
  const [mounts, setMounts] = useState<Mount[]>([]);
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});

  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<Credential | null>(null);
  const [name, setName] = useState('');
  const [accessKey, setAccessKey] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [protocols, setProtocols] = useState<string[]>(['s3', 'webdav', 'sftp']);
  const [permissions, setPermissions] = useState<BucketRule[]>([{ bucket: '*', access: 'readwrite' }]);
  const [sshKeys, setSshKeys] = useState('');
  const [enabled, setEnabled] = useState(true);

  const [snippetCred, setSnippetCred] = useState<Credential | null>(null);

  const load = async () => {
    try {
      const [cs, ms, st] = await Promise.all([api.credentials(), api.mounts(), api.settings()]);
      setCreds(cs);
      setMounts(ms);
      setSettings(st);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load().catch((e) => notify(e.message, 'error'));
  }, []);

  const bucketOptions = useMemo(() => ['*', ...mounts.map((m) => m.bucket)], [mounts]);

  const openCreate = async () => {
    const keys = await api.generateKeys();
    setEditing(null);
    setName('');
    setAccessKey(keys.access_key);
    setSecretKey(keys.secret_key);
    setProtocols(['s3', 'webdav', 'sftp']);
    setPermissions([{ bucket: '*', access: 'readwrite' }]);
    setSshKeys('');
    setEnabled(true);
    setOpen(true);
  };

  const openEdit = (c: Credential) => {
    setEditing(c);
    setName(c.name);
    setAccessKey(c.access_key);
    setSecretKey(c.secret_key);
    setProtocols([...(c.protocols || [])]);
    setPermissions((c.permissions || []).map((p) => ({ ...p })));
    setSshKeys(c.ssh_public_keys || '');
    setEnabled(c.enabled);
    setOpen(true);
  };

  const handleSave = async () => {
    try {
      const payload = {
        name: name || accessKey,
        access_key: accessKey,
        secret_key: secretKey,
        protocols,
        permissions: permissions.filter((p) => p.bucket.trim() !== ''),
        ssh_public_keys: sshKeys,
        enabled,
      };
      if (editing) {
        await api.updateCredential(editing.id, payload);
        notify(`已更新凭证 ${payload.name}`, 'success');
      } else {
        await api.createCredential(payload);
        notify(`已创建凭证 ${payload.name}`, 'success');
      }
      setOpen(false);
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const handleDelete = async (c: Credential) => {
    if (!window.confirm(`确定删除凭证「${c.name}」吗？`)) return;
    try {
      await api.deleteCredential(c.id);
      notify(`已删除凭证 ${c.name}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const copyText = (text: string) => {
    navigator.clipboard.writeText(text).then(() => notify('已复制到剪贴板', 'success'));
  };

  const toggleProto = (proto: string) => {
    setProtocols((prev) =>
      prev.includes(proto) ? prev.filter((p) => p !== proto) : [...prev, proto]
    );
  };

  const extractPort = (addr: string | undefined, fallback: string) => {
    if (!addr) return fallback;
    const idx = addr.lastIndexOf(':');
    return idx >= 0 && idx < addr.length - 1 ? addr.slice(idx + 1) : fallback;
  };
  const sampleBucket = mounts[0]?.bucket || 'default';
  const baseDomain = settings?.s3_base_domains[0] || 's3.localhost';
  const s3Port = `:${extractPort(settings?.s3_listen, '9000')}`;
  const davPort = `:${extractPort(settings?.webdav_listen, '9001')}`;
  const sftpPort = extractPort(settings?.sftp_listen, '2022');

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">访问凭证</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            统一签发跨协议多租户密钥：S3 (AK/SK)、WebDAV (BasicAuth)、SFTP (密码 / SSH 公钥)
          </Typography>
        </Box>
        <Fab variant="extended" size="medium" color="primary" onClick={openCreate}>
          <AddRoundedIcon sx={{ mr: 0.5 }} /> 签发凭证
        </Fab>
      </Stack>

      {loading ? (
        <Stack spacing={2}>
          <Skeleton variant="rounded" height={156} sx={{ borderRadius: '20px' }} />
        </Stack>
      ) : (
        <Stack spacing={2}>
          {creds.map((c) => {
            const show = Boolean(revealed[c.id]);
            return (
              <Card key={c.id} className="md3-card-hover">
                <CardContent sx={{ p: 3 }}>
                  <Stack direction={{ xs: 'column', md: 'row' }} justifyContent="space-between" spacing={2}>
                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" mb={1}>
                        <Typography variant="h6">{c.name}</Typography>
                        <Chip
                          size="small"
                          label={c.enabled ? '启用' : '停用'}
                          sx={{
                            bgcolor: c.enabled ? md3.successContainer : md3.surfaceContainerHighest,
                            color: c.enabled ? md3.onSuccessContainer : md3.onSurfaceVariant,
                          }}
                        />
                        {c.protocols.map((p) => (
                          <Chip key={p} size="small" label={p.toUpperCase()} sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }} />
                        ))}
                      </Stack>

                      <Stack spacing={0.5} sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}>
                        <Box>
                          <strong>AK / 用户名：</strong>
                          {c.access_key}
                          <IconButton size="small" onClick={() => copyText(c.access_key)}>
                            <ContentCopyRoundedIcon sx={{ fontSize: 14 }} />
                          </IconButton>
                        </Box>
                        <Box>
                          <strong>SK / 密码：</strong>
                          {show ? c.secret_key : '••••••••••••••••••••••••••••'}
                          <IconButton size="small" onClick={() => setRevealed((p) => ({ ...p, [c.id]: !show }))}>
                            {show ? <VisibilityOffRoundedIcon sx={{ fontSize: 16 }} /> : <VisibilityRoundedIcon sx={{ fontSize: 16 }} />}
                          </IconButton>
                          <IconButton size="small" onClick={() => copyText(c.secret_key)}>
                            <ContentCopyRoundedIcon sx={{ fontSize: 14 }} />
                          </IconButton>
                        </Box>
                      </Stack>

                      <Stack direction="row" spacing={1} flexWrap="wrap" sx={{ mt: 1.5 }}>
                        {c.permissions.map((rule, idx) => (
                          <Chip
                            key={idx}
                            size="small"
                            variant="outlined"
                            label={`${rule.bucket === '*' ? '全部 Bucket (*)' : rule.bucket}${rule.prefix ? '/' + rule.prefix : ''} · ${rule.access === 'readwrite' ? '读写' : '只读'}`}
                          />
                        ))}
                      </Stack>
                    </Box>

                    <Stack direction="row" spacing={1} alignItems="center" sx={{ flexShrink: 0 }}>
                      <Button variant="contained" color="secondary" size="small" startIcon={<CodeRoundedIcon />} onClick={() => setSnippetCred(c)}>
                        接入配置
                      </Button>
                      <Tooltip title="编辑">
                        <IconButton size="small" onClick={() => openEdit(c)}>
                          <EditRoundedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      <Tooltip title="删除">
                        <IconButton size="small" color="error" onClick={() => handleDelete(c)}>
                          <DeleteRoundedIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </Stack>
                  </Stack>
                </CardContent>
              </Card>
            );
          })}
        </Stack>
      )}

      {/* Credential Editor Dialog */}
      <Dialog open={open} onClose={() => setOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>{editing ? `编辑凭证 · ${editing.name}` : '签发多协议凭证'}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.5} sx={{ mt: 0.5 }}>
            <Stack direction="row" spacing={2} alignItems="center">
              <TextField
                sx={{ flex: 1, minWidth: 0 }}
                size="small"
                label="凭证名称"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如 Cloudreve 生产环境"
              />
              <FormControlLabel
                sx={{ mr: 0, flexShrink: 0 }}
                control={<Switch checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />}
                label="启用"
              />
            </Stack>

            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} alignItems={{ sm: 'center' }}>
              <TextField sx={{ flex: 1, minWidth: 0 }} size="small" label="AccessKey / 用户名" value={accessKey} onChange={(e) => setAccessKey(e.target.value)} />
              <TextField sx={{ flex: 1, minWidth: 0 }} size="small" label="SecretKey / 密码" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />
              <Button
                variant="outlined"
                startIcon={<AutorenewRoundedIcon />}
                onClick={async () => {
                  const k = await api.generateKeys();
                  setAccessKey(k.access_key);
                  setSecretKey(k.secret_key);
                }}
              >
                随机生成
              </Button>
            </Stack>

            <Box>
              <Typography variant="subtitle2" mb={0.5}>允许协议</Typography>
              <FormGroup row>
                {['s3', 'webdav', 'sftp'].map((p) => (
                  <FormControlLabel
                    key={p}
                    control={<Checkbox checked={protocols.includes(p)} onChange={() => toggleProto(p)} />}
                    label={p.toUpperCase()}
                  />
                ))}
              </FormGroup>
            </Box>

            <Box>
              <Stack direction="row" justifyContent="space-between" alignItems="center" mb={1.25}>
                <Typography variant="subtitle2">Bucket 权限规则 (RBAC)</Typography>
                <Button size="small" onClick={() => setPermissions((prev) => [...prev, { bucket: '*', access: 'read' }])}>
                  + 添加规则
                </Button>
              </Stack>
              <Stack spacing={1.5}>
                {permissions.map((rule, idx) => (
                  <Box
                    key={idx}
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: { xs: '1fr', sm: '1.3fr 1fr 140px auto' },
                      gap: 1.5,
                      alignItems: 'center',
                    }}
                  >
                    <Autocomplete
                      freeSolo
                      forcePopupIcon
                      size="small"
                      options={bucketOptions}
                      value={rule.bucket}
                      getOptionLabel={(opt) => (opt === '*' ? '全部 Bucket (*)' : opt)}
                      onChange={(_, val) =>
                        setPermissions((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, bucket: val || '*' } : r))
                        )
                      }
                      onInputChange={(_, input, reason) => {
                        if (reason === 'input') {
                          const normalized = input === '全部 Bucket (*)' ? '*' : input;
                          setPermissions((prev) =>
                            prev.map((r, i) => (i === idx ? { ...r, bucket: normalized } : r))
                          );
                        }
                      }}
                      renderInput={(params) => <TextField {...params} label="Bucket" />}
                    />
                    <TextField
                      size="small"
                      label="前缀限制（可选）"
                      value={rule.prefix || ''}
                      onChange={(e) =>
                        setPermissions((prev) => prev.map((r, i) => (i === idx ? { ...r, prefix: e.target.value } : r)))
                      }
                    />
                    <TextField
                      size="small"
                      select
                      label="权限"
                      value={rule.access}
                      onChange={(e) =>
                        setPermissions((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, access: e.target.value as 'read' | 'readwrite' } : r))
                        )
                      }
                    >
                      <MenuItem value="readwrite">读写 (RW)</MenuItem>
                      <MenuItem value="read">只读 (R)</MenuItem>
                    </TextField>
                    <IconButton
                      size="small"
                      color="error"
                      onClick={() => setPermissions((prev) => prev.filter((_, i) => i !== idx))}
                    >
                      <DeleteRoundedIcon fontSize="small" />
                    </IconButton>
                  </Box>
                ))}
              </Stack>
            </Box>

            <TextField
              fullWidth
              size="small"
              multiline
              minRows={3}
              label="SFTP SSH 公钥 (OpenSSH authorized_keys 格式，可选)"
              value={sshKeys}
              onChange={(e) => setSshKeys(e.target.value)}
              placeholder="ssh-ed25519 AAAA... user@host"
              InputProps={{ sx: { fontFamily: "'JetBrains Mono', monospace", fontSize: 12.5 } }}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={() => setOpen(false)}>取消</Button>
          <Button variant="contained" onClick={handleSave}>保存凭证</Button>
        </DialogActions>
      </Dialog>

      {/* Client Snippets Drawer */}
      <Drawer anchor="right" open={Boolean(snippetCred)} onClose={() => setSnippetCred(null)} PaperProps={{ sx: { width: { xs: '100%', sm: 480 }, p: 3 } }}>
        {snippetCred && (
          <Stack spacing={2.5}>
            <Typography variant="h6">一键接入配置 · {snippetCred.name}</Typography>
            {[
              {
                title: 'Cloudreve v4 · 虚拟域名风格 (无需强制 Path-Style)',
                code: `Bucket 名称: ${sampleBucket}\nEndpoint:    https://${baseDomain}\nRegion:      ${settings?.s3_region || 'us-east-1'}\nAccessKey:   ${snippetCred.access_key}\nSecretKey:   ${snippetCred.secret_key}\n强制路径风格: 关闭`,
              },
              {
                title: 'AWS CLI (Path-Style / 局域网直连)',
                code: `aws --endpoint-url http://127.0.0.1${s3Port} s3 ls s3://${sampleBucket}/\n# AWS_ACCESS_KEY_ID=${snippetCred.access_key}\n# AWS_SECRET_ACCESS_KEY=${snippetCred.secret_key}`,
              },
              {
                title: 'rclone 挂载配置片段',
                code: `[kumafs]\ntype = s3\nprovider = Other\naccess_key_id = ${snippetCred.access_key}\nsecret_access_key = ${snippetCred.secret_key}\nendpoint = https://${baseDomain}\nregion = ${settings?.s3_region || 'us-east-1'}`,
              },
              {
                title: 'WebDAV 客户端',
                code: `地址:   http://your-host${davPort}/${sampleBucket}/\n用户名: ${snippetCred.access_key}\n密码:   ${snippetCred.secret_key}`,
              },
              {
                title: 'SFTP / SSH 命令行',
                code: `sftp -P ${sftpPort} ${snippetCred.access_key}@your-host\n# 密码: ${snippetCred.secret_key}（或在凭证中配置 SSH 公钥）`,
              },
            ].map((item) => (
              <Card key={item.title} sx={{ bgcolor: md3.surfaceContainerLow }}>
                <CardContent sx={{ p: 2 }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center" mb={1}>
                    <Typography variant="subtitle2">{item.title}</Typography>
                    <IconButton size="small" onClick={() => copyText(item.code)}>
                      <ContentCopyRoundedIcon fontSize="small" />
                    </IconButton>
                  </Stack>
                  <Box
                    component="pre"
                    sx={{
                      m: 0,
                      p: 1.5,
                      borderRadius: 2.5,
                      bgcolor: md3.surface,
                      border: `1px solid ${alpha(md3.outlineVariant, 0.5)}`,
                      fontSize: 12,
                      overflowX: 'auto',
                    }}
                  >
                    {item.code}
                  </Box>
                </CardContent>
              </Card>
            ))}
          </Stack>
        )}
      </Drawer>
    </Stack>
  );
}
