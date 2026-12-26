import { useEffect, useState } from 'react';
import {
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
  MenuItem,
  Skeleton,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
  useTheme,
} from '@mui/material';
import AddRoundedIcon from '@mui/icons-material/AddRounded';
import EditRoundedIcon from '@mui/icons-material/EditRounded';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import SecurityRoundedIcon from '@mui/icons-material/SecurityRounded';
import { api, Channel, CLOUDREVE_CORS_PRESET, Mount } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

export default function Mounts({ notify }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [mounts, setMounts] = useState<Mount[]>([]);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [baseDomain, setBaseDomain] = useState('s3.localhost');

  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<Mount | null>(null);
  const [bucket, setBucket] = useState('');
  const [channelId, setChannelId] = useState('');
  const [subPath, setSubPath] = useState('');
  const [readOnly, setReadOnly] = useState(false);
  const [autoCreate, setAutoCreate] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [description, setDescription] = useState('');

  const [corsMount, setCorsMount] = useState<Mount | null>(null);
  const [corsXML, setCorsXML] = useState('');

  const load = async () => {
    try {
      const [ms, chs, st] = await Promise.all([api.mounts(), api.channels(), api.settings()]);
      setMounts(ms);
      setChannels(chs);
      if (st.s3_base_domains?.length) setBaseDomain(st.s3_base_domains[0]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load().catch((e) => notify(e.message, 'error'));
  }, []);

  const openCreate = () => {
    setEditing(null);
    setBucket('');
    setChannelId(channels[0]?.id || '');
    setSubPath('');
    setReadOnly(false);
    setAutoCreate(true);
    setEnabled(true);
    setDescription('');
    setOpen(true);
  };

  const openEdit = (m: Mount) => {
    setEditing(m);
    setBucket(m.bucket);
    setChannelId(m.channel_id);
    setSubPath(m.sub_path);
    setReadOnly(m.read_only);
    setAutoCreate(m.auto_create);
    setEnabled(m.enabled);
    setDescription(m.description);
    setOpen(true);
  };

  const handleSave = async () => {
    try {
      const payload = {
        bucket: bucket.trim().toLowerCase(),
        channel_id: channelId,
        sub_path: subPath,
        read_only: readOnly,
        auto_create: autoCreate,
        enabled,
        description,
      };
      if (editing) {
        await api.updateMount(editing.id, payload);
        notify(`已更新挂载 ${payload.bucket}`, 'success');
      } else {
        await api.createMount(payload);
        notify(`已创建挂载 ${payload.bucket}`, 'success');
      }
      setOpen(false);
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const handleDelete = async (m: Mount) => {
    if (!window.confirm(`确定移除虚拟挂载「${m.bucket}」吗？（不会删除底层后端文件）`)) return;
    try {
      await api.deleteMount(m.id);
      notify(`已移除挂载 ${m.bucket}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const openCORS = async (m: Mount) => {
    try {
      const res = await api.getMountCORS(m.id);
      setCorsMount(m);
      setCorsXML(res.cors_xml || '');
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const saveCORS = async () => {
    if (!corsMount) return;
    try {
      await api.putMountCORS(corsMount.id, corsXML);
      notify(`已保存 ${corsMount.bucket} 的 CORS 规则`, 'success');
      setCorsMount(null);
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">虚拟挂载</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            将存储通道或子目录映射为统一 Bucket，同时暴露给 S3、WebDAV 与 SFTP
          </Typography>
        </Box>
        <Fab variant="extended" size="medium" color="primary" disabled={channels.length === 0} onClick={openCreate}>
          <AddRoundedIcon sx={{ mr: 0.5 }} /> 新建挂载
        </Fab>
      </Stack>

      {loading ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)', xl: 'repeat(3, 1fr)' }, gap: 2.5 }}>
          {[0, 1].map((i) => (
            <Skeleton key={i} variant="rounded" height={200} sx={{ borderRadius: '20px' }} />
          ))}
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)', xl: 'repeat(3, 1fr)' }, gap: 2.5 }}>
          {mounts.map((m) => {
            const ch = channels.find((c) => c.id === m.channel_id);
            return (
              <Card key={m.id} className="md3-card-hover">
                <CardContent sx={{ p: 3 }}>
                  <Stack direction="row" justifyContent="space-between" alignItems="center" mb={1.5}>
                    <Typography variant="h6" sx={{ fontFamily: "'JetBrains Mono', monospace" }} noWrap>
                      {m.bucket}
                    </Typography>
                    <Stack direction="row" spacing={0.75} sx={{ flexShrink: 0 }}>
                      {m.read_only && (
                        <Chip size="small" label="只读" sx={{ bgcolor: md3.tertiaryContainer, color: md3.onTertiaryContainer }} />
                      )}
                      <Chip
                        size="small"
                        label={m.enabled ? '已挂载' : '已停用'}
                        sx={{
                          bgcolor: m.enabled ? md3.successContainer : md3.surfaceContainerHighest,
                          color: m.enabled ? md3.onSuccessContainer : md3.onSurfaceVariant,
                        }}
                      />
                    </Stack>
                  </Stack>

                  <Typography variant="body2" color="text.secondary">
                    后端通道：<strong>{ch?.name || m.channel_id}</strong> ({ch?.provider || 'unknown'})
                  </Typography>
                  <Typography variant="body2" color="text.secondary" sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12.5, mt: 0.5 }}>
                    子路径：/{m.sub_path || ''}
                  </Typography>
                  <Box
                    sx={{
                      mt: 1.5,
                      px: 1.5,
                      py: 1,
                      borderRadius: 2.5,
                      bgcolor: md3.surfaceContainer,
                      fontFamily: "'JetBrains Mono', monospace",
                      fontSize: 12,
                      color: md3.onSurfaceVariant,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    https://{m.bucket}.{baseDomain}
                  </Box>
                  {m.description && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                      {m.description}
                    </Typography>
                  )}

                  <Stack direction="row" justifyContent="flex-end" spacing={0.5} sx={{ mt: 2 }}>
                    <Tooltip title="CORS 跨域策略">
                      <IconButton size="small" onClick={() => openCORS(m)}>
                        <SecurityRoundedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title="编辑">
                      <IconButton size="small" onClick={() => openEdit(m)}>
                        <EditRoundedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title="删除">
                      <IconButton size="small" color="error" onClick={() => handleDelete(m)}>
                        <DeleteRoundedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  </Stack>
                </CardContent>
              </Card>
            );
          })}
        </Box>
      )}

      {/* Mount Dialog */}
      <Dialog open={open} onClose={() => setOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>{editing ? `编辑挂载 · ${editing.bucket}` : '新建虚拟挂载'}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.5} sx={{ mt: 0.5 }}>
            <TextField
              fullWidth
              size="small"
              label="虚拟 Bucket 名称"
              value={bucket}
              onChange={(e) => setBucket(e.target.value)}
              placeholder="例如 anime-archive"
              helperText="3-63 位小写字母、数字、连字符，兼容 S3 虚拟主机子域名"
            />
            <TextField
              fullWidth
              size="small"
              select
              label="绑定存储通道"
              value={channelId}
              onChange={(e) => setChannelId(e.target.value)}
            >
              {channels.map((ch) => (
                <MenuItem key={ch.id} value={ch.id}>
                  {ch.name} ({ch.provider})
                </MenuItem>
              ))}
            </TextField>
            <TextField
              fullWidth
              size="small"
              label="通道内子路径（可选）"
              value={subPath}
              onChange={(e) => setSubPath(e.target.value)}
              placeholder="例如 media/anime"
            />
            <TextField
              fullWidth
              size="small"
              label="备注说明"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
            <Stack direction="row" spacing={2} flexWrap="wrap">
              <FormControlLabel control={<Switch checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />} label="启用挂载" />
              <FormControlLabel control={<Switch checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />} label="全局只读" />
              <FormControlLabel control={<Switch checked={autoCreate} onChange={(e) => setAutoCreate(e.target.checked)} />} label="自动建目录" />
            </Stack>
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={() => setOpen(false)}>取消</Button>
          <Button variant="contained" disabled={!bucket.trim() || !channelId} onClick={handleSave}>
            保存
          </Button>
        </DialogActions>
      </Dialog>

      {/* CORS Dialog */}
      <Dialog open={Boolean(corsMount)} onClose={() => setCorsMount(null)} maxWidth="sm" fullWidth>
        <DialogTitle>CORS 策略 · {corsMount?.bucket}</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2}>
            <Button variant="contained" color="secondary" size="small" sx={{ alignSelf: 'flex-start' }} onClick={() => setCorsXML(CLOUDREVE_CORS_PRESET)}>
              一键填充 Cloudreve v4 推荐 CORS 规则
            </Button>
            <TextField
              fullWidth
              multiline
              minRows={10}
              value={corsXML}
              onChange={(e) => setCorsXML(e.target.value)}
              InputProps={{ sx: { fontFamily: "'JetBrains Mono', monospace", fontSize: 12.5 } }}
            />
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={() => setCorsMount(null)}>取消</Button>
          <Button variant="contained" onClick={saveCORS}>
            保存 CORS
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
