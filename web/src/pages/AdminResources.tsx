import { useEffect, useMemo, useState } from 'react';
import {
  Box,
  Card,
  CardContent,
  Chip,
  IconButton,
  MenuItem,
  Skeleton,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tabs,
  TextField,
  Tooltip,
  Typography,
  useTheme,
} from '@mui/material';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { AdminResources as AdminResourcesData, api } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

export default function AdminResources({ notify }: Props) {
  const theme = useTheme();
  const md3 = theme.palette.md3;

  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<AdminResourcesData>({ channels: [], mounts: [], credentials: [] });
  const [tab, setTab] = useState(0);
  const [ownerFilter, setOwnerFilter] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.adminResources();
      setData({
        channels: res.channels || [],
        mounts: res.mounts || [],
        credentials: res.credentials || [],
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load().catch((e) => notify(e.message, 'error'));
  }, []);

  const owners = useMemo(() => {
    const map = new Map<string, string>();
    [...data.channels, ...data.mounts, ...data.credentials].forEach((item) => {
      if (item.owner_username) {
        map.set(item.owner_username, item.owner_display_name || item.owner_username);
      }
    });
    return Array.from(map.entries());
  }, [data]);

  const channels = useMemo(
    () => (ownerFilter ? data.channels.filter((c) => c.owner_username === ownerFilter) : data.channels),
    [data.channels, ownerFilter]
  );
  const mounts = useMemo(
    () => (ownerFilter ? data.mounts.filter((m) => m.owner_username === ownerFilter) : data.mounts),
    [data.mounts, ownerFilter]
  );
  const credentials = useMemo(
    () => (ownerFilter ? data.credentials.filter((c) => c.owner_username === ownerFilter) : data.credentials),
    [data.credentials, ownerFilter]
  );

  const deleteChannel = async (id: string, name: string) => {
    if (!window.confirm(`确定删除存储通道「${name}」吗？`)) return;
    try {
      await api.adminDeleteChannel(id);
      notify(`已删除通道 ${name}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const deleteMount = async (id: string, bucket: string) => {
    if (!window.confirm(`确定移除虚拟挂载「${bucket}」吗？（不会删除底层文件）`)) return;
    try {
      await api.adminDeleteMount(id);
      notify(`已移除挂载 ${bucket}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const deleteCredential = async (id: string, name: string) => {
    if (!window.confirm(`确定吊销并删除凭证「${name}」吗？`)) return;
    try {
      await api.adminDeleteCredential(id);
      notify(`已删除凭证 ${name}`, 'success');
      await load();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">全站资源</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            跨账号审计与治理全部存储通道、虚拟挂载与访问凭证（不回显密钥明文）
          </Typography>
        </Box>
        <Stack direction="row" spacing={1.25} alignItems="center">
          <TextField
            size="small"
            select
            SelectProps={{
              displayEmpty: true,
              renderValue: (v) => (v === '' ? '全部账号' : `@${String(v)}`),
            }}
            sx={{ minWidth: 160 }}
            value={ownerFilter}
            onChange={(e) => setOwnerFilter(e.target.value)}
          >
            <MenuItem value="">全部账号</MenuItem>
            {owners.map(([un, dn]) => (
              <MenuItem key={un} value={un}>
                {dn !== un ? `${dn} (@${un})` : `@${un}`}
              </MenuItem>
            ))}
          </TextField>
          <Tooltip title="刷新">
            <IconButton onClick={() => load()}>
              <RefreshRoundedIcon />
            </IconButton>
          </Tooltip>
        </Stack>
      </Stack>

      <Card className="md3-card-hover">
        <Box sx={{ px: 2.5, pt: 1.5, borderBottom: `1px solid ${theme.palette.divider}` }}>
          <Tabs
            value={tab}
            onChange={(_, v) => setTab(v)}
            sx={{
              '& .MuiTab-root': { fontWeight: 600, minHeight: 46, textTransform: 'none' },
            }}
          >
            <Tab label={`存储通道 (${channels.length})`} />
            <Tab label={`虚拟挂载 (${mounts.length})`} />
            <Tab label={`访问凭证 (${credentials.length})`} />
          </Tabs>
        </Box>

        <CardContent sx={{ p: 3 }}>
          {loading ? (
            <Stack spacing={1.25}>
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} variant="rounded" height={44} />
              ))}
            </Stack>
          ) : tab === 0 ? (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>通道名称</TableCell>
                    <TableCell>所属账号</TableCell>
                    <TableCell>驱动类型</TableCell>
                    <TableCell>根路径</TableCell>
                    <TableCell>状态</TableCell>
                    <TableCell align="right">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {channels.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                        暂无存储通道
                      </TableCell>
                    </TableRow>
                  ) : (
                    channels.map((ch) => (
                      <TableRow key={ch.id} hover>
                        <TableCell sx={{ fontWeight: 600 }}>{ch.name}</TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={`@${ch.owner_username}`}
                            sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                          />
                        </TableCell>
                        <TableCell>{ch.provider}</TableCell>
                        <TableCell sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ch.root_path || '/'}>
                          {ch.root_path || '/'}
                        </TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={ch.status === 'healthy' ? '健康' : ch.status === 'error' ? '异常' : '未测试'}
                            sx={{
                              bgcolor:
                                ch.status === 'healthy'
                                  ? md3.successContainer
                                  : ch.status === 'error'
                                  ? md3.errorContainer
                                  : md3.surfaceContainerHighest,
                              color:
                                ch.status === 'healthy'
                                  ? md3.onSuccessContainer
                                  : ch.status === 'error'
                                  ? md3.onErrorContainer
                                  : md3.onSurfaceVariant,
                            }}
                          />
                        </TableCell>
                        <TableCell align="right">
                          <Tooltip title="删除通道">
                            <IconButton size="small" color="error" onClick={() => deleteChannel(ch.id, ch.name)}>
                              <DeleteRoundedIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          ) : tab === 1 ? (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Bucket</TableCell>
                    <TableCell>所属账号</TableCell>
                    <TableCell>绑定通道</TableCell>
                    <TableCell>子路径</TableCell>
                    <TableCell>状态</TableCell>
                    <TableCell align="right">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {mounts.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                        暂无虚拟挂载
                      </TableCell>
                    </TableRow>
                  ) : (
                    mounts.map((m) => (
                      <TableRow key={m.id} hover>
                        <TableCell sx={{ fontFamily: "'JetBrains Mono', monospace", fontWeight: 600 }}>
                          {m.bucket}
                        </TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={`@${m.owner_username}`}
                            sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                          />
                        </TableCell>
                        <TableCell>{m.channel_name || m.channel_id}</TableCell>
                        <TableCell sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}>
                          /{m.sub_path || ''}
                        </TableCell>
                        <TableCell>
                          <Stack direction="row" spacing={0.5}>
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
                        </TableCell>
                        <TableCell align="right">
                          <Tooltip title="移除挂载">
                            <IconButton size="small" color="error" onClick={() => deleteMount(m.id, m.bucket)}>
                              <DeleteRoundedIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          ) : (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>凭证名称</TableCell>
                    <TableCell>所属账号</TableCell>
                    <TableCell>AccessKey</TableCell>
                    <TableCell>协议</TableCell>
                    <TableCell>状态</TableCell>
                    <TableCell align="right">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {credentials.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                        暂无访问凭证
                      </TableCell>
                    </TableRow>
                  ) : (
                    credentials.map((c) => (
                      <TableRow key={c.id} hover>
                        <TableCell sx={{ fontWeight: 600 }}>{c.name}</TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={`@${c.owner_username}`}
                            sx={{ bgcolor: md3.primaryContainer, color: md3.onPrimaryContainer }}
                          />
                        </TableCell>
                        <TableCell sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}>
                          {c.access_key}
                        </TableCell>
                        <TableCell>
                          <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                            {c.protocols.map((p) => (
                              <Chip
                                key={p}
                                size="small"
                                label={p.toUpperCase()}
                                sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }}
                              />
                            ))}
                          </Stack>
                        </TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={c.enabled ? '启用' : '停用'}
                            sx={{
                              bgcolor: c.enabled ? md3.successContainer : md3.surfaceContainerHighest,
                              color: c.enabled ? md3.onSuccessContainer : md3.onSurfaceVariant,
                            }}
                          />
                        </TableCell>
                        <TableCell align="right">
                          <Tooltip title="删除凭证">
                            <IconButton size="small" color="error" onClick={() => deleteCredential(c.id, c.name)}>
                              <DeleteRoundedIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>
    </Stack>
  );
}
