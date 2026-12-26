import { useEffect, useState } from 'react';
import {
  Box,
  Card,
  CardContent,
  Chip,
  LinearProgress,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
  useTheme,
} from '@mui/material';
import GroupRoundedIcon from '@mui/icons-material/GroupRounded';
import StorageRoundedIcon from '@mui/icons-material/StorageRounded';
import FolderSpecialRoundedIcon from '@mui/icons-material/FolderSpecialRounded';
import SwapVertRoundedIcon from '@mui/icons-material/SwapVertRounded';
import CloudQueueRoundedIcon from '@mui/icons-material/CloudQueueRounded';
import LanguageRoundedIcon from '@mui/icons-material/LanguageRounded';
import TerminalRoundedIcon from '@mui/icons-material/TerminalRounded';
import { AdminOverview as AdminOverviewData, api, formatBytes } from '../api';

export default function AdminOverview() {
  const theme = useTheme();
  const isDark = theme.palette.mode === 'dark';
  const md3 = theme.palette.md3;
  const [data, setData] = useState<AdminOverviewData | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const res = await api.adminOverview();
        if (active) setData(res);
      } catch {
        // ignore transient poll errors
      }
    };
    load();
    const timer = setInterval(load, 4000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  if (!data) {
    return (
      <Stack spacing={3}>
        <Box>
          <Skeleton variant="text" width={220} height={42} />
          <Skeleton variant="text" width={280} height={22} />
        </Box>
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', lg: 'repeat(4, 1fr)' }, gap: 2.5 }}>
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} variant="rounded" height={128} sx={{ borderRadius: '20px' }} />
          ))}
        </Box>
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: 'repeat(3, 1fr)' }, gap: 2.5 }}>
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} variant="rounded" height={148} sx={{ borderRadius: '20px' }} />
          ))}
        </Box>
      </Stack>
    );
  }

  const quotaPct = data.quota.hard_limit_bytes > 0
    ? Math.min(100, (data.quota.used_bytes / data.quota.hard_limit_bytes) * 100)
    : 0;

  const kpis = [
    {
      label: '账号总数',
      value: `${data.counts.enabled_users}/${data.counts.users}`,
      sub: `活跃 / 总数 · 管理员 ${data.counts.admins}`,
      icon: <GroupRoundedIcon />,
      bg: md3.primaryContainer,
      fg: md3.onPrimaryContainer,
      radius: '18px',
    },
    {
      label: '全站存储通道',
      value: `${data.counts.healthy_channels}/${data.counts.channels}`,
      sub: '健康 / 总数',
      icon: <StorageRoundedIcon />,
      bg: md3.secondaryContainer,
      fg: md3.onSecondaryContainer,
      radius: '50%',
    },
    {
      label: '全站虚拟挂载',
      value: `${data.counts.mounts}`,
      sub: `全站访问凭证 ${data.counts.credentials}`,
      icon: <FolderSpecialRoundedIcon />,
      bg: md3.tertiaryContainer,
      fg: md3.onTertiaryContainer,
      radius: '16px 24px 16px 24px',
    },
    {
      label: '全站累计流量',
      value: formatBytes(data.metrics.total_bytes_in + data.metrics.total_bytes_out),
      sub: `↑ ${formatBytes(data.metrics.total_bytes_in)} · ↓ ${formatBytes(data.metrics.total_bytes_out)}`,
      icon: <SwapVertRoundedIcon />,
      bg: md3.primaryContainer,
      fg: md3.onPrimaryContainer,
      radius: '14px',
    },
  ];

  const protocols = [
    {
      name: 'S3 双风格网关',
      addr: data.s3_listen,
      active: Boolean(data.s3_listen),
      icon: <CloudQueueRoundedIcon />,
      desc: `Virtual-Hosted (*.${data.s3_base_domains[0] || 's3.localhost'}) + Path-Style`,
      count: data.metrics.s3_requests,
    },
    {
      name: 'WebDAV 服务',
      addr: data.webdav_listen || '已禁用',
      active: Boolean(data.webdav_listen),
      icon: <LanguageRoundedIcon />,
      desc: '多租户虚拟目录挂载 & BasicAuth RBAC',
      count: data.metrics.webdav_requests,
    },
    {
      name: 'SFTP / SSH',
      addr: data.sftp_listen || '已禁用',
      active: Boolean(data.sftp_listen),
      icon: <TerminalRoundedIcon />,
      desc: '支持密码与 Ed25519 公钥登录',
      count: data.metrics.sftp_requests,
    },
  ];

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'flex-end' }} spacing={1.5}>
        <Box>
          <Typography variant="h4">管理后台 · 全局概览</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            v{data.version} · 全站账号、资源与网关运行态势
          </Typography>
        </Box>
        <Stack direction="row" spacing={1} flexWrap="wrap">
          <Chip
            size="small"
            label={`DB: ${(data.db_driver || 'sqlite').toUpperCase()}`}
            sx={{ bgcolor: md3.secondaryContainer, color: md3.onSecondaryContainer }}
          />
          <Chip
            size="small"
            label={`分片元数据: ${(data.multipart_store || data.db_driver || 'sqlite').toUpperCase()}`}
            sx={{ bgcolor: md3.tertiaryContainer, color: md3.onTertiaryContainer }}
          />
          <Chip
            size="small"
            label={`自助注册: ${data.allow_registration ? '已开放' : '已关闭'}`}
            sx={{
              bgcolor: data.allow_registration ? md3.successContainer : md3.surfaceContainerHighest,
              color: data.allow_registration ? md3.onSuccessContainer : md3.onSurfaceVariant,
            }}
          />
        </Stack>
      </Stack>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', lg: 'repeat(4, 1fr)' },
          gap: 2.5,
        }}
      >
        {kpis.map((k, idx) => (
          <Box
            key={k.label}
            sx={{
              animation: 'm3eFadeSlide 340ms cubic-bezier(0.22, 1.28, 0.36, 1) both',
              animationDelay: `${idx * 45}ms`,
            }}
          >
            <Card className="md3-card-hover" sx={{ height: '100%' }}>
              <CardContent sx={{ p: 3 }}>
                <Stack direction="row" justifyContent="space-between" alignItems="flex-start">
                  <Box sx={{ minWidth: 0 }}>
                    <Typography variant="body2" color="text.secondary" fontWeight={600}>
                      {k.label}
                    </Typography>
                    <Typography variant="h4" sx={{ mt: 1, mb: 0.5, fontVariantNumeric: 'tabular-nums' }}>
                      {k.value}
                    </Typography>
                    <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
                      {k.sub}
                    </Typography>
                  </Box>
                  <Box
                    className="m3e-kpi-icon"
                    sx={{
                      width: 48,
                      height: 48,
                      flexShrink: 0,
                      borderRadius: k.radius,
                      bgcolor: k.bg,
                      color: k.fg,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      transition: 'transform 260ms cubic-bezier(0.34, 1.36, 0.64, 1)',
                    }}
                  >
                    {k.icon}
                  </Box>
                </Stack>
              </CardContent>
            </Card>
          </Box>
        ))}
      </Box>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', lg: 'repeat(3, 1fr)' },
          gap: 2.5,
        }}
      >
        {protocols.map((p) => (
          <Card
            key={p.name}
            className="md3-card-hover"
            sx={{
              bgcolor: p.active
                ? isDark
                  ? md3.surfaceContainer
                  : md3.surfaceContainerLow
                : isDark
                ? md3.surfaceContainerLow
                : md3.surfaceContainerLowest,
              '&:hover': {
                bgcolor: isDark ? md3.surfaceContainerHigh : md3.surfaceContainer,
              },
            }}
          >
            <CardContent sx={{ p: 3 }}>
              <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1} mb={1.5}>
                <Stack direction="row" spacing={1.25} alignItems="center" sx={{ minWidth: 0 }}>
                  <Box
                    sx={{
                      width: 42,
                      height: 42,
                      flexShrink: 0,
                      borderRadius: '14px',
                      bgcolor: p.active ? md3.secondaryContainer : md3.surfaceContainerHighest,
                      color: p.active ? md3.onSecondaryContainer : md3.onSurfaceVariant,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                    }}
                  >
                    {p.icon}
                  </Box>
                  <Typography variant="subtitle1" noWrap>
                    {p.name}
                  </Typography>
                </Stack>
                <Chip
                  size="small"
                  label={p.active ? '运行中' : '已关闭'}
                  icon={
                    p.active ? (
                      <Box
                        className="m3e-pulse-dot"
                        sx={{
                          width: 7,
                          height: 7,
                          borderRadius: '50%',
                          bgcolor: md3.onSuccessContainer,
                          ml: '8px !important',
                        }}
                      />
                    ) : undefined
                  }
                  sx={{
                    flexShrink: 0,
                    bgcolor: p.active ? md3.successContainer : md3.surfaceContainerHighest,
                    color: p.active ? md3.onSuccessContainer : md3.onSurfaceVariant,
                  }}
                />
              </Stack>
              <Typography variant="body2" sx={{ fontFamily: "'JetBrains Mono', monospace", fontWeight: 500 }}>
                监听端口：{p.addr}
              </Typography>
              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.75 }}>
                {p.desc}
              </Typography>
              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1, fontVariantNumeric: 'tabular-nums' }}>
                本次运行请求数：<strong>{p.count}</strong>
              </Typography>
            </CardContent>
          </Card>
        ))}
      </Box>

      <Card className="md3-card-hover">
        <CardContent sx={{ p: 3 }}>
          <Stack direction="row" justifyContent="space-between" alignItems="center" mb={1.5}>
            <Box>
              <Typography variant="subtitle1">临时分片缓冲池</Typography>
              <Typography variant="caption" color="text.secondary">
                大文件分片流式暂存于本地临时目录，上传完成后自动回收空间
              </Typography>
            </Box>
            <Typography variant="body2" fontWeight={600} sx={{ whiteSpace: 'nowrap', ml: 2 }}>
              {formatBytes(data.quota.used_bytes)} / {formatBytes(data.quota.hard_limit_bytes)}
            </Typography>
          </Stack>
          <LinearProgress
            variant="determinate"
            value={quotaPct}
            color={quotaPct > 85 ? 'error' : quotaPct > 65 ? 'warning' : 'primary'}
          />
          <Stack direction="row" justifyContent="space-between" sx={{ mt: 1 }}>
            <Typography variant="caption" color="text.secondary">
              软背压阈值：{formatBytes(data.quota.soft_limit_bytes)}
            </Typography>
            <Typography variant="caption" color="text.secondary">
              硬上限：{formatBytes(data.quota.hard_limit_bytes)}
            </Typography>
          </Stack>
        </CardContent>
      </Card>

      <Card className="md3-card-hover">
        <CardContent sx={{ p: 3 }}>
          <Typography variant="subtitle1" mb={2}>
            全站实时在途传输 ({data.metrics.active_transfers.length})
          </Typography>
          {data.metrics.active_transfers.length === 0 ? (
            <Typography variant="body2" color="text.secondary" sx={{ py: 1.5 }}>
              当前没有正在进行的上传或下载任务。
            </Typography>
          ) : (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>协议</TableCell>
                    <TableCell>方向</TableCell>
                    <TableCell>Bucket / 对象路径</TableCell>
                    <TableCell>凭证</TableCell>
                    <TableCell align="right">已传输</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {data.metrics.active_transfers.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell>
                        <Chip size="small" label={t.protocol.toUpperCase()} />
                      </TableCell>
                      <TableCell>{t.direction === 'upload' ? '上传 ↑' : '下载 ↓'}</TableCell>
                      <TableCell sx={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}>
                        {t.bucket}/{t.object_key}
                      </TableCell>
                      <TableCell>{t.principal}</TableCell>
                      <TableCell align="right">{formatBytes(t.bytes)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>
    </Stack>
  );
}
