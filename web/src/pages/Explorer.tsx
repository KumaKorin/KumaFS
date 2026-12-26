import { ChangeEvent, useEffect, useState } from 'react';
import {
  Box,
  Breadcrumbs,
  Button,
  Card,
  CardContent,
  IconButton,
  Link,
  MenuItem,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import FolderRoundedIcon from '@mui/icons-material/FolderRounded';
import InsertDriveFileRoundedIcon from '@mui/icons-material/InsertDriveFileRounded';
import CreateNewFolderRoundedIcon from '@mui/icons-material/CreateNewFolderRounded';
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded';
import DownloadRoundedIcon from '@mui/icons-material/DownloadRounded';
import DeleteRoundedIcon from '@mui/icons-material/DeleteRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { api, EntryMeta, formatBytes, Mount } from '../api';

interface Props {
  notify: (msg: string, severity?: 'success' | 'error' | 'info') => void;
}

export default function Explorer({ notify }: Props) {
  const [mounts, setMounts] = useState<Mount[]>([]);
  const [bucket, setBucket] = useState('');
  const [curPath, setCurPath] = useState('');
  const [entries, setEntries] = useState<EntryMeta[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.mounts().then((ms) => {
      setMounts(ms);
      if (ms.length > 0 && !bucket) {
        setBucket(ms[0].bucket);
      } else {
        setLoading(false);
      }
    });
  }, []);

  const loadDir = async (b = bucket, p = curPath) => {
    if (!b) return;
    setLoading(true);
    try {
      const res = await api.explorerList(b, p);
      setEntries(res.entries || []);
    } catch (e: any) {
      notify(e.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (bucket) loadDir(bucket, curPath);
  }, [bucket, curPath]);

  const handleMkdir = async () => {
    const name = window.prompt('请输入新建文件夹名称：');
    if (!name?.trim()) return;
    const target = curPath ? `${curPath}/${name.trim()}` : name.trim();
    try {
      await api.explorerMkdir(bucket, target);
      notify(`已创建文件夹 ${name}`, 'success');
      await loadDir();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      await api.explorerUpload(bucket, curPath, file);
      notify(`上传成功：${file.name}`, 'success');
      await loadDir();
    } catch (err: any) {
      notify(err.message, 'error');
    } finally {
      e.target.value = '';
    }
  };

  const handleDelete = async (entry: EntryMeta) => {
    if (!window.confirm(`确定删除「${entry.name}」吗？`)) return;
    try {
      await api.explorerDelete(bucket, entry.key);
      notify(`已删除 ${entry.name}`, 'success');
      await loadDir();
    } catch (e: any) {
      notify(e.message, 'error');
    }
  };

  const segments = curPath ? curPath.split('/').filter(Boolean) : [];

  return (
    <Stack spacing={3}>
      <Stack direction={{ xs: 'column', sm: 'row' }} justifyContent="space-between" alignItems={{ sm: 'center' }} spacing={2}>
        <Box>
          <Typography variant="h4">文件浏览</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
            跨所有已挂载虚拟 Bucket 在线管理文件与目录
          </Typography>
        </Box>
        <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap">
          <TextField
            size="small"
            select
            label="Bucket"
            sx={{ minWidth: 160 }}
            value={bucket}
            onChange={(e) => {
              setBucket(e.target.value);
              setCurPath('');
            }}
          >
            {mounts.map((m) => (
              <MenuItem key={m.id} value={m.bucket}>
                {m.bucket}
              </MenuItem>
            ))}
          </TextField>
          <Button variant="outlined" startIcon={<CreateNewFolderRoundedIcon />} disabled={!bucket} onClick={handleMkdir}>
            新建目录
          </Button>
          <Button variant="contained" component="label" startIcon={<UploadFileRoundedIcon />} disabled={!bucket}>
            上传文件
            <input type="file" hidden onChange={handleUpload} />
          </Button>
          <IconButton onClick={() => loadDir()}>
            <RefreshRoundedIcon />
          </IconButton>
        </Stack>
      </Stack>

      <Card>
        <CardContent sx={{ p: 2.5 }}>
          <Breadcrumbs sx={{ mb: 2 }}>
            <Link component="button" underline="hover" color="inherit" onClick={() => setCurPath('')}>
              {bucket || '根目录'}
            </Link>
            {segments.map((seg, idx) => {
              const target = segments.slice(0, idx + 1).join('/');
              return (
                <Link key={target} component="button" underline="hover" color="inherit" onClick={() => setCurPath(target)}>
                  {seg}
                </Link>
              );
            })}
          </Breadcrumbs>

          {loading ? (
            <Stack spacing={1.25} sx={{ py: 1 }}>
              {[0, 1, 2, 3].map((i) => (
                <Skeleton key={i} variant="rounded" height={38} />
              ))}
            </Stack>
          ) : (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>名称</TableCell>
                    <TableCell>大小</TableCell>
                    <TableCell>修改时间</TableCell>
                    <TableCell align="right">操作</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {entries.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} align="center" sx={{ py: 4, color: 'text.secondary' }}>
                        当前目录为空
                      </TableCell>
                    </TableRow>
                  ) : (
                    entries.map((entry) => (
                      <TableRow key={entry.key} hover>
                        <TableCell>
                          <Stack direction="row" spacing={1} alignItems="center">
                            {entry.is_dir ? (
                              <FolderRoundedIcon color="primary" fontSize="small" />
                            ) : (
                              <InsertDriveFileRoundedIcon color="action" fontSize="small" />
                            )}
                            {entry.is_dir ? (
                              <Link component="button" underline="hover" fontWeight={500} onClick={() => setCurPath(entry.key)}>
                                {entry.name}
                              </Link>
                            ) : (
                              <Typography variant="body2">{entry.name}</Typography>
                            )}
                          </Stack>
                        </TableCell>
                        <TableCell>{entry.is_dir ? '—' : formatBytes(entry.size)}</TableCell>
                        <TableCell>{new Date(entry.last_modified).toLocaleString()}</TableCell>
                        <TableCell align="right">
                          {!entry.is_dir && (
                            <Tooltip title="下载">
                              <IconButton
                                size="small"
                                component="a"
                                href={`/api/v1/explorer/${encodeURIComponent(bucket)}/download?path=${encodeURIComponent(entry.key)}`}
                              >
                                <DownloadRoundedIcon fontSize="small" />
                              </IconButton>
                            </Tooltip>
                          )}
                          <Tooltip title="删除">
                            <IconButton size="small" color="error" onClick={() => handleDelete(entry)}>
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
