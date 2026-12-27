export interface OptionExample {
  value: string;
  help: string;
}

export interface OptionSchema {
  name: string;
  help: string;
  default: string;
  type: string;
  provider?: string;
  is_password: boolean;
  sensitive: boolean;
  required: boolean;
  advanced: boolean;
  exclusive: boolean;
  primary: boolean;
  examples?: OptionExample[];
}

export interface ProviderSchema {
  name: string;
  title: string;
  description: string;
  category: string;
  supports_oauth: boolean;
  options: OptionSchema[];
}

export interface AuthUser {
  id: string;
  username: string;
  display_name: string;
  role: 'admin' | 'user';
  has_password?: boolean;
  passport_subject_id?: string;
  passport_subject_type?: string;
  passport_subject_name?: string;
  version?: string;
}

export interface AuthConfig {
  has_users: boolean;
  needs_setup: boolean;
  allow_registration: boolean;
  registration_open: boolean;
  passport_enabled: boolean;
}

export interface ResourceCount {
  channels: number;
  mounts: number;
  credentials: number;
}

export interface UserWithCounts {
  id: string;
  username: string;
  display_name: string;
  role: 'admin' | 'user';
  enabled: boolean;
  has_password?: boolean;
  passport_subject_id?: string;
  passport_subject_type?: string;
  passport_subject_name?: string;
  created_at: string;
  updated_at: string;
  counts: ResourceCount;
}

export interface Channel {
  id: string;
  owner_id?: string;
  name: string;
  provider: string;
  root_path: string;
  config: Record<string, string>;
  enabled: boolean;
  status: string;
  status_msg: string;
  created_at: string;
  updated_at: string;
}

export interface Mount {
  id: string;
  owner_id?: string;
  bucket: string;
  channel_id: string;
  sub_path: string;
  read_only: boolean;
  auto_create: boolean;
  enabled: boolean;
  description: string;
  created_at: string;
  updated_at: string;
}

export interface BucketRule {
  bucket: string;
  prefix?: string;
  access: 'read' | 'readwrite';
}

export interface Credential {
  id: string;
  owner_id?: string;
  name: string;
  access_key: string;
  secret_key: string;
  protocols: string[];
  permissions: BucketRule[];
  ssh_public_keys: string;
  enabled: boolean;
  last_used_at: string;
  created_at: string;
  updated_at: string;
}

export interface AdminChannel extends Channel {
  owner_username: string;
  owner_display_name: string;
}

export interface AdminMount extends Mount {
  channel_name: string;
  owner_username: string;
  owner_display_name: string;
}

export interface AdminCredential {
  id: string;
  owner_id: string;
  owner_username: string;
  owner_display_name: string;
  name: string;
  access_key: string;
  protocols: string[];
  permissions: BucketRule[];
  enabled: boolean;
  last_used_at?: string;
  created_at: string;
}

export interface AdminResources {
  channels: AdminChannel[];
  mounts: AdminMount[];
  credentials: AdminCredential[];
}

export interface EntryMeta {
  key: string;
  name: string;
  is_dir: boolean;
  size: number;
  etag: string;
  content_type: string;
  last_modified: string;
}

export interface AuditLog {
  id: number;
  ts: string;
  protocol: string;
  action: string;
  principal: string;
  bucket: string;
  object_key: string;
  bytes: number;
  status_code: number;
  duration_ms: number;
  remote_addr: string;
  virtual_host: boolean;
  error_msg?: string;
}

export interface AuditLogPage {
  items: AuditLog[];
  total: number;
  page: number;
  page_size: number;
}

export interface Overview {
  version: string;
  db_driver: string;
  multipart_store: string;
  admin_listen: string;
  s3_listen: string;
  webdav_listen: string;
  sftp_listen: string;
  s3_region: string;
  s3_base_domains: string[];
  cors_allowed_origins: string[];
  quota: {
    used_bytes: number;
    soft_limit_bytes: number;
    hard_limit_bytes: number;
  };
  metrics: {
    total_requests: number;
    total_bytes_in: number;
    total_bytes_out: number;
    s3_requests: number;
    webdav_requests: number;
    sftp_requests: number;
    active_transfers: {
      id: string;
      protocol: string;
      direction: string;
      bucket: string;
      object_key: string;
      principal: string;
      bytes: number;
      started_at: string;
    }[];
  };
  counts: {
    channels: number;
    healthy_channels: number;
    mounts: number;
    credentials: number;
  };
}

export interface AdminOverview extends Omit<Overview, 'counts'> {
  allow_registration: boolean;
  passport_enabled?: boolean;
  counts: {
    users: number;
    enabled_users: number;
    admins: number;
    channels: number;
    healthy_channels: number;
    mounts: number;
    credentials: number;
  };
}

export interface SettingsData {
  s3_region: string;
  s3_base_domains: string[];
  cors_allowed_origins: string[];
  allow_registration: boolean;
  passport_enabled?: boolean;
  passport_base_url?: string;
  passport_app_id?: string;
  passport_callback_url?: string;
  passport_secret_configured?: boolean;
  s3_listen: string;
  webdav_listen: string;
  sftp_listen: string;
  admin_listen: string;
  db_driver: string;
  multipart_store: string;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'KumaFS',
  };
  if (!(init?.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: { ...headers, ...(init?.headers as Record<string, string>) },
  });
  const text = await res.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return data as T;
}

export const api = {
  authConfig: () => req<AuthConfig>('/api/v1/auth/config'),
  me: () => req<AuthUser>('/api/v1/auth/me'),
  login: (username: string, password: string) =>
    req<AuthUser & { token: string }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  register: (payload: { username: string; display_name?: string; password: string }) =>
    req<AuthUser & { token: string }>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  passportBindStart: () =>
    req<{ redirect_to: string }>('/api/v1/auth/passport/bind', { method: 'POST' }),
  passportUnbind: () =>
    req('/api/v1/auth/passport/bind', { method: 'DELETE' }),
  logout: () => req('/api/v1/auth/logout', { method: 'POST' }),
  updateProfile: (payload: {
    current_password: string;
    new_username?: string;
    display_name?: string;
    new_password?: string;
  }) =>
    req<AuthUser & { token: string }>('/api/v1/auth/profile', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  changePassword: (current_password: string, new_password: string) =>
    req('/api/v1/auth/password', {
      method: 'PUT',
      body: JSON.stringify({ current_password, new_password }),
    }),

  overview: () => req<Overview>('/api/v1/overview'),
  providers: () => req<ProviderSchema[]>('/api/v1/providers'),

  channels: () => req<Channel[]>('/api/v1/channels'),
  createChannel: (ch: Partial<Channel>) =>
    req<Channel>('/api/v1/channels', { method: 'POST', body: JSON.stringify(ch) }),
  updateChannel: (id: string, ch: Partial<Channel>) =>
    req<Channel>(`/api/v1/channels/${id}`, { method: 'PUT', body: JSON.stringify(ch) }),
  deleteChannel: (id: string) => req(`/api/v1/channels/${id}`, { method: 'DELETE' }),
  testChannel: (id: string) =>
    req<{ ok: boolean; latency_ms: number; entries?: number; error?: string }>(
      `/api/v1/channels/${id}/test`,
      { method: 'POST' }
    ),
  testDraftChannel: (ch: Partial<Channel>) =>
    req<{ ok: boolean; latency_ms: number; entries?: number; error?: string }>(
      '/api/v1/channels/test-draft',
      { method: 'POST', body: JSON.stringify(ch) }
    ),
  importRclone: (content: string) =>
    req<{ created: string[]; skipped: string[] }>('/api/v1/channels/import-rclone', {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),

  oauthStart: (payload: {
    provider: string;
    client_id: string;
    client_secret: string;
    redirect_uri?: string;
    scope?: string;
  }) =>
    req<{ auth_url: string; redirect_uri: string; state: string; hint: string }>(
      '/api/v1/oauth/start',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  oauthExchange: (payload: {
    provider: string;
    client_id: string;
    client_secret: string;
    redirect_uri?: string;
    code_or_url: string;
    scope?: string;
    state?: string;
  }) =>
    req<{ token_json: string }>('/api/v1/oauth/exchange', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  mounts: () => req<Mount[]>('/api/v1/mounts'),
  createMount: (m: Partial<Mount>) =>
    req<Mount>('/api/v1/mounts', { method: 'POST', body: JSON.stringify(m) }),
  updateMount: (id: string, m: Partial<Mount>) =>
    req<Mount>(`/api/v1/mounts/${id}`, { method: 'PUT', body: JSON.stringify(m) }),
  deleteMount: (id: string) => req(`/api/v1/mounts/${id}`, { method: 'DELETE' }),
  getMountCORS: (id: string) =>
    req<{ bucket: string; cors_xml: string }>(`/api/v1/mounts/${id}/cors`),
  putMountCORS: (id: string, cors_xml: string) =>
    req(`/api/v1/mounts/${id}/cors`, { method: 'PUT', body: JSON.stringify({ cors_xml }) }),

  credentials: () => req<Credential[]>('/api/v1/credentials'),
  createCredential: (c: Partial<Credential>) =>
    req<Credential>('/api/v1/credentials', { method: 'POST', body: JSON.stringify(c) }),
  updateCredential: (id: string, c: Partial<Credential>) =>
    req<Credential>(`/api/v1/credentials/${id}`, { method: 'PUT', body: JSON.stringify(c) }),
  deleteCredential: (id: string) => req(`/api/v1/credentials/${id}`, { method: 'DELETE' }),
  generateKeys: () =>
    req<{ access_key: string; secret_key: string }>('/api/v1/credentials/generate-keys', {
      method: 'POST',
    }),

  explorerList: (
    bucket: string,
    path: string,
    page = 1,
    pageSize = 50,
    search = '',
    refresh = false,
    cursor = '',
    signal?: AbortSignal
  ) => {
    const qs = new URLSearchParams({
      path,
      page: String(page),
      page_size: String(pageSize),
    });
    if (search.trim()) qs.set('q', search.trim());
    if (refresh) qs.set('refresh', '1');
    if (cursor) qs.set('cursor', cursor);
    return req<{
      bucket: string;
      path: string;
      entries: EntryMeta[];
      total: number;
      page: number;
      page_size: number;
      next_cursor?: string;
      has_more?: boolean;
      native_paged?: boolean;
    }>(`/api/v1/explorer/${encodeURIComponent(bucket)}?${qs.toString()}`, { signal });
  },
  explorerMkdir: (bucket: string, path: string) =>
    req(`/api/v1/explorer/${encodeURIComponent(bucket)}/mkdir`, {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),
  explorerUpload: (bucket: string, path: string, file: File) => {
    const fd = new FormData();
    fd.append('path', path);
    fd.append('file', file);
    return req(`/api/v1/explorer/${encodeURIComponent(bucket)}/upload`, {
      method: 'POST',
      body: fd,
    });
  },
  explorerDelete: (bucket: string, path: string) =>
    req(`/api/v1/explorer/${encodeURIComponent(bucket)}?path=${encodeURIComponent(path)}`, {
      method: 'DELETE',
    }),

  settings: () => req<SettingsData>('/api/v1/settings'),
  updateSettings: (s: {
    s3_region: string;
    s3_base_domains: string[];
    cors_allowed_origins: string[];
    allow_registration?: boolean;
    passport_enabled?: boolean;
    passport_base_url?: string;
    passport_app_id?: string;
    passport_app_secret?: string;
    passport_callback_url?: string;
  }) => req<SettingsData>('/api/v1/settings', { method: 'PUT', body: JSON.stringify(s) }),

  audit: (protocol = '', bucket = '', page = 1, pageSize = 20, scope = 'mine') =>
    req<AuditLogPage>(
      `/api/v1/audit?protocol=${encodeURIComponent(protocol)}&bucket=${encodeURIComponent(bucket)}&page=${page}&page_size=${pageSize}&scope=${encodeURIComponent(scope)}`
    ),
  clearAudit: () => req('/api/v1/audit', { method: 'DELETE' }),

  // Dedicated Admin Panel APIs
  adminOverview: () => req<AdminOverview>('/api/v1/admin/overview'),
  adminUsers: () => req<UserWithCounts[]>('/api/v1/admin/users'),
  adminCreateUser: (payload: {
    username: string;
    display_name?: string;
    password: string;
    role: 'admin' | 'user';
    enabled: boolean;
  }) => req<UserWithCounts>('/api/v1/admin/users', { method: 'POST', body: JSON.stringify(payload) }),
  adminUpdateUser: (
    id: string,
    payload: {
      username: string;
      display_name?: string;
      password?: string;
      role: 'admin' | 'user';
      enabled: boolean;
    }
  ) =>
    req<UserWithCounts>(`/api/v1/admin/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  adminDeleteUser: (id: string, cascade = false) =>
    req(`/api/v1/admin/users/${id}${cascade ? '?cascade=true' : ''}`, { method: 'DELETE' }),
  adminResources: () => req<AdminResources>('/api/v1/admin/resources'),
  adminDeleteChannel: (id: string) => req(`/api/v1/admin/channels/${id}`, { method: 'DELETE' }),
  adminDeleteMount: (id: string) => req(`/api/v1/admin/mounts/${id}`, { method: 'DELETE' }),
  adminDeleteCredential: (id: string) => req(`/api/v1/admin/credentials/${id}`, { method: 'DELETE' }),
  adminAudit: (protocol = '', bucket = '', principal = '', page = 1, pageSize = 20) =>
    req<AuditLogPage>(
      `/api/v1/admin/audit?protocol=${encodeURIComponent(protocol)}&bucket=${encodeURIComponent(bucket)}&principal=${encodeURIComponent(principal)}&page=${page}&page_size=${pageSize}`
    ),
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

export const CLOUDREVE_CORS_PRESET = `<?xml version="1.0" encoding="UTF-8"?>
<CORSConfiguration>
  <CORSRule>
    <AllowedOrigin>*</AllowedOrigin>
    <AllowedMethod>GET</AllowedMethod>
    <AllowedMethod>PUT</AllowedMethod>
    <AllowedMethod>POST</AllowedMethod>
    <AllowedMethod>DELETE</AllowedMethod>
    <AllowedMethod>HEAD</AllowedMethod>
    <AllowedHeader>*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <ExposeHeader>Content-Length</ExposeHeader>
    <ExposeHeader>Content-Range</ExposeHeader>
    <ExposeHeader>Accept-Ranges</ExposeHeader>
    <MaxAgeSeconds>3600</MaxAgeSeconds>
  </CORSRule>
</CORSConfiguration>`;
