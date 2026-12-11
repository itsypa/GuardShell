/* GuardShell 前端：单页控制台。
 * 与本地 axum 服务交互；所有写操作带 X-CSRF-Token。 */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const S = {
  csrf: '',
  version: '',
  connected: false,
  connection: null,
  profiles: [],
  defaultUser: '',
  knownHostsPath: '',
  route: '',
  pendingTrust: null,
  settings: { theme: 'dark', density: 'comfortable', defaultPage: 'dashboard', metricsInterval: 8, showSystemUsers: true },
  paths: {},
};

const DEFAULT_SETTINGS = { theme: 'dark', density: 'comfortable', defaultPage: 'dashboard', metricsInterval: 8, showSystemUsers: true };

const ROUTES = {
  dashboard: { title: '总览', sub: '资源占用与主机安全概况', load: loadDashboard },
  ssh: { title: 'SSH 管理', sub: '端口、ROOT 登录、认证方式与登录日志', load: loadSsh },
  users: { title: '用户管理', sub: '管理系统用户、用户组与登录权限', load: loadUsers },
  fail2ban: { title: 'Fail2ban', sub: '封禁记录、白名单与策略参数', load: loadFail2ban },
  firewall: { title: '防火墙', sub: '封禁 / 放行规则与端口开放', load: loadFirewall },
  sftp: { title: '文件管理', sub: '远端文件浏览、上传下载与在线编辑', load: loadSftp },
  terminal: { title: '命令终端', sub: '以登录用户身份执行单条命令', load: loadTerminal },
  audit: { title: '审计日志', sub: '最近的连接与操作记录', load: loadAudit },
  settings: { title: '软件设置', sub: '界面外观、默认页面与本机数据', load: loadSettings },
};

/* ---------------------------------------------------------------- 基础工具 */

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function fmtSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

function fmtTime(unix) {
  if (!unix) return '—';
  const d = new Date(Number(unix) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('zh-CN', { hour12: false });
}

function fmtClock() {
  return new Date().toLocaleTimeString('zh-CN', { hour12: false });
}

function pill(kind, text) {
  return `<span class="pill ${kind}">${esc(text)}</span>`;
}

function boolPill(ok, on = '已启用', off = '未启用') {
  return ok ? pill('ok', on) : pill('neutral', off);
}

function banner(kind, title, message) {
  return `<div class="banner ${kind}"><div><div class="b-title">${esc(title)}</div>${
    message ? `<div>${esc(message)}</div>` : ''
  }</div></div>`;
}

function toast(kind, title, message, steps) {
  const box = document.createElement('div');
  box.className = `toast ${kind}`;
  box.innerHTML = `<div class="t-title">${esc(title)}</div>${
    message ? `<div class="t-msg">${esc(message)}</div>` : ''
  }${
    Array.isArray(steps) && steps.length
      ? `<ul class="t-steps">${steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>`
      : ''
  }`;
  $('#toasts').appendChild(box);
  setTimeout(() => box.remove(), 6200);
}

function noticeOf(data, fallbackTitle = '操作完成') {
  const n = data && data.notice;
  if (!n) return toast('success', fallbackTitle, '');
  toast(n.kind || 'success', n.title || fallbackTitle, n.message || '', n.warnings);
}

function modal({ title, body, footer, wide = false, onClose }) {
  const wrap = document.createElement('div');
  wrap.className = 'modal-wrap';
  wrap.innerHTML = `
    <div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head">
        <h3>${esc(title)}</h3>
        <button class="icon-btn" data-close aria-label="关闭">×</button>
      </div>
      <div class="modal-body"></div>
      <div class="modal-foot"></div>
    </div>`;
  const bodyEl = $('.modal-body', wrap);
  if (typeof body === 'string') bodyEl.innerHTML = body;
  else if (body) bodyEl.appendChild(body);
  const footEl = $('.modal-foot', wrap);
  if (Array.isArray(footer)) {
    for (const btn of footer) footEl.appendChild(btn);
  } else if (typeof footer === 'string') {
    footEl.innerHTML = footer;
  } else {
    footEl.remove();
  }
  const close = () => {
    wrap.remove();
    if (onClose) onClose();
  };
  wrap.addEventListener('click', (e) => {
    if (e.target === wrap || e.target.closest('[data-close]')) close();
  });
  document.body.appendChild(wrap);
  return { wrap, body: bodyEl, close };
}

async function api(path, { method = 'GET', body, form } = {}) {
  const opts = { method, credentials: 'same-origin', headers: {} };
  if (S.csrf) opts.headers['X-CSRF-Token'] = S.csrf;
  if (form !== undefined) {
    opts.body = form;
  } else if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json() : await res.text();
  if (!res.ok) {
    const message = data && typeof data === 'object' && data.error
      ? data.error
      : `请求失败（HTTP ${res.status}）`;
    const err = new Error(message);
    err.status = res.status;
    err.code = data && data.code;
    throw err;
  }
  return data;
}

function busy(button, on, text = '处理中…') {
  if (!button) return;
  if (on) {
    button.dataset.label = button.textContent;
    button.disabled = true;
    button.innerHTML = `<span class="spin"></span> ${esc(text)}`;
  } else {
    button.disabled = false;
    if (button.dataset.label) button.textContent = button.dataset.label;
  }
}

function viewLoading() {
  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12"><div class="skeleton" style="width:38%"></div>
        <div class="skeleton" style="margin-top:12px;width:72%"></div>
        <div class="skeleton" style="margin-top:11px;width:55%"></div></div>
      <div class="card col-6"><div class="skeleton" style="width:60%"></div></div>
      <div class="card col-6"><div class="skeleton" style="width:52%"></div></div>
    </div>`;
}

/* ---------------------------------------------------------------- 入口 */

async function boot() {
  try {
    const data = await api('/api/bootstrap');
    applyBootstrap(data);
  } catch (err) {
    $('#auth').classList.remove('hidden');
    $('#auth-notice').innerHTML = banner('bad', '无法连接本地服务', err.message);
  }
}

function applyBootstrap(data) {
  S.csrf = data.csrf || '';
  S.version = data.version || '';
  S.connected = !!data.connected;
  S.connection = data.connection || null;
  S.profiles = data.profiles || [];
  S.defaultUser = data.defaultUser || '';
  S.knownHostsPath = data.knownHostsPath || '';
  S.paths = data.paths || {};
  applySettings(data.settings || DEFAULT_SETTINGS);

  $('#auth-version').textContent = `GuardShell ${S.version}`;
  $('#side-version').textContent = `GuardShell ${S.version}`;
  renderProfiles();
  if (!$('#connect-user').value) $('#connect-user').value = S.defaultUser || '';

  if (S.connected) enterApp();
  else showAuth();
}

/* ---------------------------------------------------------------- 软件设置 */

function applySettings(settings) {
  S.settings = { ...DEFAULT_SETTINGS, ...(settings || {}) };
  const media = window.matchMedia('(prefers-color-scheme: light)');
  const theme = S.settings.theme === 'system'
    ? (media.matches ? 'light' : 'dark')
    : (S.settings.theme === 'light' ? 'light' : 'dark');
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.density = S.settings.density === 'compact' ? 'compact' : 'comfortable';
}

window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
  if (S.settings.theme === 'system') applySettings(S.settings);
});

function showAuth() {
  S.connected = false;
  S.connection = null;
  $('#app').classList.add('hidden');
  $('#auth').classList.remove('hidden');
  $('#trust-panel').classList.add('hidden');
  updateConnBadge();
  if (S.route) location.hash = '#/dashboard';
}

function enterApp() {
  $('#auth').classList.add('hidden');
  $('#app').classList.remove('hidden');
  updateConnBadge();
  renderProfiles();
  const hash = (location.hash || '').replace(/^#\/?/, '');
  let route = ROUTES[hash] ? hash : '';
  // 未指定页面或停留在总览时，使用“默认打开页面”设置。
  if (!route || route === 'dashboard') {
    const preferred = S.settings.defaultPage;
    route = ROUTES[preferred] ? preferred : 'dashboard';
  }
  navigate(route, true);
}

function updateConnBadge() {
  const dot = $('#conn-dot');
  const label = $('#conn-label');
  const target = $('#conn-target');
  if (S.connected && S.connection) {
    dot.classList.add('on');
    label.textContent = S.connection.label || '已连接';
    target.textContent = S.connection.target || '';
    $('#disconnect').classList.remove('hidden');
  } else {
    dot.classList.remove('on');
    label.textContent = '未连接';
    target.textContent = '';
    $('#disconnect').classList.add('hidden');
  }
}

function renderProfiles() {
  const select = $('#profile-select');
  if (!select) return;
  const current = select.value;
  select.innerHTML = '<option value="">— 选择配置 —</option>' + S.profiles
    .map((p) => `<option value="${esc(p.name)}">${esc(p.name)} · ${esc(p.user)}@${esc(p.host)}:${esc(p.port)}</option>`)
    .join('');
  if (S.profiles.some((p) => p.name === current)) select.value = current;
}

/* ---------------------------------------------------------------- 路由 */

function navigate(route, force = false) {
  if (!ROUTES[route]) route = 'dashboard';
  if (!force && S.route === route) return;
  S.route = route;
  S.epoch = (S.epoch || 0) + 1;
  const epoch = S.epoch;
  stopMetrics();
  const def = ROUTES[route];
  $('#page-title').textContent = def.title;
  $('#page-sub').textContent = def.sub;
  $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.route === route));
  $('#top-actions').innerHTML = '';
  viewLoading();
  def.load(epoch).catch((err) => {
    if (epoch !== S.epoch) return;
    if (err.status === 409) {
      toast('warn', '连接已断开', '请重新连接服务器。');
      showAuth();
      return;
    }
    $('#view').innerHTML = banner('bad', '加载失败', err.message);
  });
}

window.addEventListener('hashchange', () => {
  const route = (location.hash || '#/dashboard').replace(/^#\/?/, '');
  if (S.connected) navigate(ROUTES[route] ? route : 'dashboard');
});

/* ---------------------------------------------------------------- 登录/连接 */

function authMethod() {
  const active = $('#auth-method .active');
  return active ? active.dataset.method : 'password';
}

function setAuthMethod(method) {
  $$('#auth-method button').forEach((b) => b.classList.toggle('active', b.dataset.method === method));
  $('#auth-password').classList.toggle('hidden', method !== 'password');
  $('#auth-key').classList.toggle('hidden', method !== 'key');
}

$$('#auth-method button').forEach((btn) => {
  btn.addEventListener('click', () => setAuthMethod(btn.dataset.method));
});

$('#connect-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const data = Object.fromEntries(new FormData(form).entries());
  const button = $('#connect-btn');
  busy(button, true, '连接中…');
  $('#auth-notice').innerHTML = '';
  $('#trust-panel').classList.add('hidden');
  try {
    const method = authMethod();
    const payload = {
      name: data.name,
      host: data.host,
      port: Number(data.port) || 22,
      user: data.user,
      keyPath: method === 'key' ? data.keyPath : '',
      password: method === 'password' ? data.password : '',
      passphrase: method === 'key' ? data.passphrase : '',
      trust: form.trust.checked,
    };
    const res = await api('/api/connect', { method: 'POST', body: payload });
    if (res && res.code === 'unknown_host_key') {
      S.pendingTrust = res;
      $('#trust-fp').textContent = `${res.keyType || 'ssh'}  ${res.fingerprint || ''}`;
      $('#trust-panel').classList.remove('hidden');
      $('#auth-notice').innerHTML = banner('warn', '需要确认主机密钥', res.error || '');
      return;
    }
    if (res && res.ok) {
      S.connected = true;
      S.connection = res.connection || null;
      S.pendingTrust = null;
      noticeOf(res, '已连接');
      enterApp();
    }
  } catch (err) {
    $('#auth-notice').innerHTML = banner('bad', '连接失败', err.message);
  } finally {
    busy(button, false);
  }
});

$('#trust-confirm').addEventListener('click', async () => {
  const button = $('#trust-confirm');
  busy(button, true, '连接中…');
  try {
    const res = await api('/api/connect', { method: 'POST', body: { trustAction: 'confirm_trust' } });
    if (res && res.ok) {
      S.connected = true;
      S.connection = res.connection || null;
      S.pendingTrust = null;
      noticeOf(res, '已连接');
      enterApp();
    } else {
      toast('error', '连接失败', (res && res.error) || '未知主机密钥确认失败');
    }
  } catch (err) {
    toast('error', '连接失败', err.message);
  } finally {
    busy(button, false);
  }
});

$('#trust-cancel').addEventListener('click', async () => {
  try {
    await api('/api/connect', { method: 'POST', body: { trustAction: 'cancel_trust' } });
  } catch (_) { /* 忽略 */ }
  S.pendingTrust = null;
  $('#trust-panel').classList.add('hidden');
  $('#auth-notice').innerHTML = '';
});

$('#save-profile').addEventListener('click', async () => {
  const form = $('#connect-form');
  const data = Object.fromEntries(new FormData(form).entries());
  if (!data.name.trim()) return toast('warn', '请填写配置名称', '配置名称用于在已保存配置中识别。');
  const button = $('#save-profile');
  busy(button, true, '保存中…');
  try {
    const res = await api('/api/profiles/save', {
      method: 'POST',
      body: {
        name: data.name,
        host: data.host,
        port: Number(data.port) || 22,
        user: data.user,
        keyPath: data.keyPath,
        group: data.group,
        remark: data.remark,
      },
    });
    S.profiles = res.profiles || S.profiles;
    renderProfiles();
    noticeOf(res, '配置已保存');
  } catch (err) {
    toast('error', '保存失败', err.message);
  } finally {
    busy(button, false);
  }
});

$('#profile-select').addEventListener('change', (e) => {
  const profile = S.profiles.find((p) => p.name === e.target.value);
  if (!profile) return;
  const form = $('#connect-form');
  form.name.value = profile.name || '';
  form.host.value = profile.host || '';
  form.port.value = profile.port || 22;
  form.user.value = profile.user || '';
  form.group.value = profile.group || '';
  form.remark.value = profile.remark || '';
  form.keyPath.value = profile.keyPath || '';
  form.password.value = '';
  form.passphrase.value = '';
  setAuthMethod(profile.keyPath ? 'key' : 'password');
});

$('#disconnect').addEventListener('click', async (e) => {
  const button = e.currentTarget;
  busy(button, true, '断开中…');
  try {
    const res = await api('/api/disconnect', { method: 'POST' });
    S.connected = false;
    S.connection = null;
    noticeOf(res, '已断开');
    showAuth();
  } catch (err) {
    toast('error', '断开失败', err.message);
  } finally {
    busy(button, false);
  }
});

/* ---------------------------------------------------------------- 总览 */

async function loadDashboard(epoch = S.epoch) {
  const data = await api('/api/dashboard');
  const info = data.info;
  const ssh = data.ssh;
  const f2b = data.fail2ban;
  const fw = data.firewall;

  const infoRows = info
    ? [
        ['主机名', info.hostname],
        ['操作系统', info.os],
        ['内核', info.kernel],
        ['架构', info.arch],
        ['运行时间', info.uptime],
        ['登录用户', `${info.user}${info.isRoot ? '（root）' : ''}`],
        ['家目录', info.home],
        ['SSH 客户端', info.sshClient || '—'],
        ['sudo', info.sudoOk ? '免密可用' : (info.sudoReason || '不可用')],
      ]
    : [];

  const warnings = [];
  if (info && !info.sudoOk) warnings.push(banner('warn', 'sudo 不可用', info.sudoReason));
  for (const err of data.errors || []) warnings.push(banner('bad', '采集部分失败', err));

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-4">
        <div class="card-head"><h3>CPU</h3><span class="hint" id="m-cpu-meta">正在采集…</span></div>
        <div class="metric-value"><span id="m-cpu-pct">—</span><span class="unit">%</span></div>
        <div class="bar"><i id="m-cpu-bar" style="width:0%"></i></div>
        <div class="metric-foot" id="m-cpu-load">负载 —</div>
      </div>
      <div class="card col-4">
        <div class="card-head"><h3>内存</h3><span class="hint" id="m-mem-pct">—</span></div>
        <div class="metric-pair"><b id="m-mem-used">—</b><span class="muted"> / <span id="m-mem-total">—</span></span></div>
        <div class="bar"><i id="m-mem-bar" style="width:0%"></i></div>
        <div class="metric-foot">MemAvailable 口径</div>
      </div>
      <div class="card col-4">
        <div class="card-head"><h3>存储</h3><span class="hint" id="m-disk-pct">—</span></div>
        <div class="metric-pair"><b id="m-disk-used">—</b><span class="muted"> / <span id="m-disk-total">—</span></span></div>
        <div class="bar"><i id="m-disk-bar" style="width:0%"></i></div>
        <div class="metric-foot" id="m-disk-mount">根分区</div>
      </div>

      <div class="card col-3"><div class="stat"><span class="k">SSH 端口</span>
        <span class="v">${ssh ? esc(ssh.port || ssh.ports.join(', ')) : '—'}</span>
        <span class="muted tiny">${ssh ? (ssh.daemonActive ? 'sshd 运行中' : 'sshd 未运行') : '状态未知'}</span></div></div>
      <div class="card col-3"><div class="stat"><span class="k">密码认证</span>
        <span class="v small">${ssh ? boolPill(ssh.passwordAuthentication, '已开启', '已关闭') : '—'}</span>
        <span class="muted tiny">公钥：${ssh ? boolPill(ssh.pubkeyAuthentication, '已开启', '已关闭') : '—'}</span></div></div>
      <div class="card col-3"><div class="stat"><span class="k">Fail2ban</span>
        <span class="v small">${f2b ? (f2b.running ? pill('ok', '运行中') : pill('warn', '未运行')) : '—'}</span>
        <span class="muted tiny">当前封禁 ${f2b ? f2b.jails.reduce((n, j) => n + (j.currentlyBanned || 0), 0) : 0} 个 IP</span></div></div>
      <div class="card col-3"><div class="stat"><span class="k">防火墙</span>
        <span class="v small">${fw ? (fw.active ? pill('ok', fw.kind) : pill('neutral', fw.kind || '未启用')) : '—'}</span>
        <span class="muted tiny">封禁 ${fw ? fw.blocked.length : 0} · 放行 ${fw ? fw.allowed.length : 0}</span></div></div>

      ${warnings.length ? `<div class="col-12 stack">${warnings.join('')}</div>` : ''}

      <div class="card col-6">
        <div class="card-head"><h3>主机信息</h3><span class="hint">${info ? esc(info.sshClient || '') : ''}</span></div>
        ${info ? `<dl class="kv">${infoRows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v || '—')}</dd>`).join('')}</dl>`
               : banner('bad', '无法采集主机信息', data.errors.join('；'))}
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>SSH 服务</h3><a href="#/ssh" class="hint">查看加固 →</a></div>
        ${ssh ? `<dl class="kv">
          <dt>端口</dt><dd>${esc(ssh.port || '')} ${ssh.ports.length > 1 ? `（监听 ${ssh.ports.join(', ')}）` : ''}</dd>
          <dt>PermitRootLogin</dt><dd>${esc(ssh.permitRootLogin || '未显式配置')}</dd>
          <dt>配置路径</dt><dd class="mono">${esc(ssh.configPath || '—')}</dd>
          <dt>Includes</dt><dd>${(ssh.includes || []).length ? ssh.includes.map((p) => `<span class="mono">${esc(p)}</span>`).join('<br>') : '—'}</dd>
          <dt>生效来源</dt><dd>${esc(ssh.effectiveFrom || '—')}</dd>
        </dl>` : banner('bad', '无法读取 SSH 状态', '')}
        ${(ssh && ssh.warnings && ssh.warnings.length) ? `<div class="stack" style="margin-top:10px">${ssh.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>Fail2ban</h3><a href="#/fail2ban" class="hint">管理 →</a></div>
        ${f2b ? `<dl class="kv">
          <dt>状态</dt><dd>${f2b.running ? pill('ok', '运行中') : pill('warn', '未运行')} ${f2b.installed ? pill('neutral', `v${esc(f2b.version || '?')}`) : pill('bad', '未安装')}</dd>
          <dt>Jails</dt><dd>${f2b.jails.length ? f2b.jails.map((j) => esc(j.jail) + (j.currentlyBanned ? `（${j.currentlyBanned} 个封禁）` : '')).join('、') : '—'}</dd>
          <dt>白名单</dt><dd>${f2b.whitelist.length ? f2b.whitelist.map(esc).join('、') : '—'}</dd>
        </dl>` : banner('bad', '无法读取 fail2ban 状态', '')}
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>防火墙</h3><a href="#/firewall" class="hint">管理 →</a></div>
        ${fw ? `<dl class="kv">
          <dt>类型</dt><dd>${pill(fw.active ? 'ok' : 'neutral', fw.kind)} ${esc(fw.details || '')}</dd>
          <dt>持久化</dt><dd>${esc(fw.persistHint || '—')}</dd>
          <dt>封禁规则</dt><dd>${fw.blocked.length ? fw.blocked.slice(0, 6).map((r) => `<span class="mono">${esc(r.ip)}</span>`).join('、') : '—'}</dd>
          <dt>放行规则</dt><dd>${fw.allowed.length ? fw.allowed.slice(0, 6).map((r) => `<span class="mono">${esc(r.ip)}</span>`).join('、') : '—'}</dd>
        </dl>` : banner('bad', '无法读取防火墙状态', '')}
      </div>
    </div>`;

  const head = $('#top-actions');
  const refresh = document.createElement('button');
  refresh.className = 'btn ghost sm';
  refresh.textContent = '刷新';
  refresh.onclick = () => navigate('dashboard', true);
  head.appendChild(refresh);
  startMetrics();
}

let metricsTimer = null;

function stopMetrics() {
  if (metricsTimer) {
    clearInterval(metricsTimer);
    metricsTimer = null;
  }
}

function startMetrics() {
  stopMetrics();
  refreshMetrics();
  const seconds = Math.max(5, Number(S.settings.metricsInterval) || 8);
  metricsTimer = setInterval(refreshMetrics, seconds * 1000);
}

function fmtGb(bytes) {
  const v = (Number(bytes) || 0) / 1073741824;
  return `${v.toFixed(2)}GB`;
}

function setBar(id, pct) {
  const el = $(id);
  if (!el) return;
  const value = Math.max(0, Math.min(100, Number(pct) || 0));
  el.style.width = `${value}%`;
  el.classList.toggle('hot', value >= 85);
}

async function refreshMetrics() {
  if (S.route !== 'dashboard') return;
  try {
    const data = await api('/api/metrics');
    const m = data && data.metrics;
    if (!m || !$('#m-cpu-pct')) return;
    $('#m-cpu-pct').textContent = Number(m.cpu.usagePercent || 0).toFixed(1);
    $('#m-cpu-meta').textContent = `${m.cpu.cores || '?'} 核`;
    $('#m-cpu-load').textContent = `负载 ${Number(m.cpu.load1 || 0).toFixed(2)} · ${m.cpu.load5.toFixed(2)} · ${m.cpu.load15.toFixed(2)}`;
    setBar('#m-cpu-bar', m.cpu.usagePercent);

    $('#m-mem-used').textContent = fmtGb(m.memory.usedBytes);
    $('#m-mem-total').textContent = fmtGb(m.memory.totalBytes);
    $('#m-mem-pct').textContent = `${Number(m.memory.percent || 0).toFixed(1)}%`;
    setBar('#m-mem-bar', m.memory.percent);

    $('#m-disk-used').textContent = fmtGb(m.disk.usedBytes);
    $('#m-disk-total').textContent = fmtGb(m.disk.totalBytes);
    $('#m-disk-pct').textContent = `${Number(m.disk.percent || 0).toFixed(1)}%`;
    $('#m-disk-mount').textContent = `挂载点 ${m.disk.mount || '/'}`;
    setBar('#m-disk-bar', m.disk.percent);
  } catch (err) {
    if (err.status === 409) return stopMetrics();
    ['#m-cpu-meta', '#m-mem-pct', '#m-disk-pct'].forEach((id) => {
      const el = $(id);
      if (el) el.textContent = '采集失败';
    });
  }
}

/* ---------------------------------------------------------------- SSH */

async function loadSsh(epoch = S.epoch) {
  const data = await api('/api/ssh');
  const st = data.status;
  const backups = data.backups || [];

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12">
        <div class="card-head">
          <h3>服务状态 ${st ? (st.daemonActive ? pill('ok', '运行中') : pill('bad', '未运行')) : pill('warn', '读取失败')}
            ${st && st.socketActive ? pill('info', 'socket 激活') : ''}</h3>
          <span class="hint">配置：<span class="mono">${esc(st ? st.configPath : '—')}</span></span>
        </div>
        ${data.error ? banner('bad', '无法读取 SSH 配置', data.error) : ''}
        ${st ? `
        <div class="grid" style="margin-top:6px">
          <div class="col-4"><dl class="kv">
            <dt>监听端口</dt><dd>${esc(st.port || '—')}${st.ports.length ? ` <span class="muted">(${st.ports.join(', ')})</span>` : ''}</dd>
            <dt>密码认证</dt><dd>${boolPill(st.passwordAuthentication)}</dd>
            <dt>公钥认证</dt><dd>${boolPill(st.pubkeyAuthentication)}</dd>
          </dl></div>
          <div class="col-4"><dl class="kv">
            <dt>PermitRootLogin</dt><dd>${esc(st.permitRootLogin || '—')}</dd>
            <dt>激活方式</dt><dd>${esc(st.activation || '—')}</dd>
            <dt>服务单元</dt><dd class="mono">${esc(st.unit || '—')}</dd>
          </dl></div>
          <div class="col-4"><dl class="kv">
            <dt>生效来源</dt><dd class="mono">${esc(st.effectiveFrom || '—')}</dd>
            <dt>Includes</dt><dd>${(st.includes || []).map((p) => `<span class="mono">${esc(p)}</span>`).join('<br>') || '—'}</dd>
          </dl></div>
        </div>` : ''}
        ${(st && st.warnings && st.warnings.length) ? `<div class="stack" style="margin-top:12px">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>修改 SSH 端口</h3></div>
        <p class="muted tiny" style="margin-bottom:10px">会写入 sshd 配置、校验语法并重启服务；修改前自动备份。请确保新端口已在防火墙放行。</p>
        <div class="row">
          <input id="ssh-port" type="number" min="1" max="65535" value="${st ? esc(st.ports[0] || 22) : 22}" style="max-width:140px">
          <button id="ssh-port-apply" class="btn primary">应用端口</button>
        </div>
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>服务操作</h3></div>
        <p class="muted tiny" style="margin-bottom:10px">重启 sshd 会短暂中断现有连接（已缓存的连接会重连）。</p>
        <div class="row">
          <button id="ssh-restart" class="btn">重启 sshd</button>
          <span class="muted tiny">或使用 socket 激活时执行 systemctl restart ssh.socket</span>
        </div>
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>认证方式</h3></div>
        <div class="stack">
          <div class="row" style="justify-content:space-between">
            <div><div>密码认证</div><div class="muted tiny">${st ? boolPill(st.passwordAuthentication) : ''}</div></div>
            <button class="btn sm" data-auth="password">${st && st.passwordAuthentication ? '关闭密码认证' : '开启密码认证'}</button>
          </div>
          <div class="row" style="justify-content:space-between">
            <div><div>公钥认证</div><div class="muted tiny">${st ? boolPill(st.pubkeyAuthentication) : ''}</div></div>
            <button class="btn sm" data-auth="pubkey">${st && st.pubkeyAuthentication ? '关闭公钥认证' : '开启公钥认证'}</button>
          </div>
          <label class="check"><input type="checkbox" id="ssh-force"> 强制写入（忽略 include/覆盖冲突）</label>
        </div>
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>配置备份</h3><span class="hint">最近 20 份</span></div>
        ${backups.length ? `
          <div class="row">
            <select id="ssh-backup">${backups.map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join('')}</select>
            <button id="ssh-restore" class="btn danger-ghost">恢复</button>
          </div>` : '<div class="empty">暂无备份。执行端口/认证修改后会自动生成。</div>'}
      </div>

      <div class="card col-12">
        <div class="card-head"><h3>SSH 登录日志</h3><span class="hint" id="ssh-logins-hint">最近 100 条</span></div>
        <div class="table-wrap" id="ssh-logins"><div class="empty">正在读取登录日志…</div></div>
      </div>
    </div>`;

  const applyPort = async () => {
    const port = Number($('#ssh-port').value);
    if (!port || port < 1 || port > 65535) return toast('warn', '端口无效', '请输入 1-65535 的整数。');
    if (!confirm(`确定把 SSH 端口改为 ${port} 吗？修改后将重启 sshd。`)) return;
    const btn = $('#ssh-port-apply');
    busy(btn, true, '应用中…');
    try {
      const res = await api('/api/ssh/port', { method: 'POST', body: { port } });
      noticeOf(res, '端口修改完成');
      navigate('ssh', true);
    } catch (err) {
      toast('error', '修改失败', err.message);
      busy(btn, false);
    }
  };
  $('#ssh-port-apply').onclick = applyPort;
  $('#ssh-port').onkeydown = (e) => { if (e.key === 'Enter') applyPort(); };

  $('#ssh-restart').onclick = async (e) => {
    if (!confirm('确定重启 sshd 吗？')) return;
    const btn = e.currentTarget;
    busy(btn, true, '重启中…');
    try {
      const res = await api('/api/ssh/restart', { method: 'POST' });
      noticeOf(res, 'SSH 服务已重启');
      navigate('ssh', true);
    } catch (err) {
      toast('error', '重启失败', err.message);
      busy(btn, false);
    }
  };

  $$('#view [data-auth]').forEach((btn) => {
    btn.onclick = async () => {
      const which = btn.dataset.auth;
      const current = which === 'password' ? st && st.passwordAuthentication : st && st.pubkeyAuthentication;
      const enable = !current;
      if (which === 'password' && !enable && !confirm('关闭密码认证可能导致无法登录（除非已配置密钥），确定继续吗？')) return;
      if (which === 'pubkey' && !enable && !confirm('关闭公钥认证可能导致无法登录，确定继续吗？')) return;
      busy(btn, true, '调整中…');
      try {
        const force = $('#ssh-force') && $('#ssh-force').checked;
        const res = await api('/api/ssh/auth', { method: 'POST', body: { which, enable, force } });
        noticeOf(res, '认证方式调整完成');
        navigate('ssh', true);
      } catch (err) {
        toast('error', '调整失败', err.message);
        busy(btn, false);
      }
    };
  });

  if ($('#ssh-restore')) {
    $('#ssh-restore').onclick = async (e) => {
      const backup = $('#ssh-backup').value;
      if (!backup || !confirm(`确定用备份覆盖当前配置吗？\n${backup}`)) return;
      const btn = e.currentTarget;
      busy(btn, true, '恢复中…');
      try {
        const res = await api('/api/ssh/restore', { method: 'POST', body: { backup } });
        noticeOf(res, '配置已恢复');
        navigate('ssh', true);
      } catch (err) {
        toast('error', '恢复失败', err.message);
        busy(btn, false);
      }
    };
  }

  loadSshLogins();

  const refresh = document.createElement('button');
  refresh.className = 'btn ghost sm';
  refresh.textContent = '刷新';
  refresh.onclick = () => navigate('ssh', true);
  $('#top-actions').appendChild(refresh);
}

async function loadSshLogins() {
  const box = $('#ssh-logins');
  if (!box) return;
  try {
    const data = await api('/api/ssh/logins');
    const events = data.events || [];
    if (!events.length) {
      box.innerHTML = '<div class="empty">暂无登录记录（需要 sshd 日志读取权限）</div>';
      return;
    }
    box.innerHTML = `<table class="data">
      <thead><tr><th>结果</th><th>用户</th><th>IP 地址</th><th>方式</th><th>时间</th></tr></thead>
      <tbody>${events.map((e) => `<tr>
        <td>${e.success ? pill('ok', '登录成功') : pill('bad', '登录失败')}</td>
        <td class="mono">${esc(e.user)}</td>
        <td class="mono">${esc(e.ip)}</td>
        <td>${esc(e.method || '—')}</td>
        <td class="muted">${esc(e.time)}</td>
      </tr>`).join('')}</tbody></table>`;
    const hint = $('#ssh-logins-hint');
    if (hint) hint.textContent = `最近 ${events.length} 条`;
  } catch (err) {
    box.innerHTML = banner('warn', '登录日志不可用', err.message);
  }
}

/* ---------------------------------------------------------------- 用户管理 */

let usersCache = { users: [], groups: [] };

async function loadUsers(epoch = S.epoch) {
  const data = await api('/api/users');
  usersCache = { users: data.users || [], groups: data.groups || [] };

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12">
        <div class="card-head">
          <div><h3>用户列表</h3><span class="hint">在列表中管理用户账号权限</span></div>
          <span class="hint" id="users-count">共 ${usersCache.users.length} 个用户</span>
        </div>
        <div class="row users-toolbar">
          <input id="users-search" placeholder="搜索用户名 / 用户组…" autocomplete="off">
          <button id="users-refresh" class="btn ghost sm">刷新</button>
          <button id="users-groups" class="btn ghost sm">用户组设置</button>
          <button id="users-add" class="btn primary sm">添加用户</button>
        </div>
        <div class="table-wrap">
          <table class="users-table">
            <thead><tr><th>用户名</th><th>所属组</th><th>SSH 登录</th><th>描述</th><th class="num">UID</th><th></th></tr></thead>
            <tbody id="users-body"></tbody>
          </table>
        </div>
      </div>
    </div>`;

  renderUsers('');
  $('#users-search').oninput = (e) => renderUsers(e.target.value.trim().toLowerCase());
  $('#users-refresh').onclick = () => navigate('users', true);
  $('#users-groups').onclick = openGroupSettings;
  $('#users-add').onclick = openAddUser;
}

function renderUsers(query) {
  const body = $('#users-body');
  if (!body) return;
  const showSystem = S.settings.showSystemUsers !== false;
  const list = usersCache.users.filter((u) => {
    if (!showSystem && u.system && u.name !== 'root') return false;
    if (!query) return true;
    return `${u.name} ${u.group} ${u.description || ''}`.toLowerCase().includes(query);
  });
  const count = $('#users-count');
  if (count) {
    const total = usersCache.users.length;
    count.textContent = list.length === total ? `共 ${total} 个用户` : `显示 ${list.length} / 共 ${total} 个用户`;
    if (!showSystem) count.textContent += '（已隐藏系统账号）';
  }
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="6"><div class="empty">没有匹配的用户</div></td></tr>`;
    return;
  }
  body.innerHTML = list.map((u) => {
    const isRoot = u.name === 'root';
    const desc = u.description || '—';
    return `<tr>
      <td><span class="mono strong">${esc(u.name)}</span>${u.system ? ' ' + pill('neutral', '系统') : ''}</td>
      <td class="mono">${esc(u.group)}</td>
      <td>${isRoot
        ? pill('ok', '允许登录') + '<span class="muted tiny"> 固定</span>'
        : `<button class="toggle ${u.canLogin ? 'on' : ''}" data-login="${esc(u.name)}" data-enable="${u.canLogin ? '0' : '1'}" aria-pressed="${u.canLogin}"><i></i></button>
           <span class="muted tiny">${u.canLogin ? '允许登录' : '禁止登录'}</span>`}</td>
      <td class="muted">${esc(desc)}</td>
      <td class="num mono">${u.uid}</td>
      <td class="actions">
        <button class="btn tiny" data-password="${esc(u.name)}">改密</button>
        <button class="btn tiny" data-edit="${esc(u.name)}">编辑</button>
        ${u.system || isRoot ? '' : `<button class="btn tiny danger-ghost" data-delete="${esc(u.name)}">删除</button>`}
      </td>
    </tr>`;
  }).join('');

  $$('[data-login]', body).forEach((btn) => {
    btn.onclick = () => toggleLogin(btn.dataset.login, btn.dataset.enable === '1');
  });
  $$('[data-password]', body).forEach((btn) => {
    btn.onclick = () => openPassword(btn.dataset.password);
  });
  $$('[data-edit]', body).forEach((btn) => {
    btn.onclick = () => openEditUser(btn.dataset.edit);
  });
  $$('[data-delete]', body).forEach((btn) => {
    btn.onclick = () => deleteUser(btn.dataset.delete);
  });
}

function groupOptions(selected) {
  return usersCache.groups
    .map((g) => `<option value="${esc(g.name)}" ${g.name === selected ? 'selected' : ''}>${esc(g.name)} (${g.gid})</option>`)
    .join('');
}

function userByName(name) {
  return usersCache.users.find((u) => u.name === name);
}

async function toggleLogin(name, enable) {
  const target = userByName(name);
  if (!target) return;
  const action = enable ? '允许' : '禁止';
  if (!enable && !confirm(`确定禁止 ${name} 通过 SSH 登录吗？现有会话不会被立即断开。`)) return;
  try {
    const res = await api('/api/users/login', { method: 'POST', body: { name, enable } });
    noticeOf(res, `已${action}登录`);
    navigate('users', true);
  } catch (err) {
    toast('error', `${action}登录失败`, err.message);
  }
}

function openAddUser() {
  const m = modal({
    title: '添加用户',
    body: `<div class="form-grid">
      <label class="field"><span>用户名</span><input id="nu-name" placeholder="字母开头，至少 3 位" autocomplete="off"></label>
      <label class="field"><span>密码</span><input id="nu-password" type="password" placeholder="字母开头，至少 8 位" autocomplete="new-password"></label>
      <label class="field"><span>所属组</span><select id="nu-group"><option value="">默认（与用户名同名）</option>${groupOptions('')}</select></label>
      <label class="field"><span>描述</span><input id="nu-desc" maxlength="60" placeholder="选填"></label>
      <label class="check"><input type="checkbox" id="nu-login" checked> 允许 SSH 登录（使用 /bin/bash）</label>
    </div>`,
    footer: [],
  });
  const cancel = document.createElement('button');
  cancel.className = 'btn ghost';
  cancel.textContent = '取消';
  cancel.onclick = m.close;
  const submit = document.createElement('button');
  submit.className = 'btn primary';
  submit.textContent = '创建用户';
  submit.onclick = async () => {
    const name = $('#nu-name').value.trim();
    const password = $('#nu-password').value;
    const group = $('#nu-group').value;
    const description = $('#nu-desc').value.trim();
    if (!/^[A-Za-z][A-Za-z0-9_-]{2,31}$/.test(name)) return toast('warn', '用户名不合法', '必须以字母开头，3-32 位，仅限字母、数字、下划线和连字符。');
    if (password.length < 8 || !/^[A-Za-z]/.test(password)) return toast('warn', '密码不合法', '至少 8 位，且必须以字母开头。');
    busy(submit, true, '创建中…');
    try {
      const res = await api('/api/users/add', {
        method: 'POST',
        body: { name, password, group, description, canLogin: $('#nu-login').checked },
      });
      noticeOf(res, '用户已创建');
      m.close();
      navigate('users', true);
    } catch (err) {
      toast('error', '创建失败', err.message);
      busy(submit, false);
    }
  };
  m.wrap.querySelector('.modal-foot').append(cancel, submit);
}

function openPassword(name) {
  const m = modal({
    title: `修改密码 · ${name}`,
    body: `<label class="field"><span>新密码</span><input id="nu-password" type="password" placeholder="字母开头，至少 8 位" autocomplete="new-password"></label>`,
    footer: [],
  });
  const cancel = document.createElement('button');
  cancel.className = 'btn ghost';
  cancel.textContent = '取消';
  cancel.onclick = m.close;
  const submit = document.createElement('button');
  submit.className = 'btn primary';
  submit.textContent = '保存密码';
  submit.onclick = async () => {
    const password = $('#nu-password').value;
    if (password.length < 8 || !/^[A-Za-z]/.test(password)) return toast('warn', '密码不合法', '至少 8 位，且必须以字母开头。');
    busy(submit, true, '保存中…');
    try {
      const res = await api('/api/users/password', { method: 'POST', body: { name, password } });
      noticeOf(res, '密码已修改');
      m.close();
    } catch (err) {
      toast('error', '修改失败', err.message);
      busy(submit, false);
    }
  };
  m.wrap.querySelector('.modal-foot').append(cancel, submit);
}

function openEditUser(name) {
  const user = userByName(name);
  if (!user) return;
  const m = modal({
    title: `编辑用户 · ${name}`,
    body: `<div class="form-grid">
      <label class="field"><span>描述</span><input id="eu-desc" maxlength="60" value="${esc(user.description)}"></label>
      <label class="field"><span>所属组</span><select id="eu-group">${groupOptions(user.group)}</select></label>
    </div>`,
    footer: [],
  });
  const cancel = document.createElement('button');
  cancel.className = 'btn ghost';
  cancel.textContent = '取消';
  cancel.onclick = m.close;
  const submit = document.createElement('button');
  submit.className = 'btn primary';
  submit.textContent = '保存';
  submit.onclick = async () => {
    busy(submit, true, '保存中…');
    try {
      const res = await api('/api/users/update', {
        method: 'POST',
        body: { name, description: $('#eu-desc').value.trim(), group: $('#eu-group').value },
      });
      noticeOf(res, '用户已更新');
      m.close();
      navigate('users', true);
    } catch (err) {
      toast('error', '保存失败', err.message);
      busy(submit, false);
    }
  };
  m.wrap.querySelector('.modal-foot').append(cancel, submit);
}

async function deleteUser(name) {
  if (!confirm(`确定删除用户 ${name} 及其家目录吗？该操作不可撤销。`)) return;
  try {
    const res = await api('/api/users/delete', { method: 'POST', body: { name, force: false } });
    noticeOf(res, '用户已删除');
    navigate('users', true);
  } catch (err) {
    toast('error', '删除失败', err.message);
  }
}

function openGroupSettings() {
  const m = modal({
    title: '用户组设置',
    wide: true,
    body: `<div class="row"><input id="ng-name" placeholder="新用户组名称，字母或下划线开头"><button id="ng-add" class="btn primary sm">添加用户组</button></div>
      <div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>用户组</th><th class="num">GID</th></tr></thead>
      <tbody id="ng-body">${usersCache.groups.map((g) => `<tr><td class="mono">${esc(g.name)}</td><td class="num">${g.gid}</td></tr>`).join('')}</tbody></table></div>`,
    footer: [],
  });
  const close = document.createElement('button');
  close.className = 'btn ghost';
  close.textContent = '关闭';
  close.onclick = m.close;
  m.wrap.querySelector('.modal-foot').append(close);
  $('#ng-add').onclick = async () => {
    const name = $('#ng-name').value.trim();
    if (!/^[A-Za-z_][A-Za-z0-9_-]{0,31}$/.test(name)) return toast('warn', '用户组不合法', '必须以字母或下划线开头，最多 32 位。');
    const btn = $('#ng-add');
    busy(btn, true, '添加中…');
    try {
      const res = await api('/api/users/group', { method: 'POST', body: { name } });
      noticeOf(res, '用户组已创建');
      m.close();
      navigate('users', true);
    } catch (err) {
      toast('error', '创建失败', err.message);
      busy(btn, false);
    }
  };
}

/* ---------------------------------------------------------------- Fail2ban */

async function loadFail2ban(epoch = S.epoch) {
  const data = await api('/api/fail2ban');
  const st = data.status;

  const jailRows = st && st.jails.length ? st.jails.map((j) => `
    <tr>
      <td><span class="mono">${esc(j.jail)}</span></td>
      <td class="num">${j.currentlyFailed}</td>
      <td class="num">${j.totalFailed}</td>
      <td class="num">${j.currentlyBanned}</td>
      <td class="num">${j.totalBanned}</td>
      <td>${j.bannedIps.length ? j.bannedIps.slice(0, 3).map((ip) => `<span class="mono">${esc(ip)}</span>`).join('、') + (j.bannedIps.length > 3 ? ' …' : '') : '—'}</td>
      <td class="actions">
        <button class="btn tiny" data-jail-manage="${esc(j.jail)}">管理</button>
        <button class="btn tiny danger-ghost" data-jail-clear="${esc(j.jail)}">全部解封</button>
      </td>
    </tr>`).join('') : '';

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12">
        <div class="card-head">
          <h3>${st ? (st.installed ? (st.running ? pill('ok', '运行中') : pill('warn', '未运行')) : pill('bad', '未安装')) : pill('warn', '读取失败')}
            ${st && st.version ? `<span class="muted tiny">v${esc(st.version)}</span>` : ''}</h3>
          <span class="hint">${st && st.serviceUnit ? `服务单元：<span class="mono">${esc(st.serviceUnit)}</span>` : ''}</span>
        </div>
        ${(st && st.warnings && st.warnings.length) ? `<div class="stack" style="margin-bottom:12px">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
        ${st && st.whitelistIn ? `<p class="muted tiny" style="margin-bottom:10px">白名单来源：<span class="mono">${esc(st.whitelistIn)}</span></p>` : ''}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Jail</th><th class="num">当前失败</th><th class="num">累计失败</th><th class="num">当前封禁</th><th class="num">累计封禁</th><th>封禁 IP</th><th></th></tr></thead>
            <tbody>${jailRows || `<tr><td colspan="7"><div class="empty">${st && st.installed ? '没有启用中的 jail' : 'fail2ban 未安装或未运行'}</div></td></tr>`}</tbody>
          </table>
        </div>
        ${st && st.jails.length ? `<p class="muted tiny" style="margin-top:10px">提示：Docker 容器的 jail 可能显示在宿主机之外，需在容器内单独管理。</p>` : ''}
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>封禁 IP</h3></div>
        <div class="row">
          <input id="f2b-jail" placeholder="jail 名称，如 sshd" list="f2b-jail-list">
          <datalist id="f2b-jail-list">${st ? st.jails.map((j) => `<option value="${esc(j.jail)}">`).join('') : ''}</datalist>
          <input id="f2b-ip" placeholder="IP 地址">
          <button id="f2b-ban" class="btn danger">封禁</button>
        </div>
        <p class="muted tiny" style="margin-top:8px">封禁使用 fail2ban-client set &lt;jail&gt; banip；封禁后立即生效。</p>
      </div>

      <div class="card col-6">
        <div class="card-head"><h3>白名单（ignoreip）</h3></div>
        <div class="row">
          <input id="f2b-wl" placeholder="IP 或 CIDR">
          <button id="f2b-wl-add" class="btn primary">添加</button>
        </div>
        <div class="row" style="flex-wrap:wrap;margin-top:12px">
          ${st && st.whitelist.length ? st.whitelist.map((ip) => `<span class="pill neutral" style="gap:8px">${esc(ip)}<button class="icon-btn" data-wl-remove="${esc(ip)}" title="移除" style="padding:0 2px;font-size:14px">×</button></span>`).join('') : '<span class="muted tiny">白名单为空</span>'}
        </div>
        <p class="muted tiny" style="margin-top:10px">白名单写入 fail2ban 的 ignoreip，并在重启后保留。</p>
      </div>
    </div>`;

  $('#f2b-ban').onclick = async (e) => {
    const jail = $('#f2b-jail').value.trim();
    const ip = $('#f2b-ip').value.trim();
    if (!jail || !ip) return toast('warn', '信息不完整', '请填写 jail 与 IP。');
    const btn = e.currentTarget;
    busy(btn, true, '封禁中…');
    try {
      const res = await api('/api/fail2ban/ban', { method: 'POST', body: { jail, ip } });
      noticeOf(res, '封禁完成');
      navigate('fail2ban', true);
    } catch (err) {
      toast('error', '封禁失败', err.message);
      busy(btn, false);
    }
  };

  $('#f2b-wl-add').onclick = async (e) => {
    const ip = $('#f2b-wl').value.trim();
    if (!ip) return toast('warn', '请填写 IP', '');
    const btn = e.currentTarget;
    busy(btn, true, '添加中…');
    try {
      const res = await api('/api/fail2ban/whitelist', { method: 'POST', body: { ip, action: 'add' } });
      noticeOf(res, '白名单更新完成');
      navigate('fail2ban', true);
    } catch (err) {
      toast('error', '添加失败', err.message);
      busy(btn, false);
    }
  };

  $$('#view [data-wl-remove]').forEach((btn) => {
    btn.onclick = async () => {
      const ip = btn.dataset.wlRemove;
      try {
        const res = await api('/api/fail2ban/whitelist', { method: 'POST', body: { ip, action: 'remove' } });
        noticeOf(res, '白名单更新完成');
        navigate('fail2ban', true);
      } catch (err) {
        toast('error', '移除失败', err.message);
      }
    };
  });

  $$('#view [data-jail-clear]').forEach((btn) => {
    btn.onclick = async () => {
      const jail = btn.dataset.jailClear;
      if (!confirm(`确定解封 ${jail} 中的全部 IP 吗？`)) return;
      try {
        const res = await api('/api/fail2ban/unban-all', { method: 'POST', body: { jail } });
        noticeOf(res, '批量解封完成');
        navigate('fail2ban', true);
      } catch (err) {
        toast('error', '操作失败', err.message);
      }
    };
  });

  $$('#view [data-jail-manage]').forEach((btn) => {
    btn.onclick = () => manageJail(btn.dataset.jailManage, st);
  });

  const refresh = document.createElement('button');
  refresh.className = 'btn ghost sm';
  refresh.textContent = '刷新';
  refresh.onclick = () => navigate('fail2ban', true);
  $('#top-actions').appendChild(refresh);
}

function manageJail(jailName, st) {
  const jail = (st.jails || []).find((j) => j.jail === jailName);
  if (!jail) return;
  const body = document.createElement('div');
  body.innerHTML = `
    <div class="grid">
      <div class="col-12">
        <h4 style="margin-bottom:8px">当前封禁（${jail.currentlyBanned}）</h4>
        <div class="row" style="flex-wrap:wrap;gap:8px">
          ${jail.bannedIps.length
            ? jail.bannedIps.map((ip) => `<span class="pill bad" style="gap:8px">${esc(ip)}<button class="icon-btn" data-unban="${esc(ip)}" style="padding:0 2px;font-size:14px" title="解封">×</button></span>`).join('')
            : '<span class="muted tiny">没有封禁中的 IP</span>'}
        </div>
      </div>
      <div class="col-12">
        <h4 style="margin:14px 0 8px">策略参数</h4>
        <div class="row">
          <select id="param-name" style="max-width:200px">
            <option value="bantime">bantime</option>
            <option value="findtime">findtime</option>
            <option value="maxretry">maxretry</option>
          </select>
          <input id="param-value" placeholder="值，如 1h / 600 / 5">
          <button id="param-save" class="btn primary">保存</button>
        </div>
        <p class="muted tiny" style="margin-top:8px">当前值：${Object.entries(jail.params || {}).map(([k, v]) => `${esc(k)}=${esc(v)}`).join('；') || '—'}</p>
      </div>
    </div>`;

  const m = modal({ title: `Jail · ${jailName}`, body, wide: false });
  body.querySelectorAll('[data-unban]').forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await api('/api/fail2ban/unban', { method: 'POST', body: { jail: jailName, ip: btn.dataset.unban } });
        noticeOf(res, '解封完成');
        m.close();
        navigate('fail2ban', true);
      } catch (err) {
        toast('error', '解封失败', err.message);
      }
    };
  });
  $('#param-save', body).onclick = async (e) => {
    const param = $('#param-name', body).value;
    const value = $('#param-value', body).value.trim();
    if (!value) return toast('warn', '请填写参数值', '');
    busy(e.currentTarget, true, '保存中…');
    try {
      const res = await api('/api/fail2ban/param', { method: 'POST', body: { jail: jailName, param, value } });
      noticeOf(res, '参数调整完成');
      m.close();
      navigate('fail2ban', true);
    } catch (err) {
      toast('error', '保存失败', err.message);
      busy(e.currentTarget, false);
    }
  };
}

/* ---------------------------------------------------------------- 防火墙 */

async function loadFirewall(epoch = S.epoch) {
  const data = await api('/api/firewall');
  const st = data.status;

  const ruleRows = (rules, actionLabel) => rules.length ? rules.map((r) => `
    <tr>
      <td><span class="mono">${esc(r.ip)}</span></td>
      <td>${esc(r.target || '—')}</td>
      <td>${esc(r.action || actionLabel)}</td>
      <td>${esc(r.source || '—')}</td>
      <td>${r.permanent ? pill('ok', '持久') : pill('neutral', '临时')}</td>
      <td class="actions"><button class="btn tiny danger-ghost" data-${actionLabel === 'block' ? 'unblock' : 'disallow'}="${esc(r.ip)}">${actionLabel === 'block' ? '解除封禁' : '取消放行'}</button></td>
    </tr>`).join('') : '';

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12">
        <div class="card-head">
          <h3>${st ? (st.active ? pill('ok', st.kind) : pill('neutral', st.kind || '未启用')) : pill('warn', '读取失败')}
            <span class="muted tiny">${esc(st ? st.details || '' : '')}</span></h3>
          <span class="hint">${esc(st ? st.persistHint || '' : '')}</span>
        </div>
        ${(st && st.warnings && st.warnings.length) ? `<div class="stack">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
        <div class="grid" style="margin-top:4px">
          <div class="col-12">
            <h4 style="margin-bottom:8px">封禁规则（${st ? st.blocked.length : 0}）</h4>
            <div class="table-wrap">
              <table>
                <thead><tr><th>IP / 网段</th><th>目标</th><th>动作</th><th>来源</th><th>持久化</th><th></th></tr></thead>
                <tbody>${ruleRows(st ? st.blocked : [], 'block') || '<tr><td colspan="6"><div class="empty">没有封禁规则</div></td></tr>'}</tbody>
              </table>
            </div>
          </div>
          <div class="col-12" style="margin-top:14px">
            <h4 style="margin-bottom:8px">放行规则（${st ? st.allowed.length : 0}）</h4>
            <div class="table-wrap">
              <table>
                <thead><tr><th>IP / 网段</th><th>目标</th><th>动作</th><th>来源</th><th>持久化</th><th></th></tr></thead>
                <tbody>${ruleRows(st ? st.allowed : [], 'allow') || '<tr><td colspan="6"><div class="empty">没有放行规则</div></td></tr>'}</tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      <div class="card col-4">
        <div class="card-head"><h3>封禁 IP</h3></div>
        <div class="stack">
          <input id="fw-block-ip" placeholder="IP 或 CIDR">
          <button id="fw-block" class="btn danger">立即封禁</button>
        </div>
      </div>

      <div class="card col-4">
        <div class="card-head"><h3>放行 IP</h3></div>
        <div class="stack">
          <input id="fw-allow-ip" placeholder="IP 或 CIDR">
          <button id="fw-allow" class="btn primary">加入放行</button>
        </div>
      </div>

      <div class="card col-4">
        <div class="card-head"><h3>开放端口</h3></div>
        <div class="stack">
          <input id="fw-port" type="number" min="1" max="65535" placeholder="端口号">
          <button id="fw-open" class="btn">开放端口</button>
        </div>
        <p class="muted tiny" style="margin-top:8px">按当前防火墙类型使用 firewall-cmd / ufw / iptables 开放。</p>
      </div>
    </div>`;

  const run = async (btn, path, body, title) => {
    busy(btn, true, '处理中…');
    try {
      const res = await api(path, { method: 'POST', body });
      noticeOf(res, title);
      navigate('firewall', true);
    } catch (err) {
      toast('error', `${title}失败`, err.message);
      busy(btn, false);
    }
  };

  $('#fw-block').onclick = (e) => {
    const ip = $('#fw-block-ip').value.trim();
    if (!ip) return toast('warn', '请填写 IP', '');
    run(e.currentTarget, '/api/firewall/block', { ip }, '封禁');
  };
  $('#fw-allow').onclick = (e) => {
    const ip = $('#fw-allow-ip').value.trim();
    if (!ip) return toast('warn', '请填写 IP', '');
    run(e.currentTarget, '/api/firewall/allow', { ip }, '放行');
  };
  $('#fw-open').onclick = (e) => {
    const port = Number($('#fw-port').value);
    if (!port || port < 1 || port > 65535) return toast('warn', '端口无效', '');
    run(e.currentTarget, '/api/firewall/port', { port }, '开放端口');
  };

  $$('#view [data-unblock]').forEach((btn) => {
    btn.onclick = () => run(btn, '/api/firewall/unblock', { ip: btn.dataset.unblock }, '解除封禁');
  });
  $$('#view [data-disallow]').forEach((btn) => {
    btn.onclick = () => run(btn, '/api/firewall/disallow', { ip: btn.dataset.disallow }, '取消放行');
  });

  const refresh = document.createElement('button');
  refresh.className = 'btn ghost sm';
  refresh.textContent = '刷新';
  refresh.onclick = () => navigate('firewall', true);
  $('#top-actions').appendChild(refresh);
}

/* ---------------------------------------------------------------- 文件管理 */

const sftpState = { path: '' };

async function loadSftp(epoch = S.epoch) {
  const path = sftpState.path || '';
  const data = await api(`/api/sftp/list?path=${encodeURIComponent(path)}`);
  sftpState.path = data.path;

  const rows = (data.entries || []).map((entry) => {
    const icon = entry.isDir ? '📁' : '📄';
    return `
      <tr data-path="${esc(entry.path)}" data-dir="${entry.isDir ? '1' : '0'}">
        <td>
          <div class="file-name">
            <span class="ico">${icon}</span>
            ${entry.isDir
              ? `<a href="#" data-enter="${esc(entry.path)}">${esc(entry.name)}/</a>`
              : `<a href="#" data-view="${esc(entry.path)}">${esc(entry.name)}</a>`}
          </div>
        </td>
        <td class="num">${entry.isDir ? '—' : fmtSize(entry.size)}</td>
        <td>${esc(entry.mode || '')}</td>
        <td>${fmtTime(entry.modTime)}</td>
        <td class="actions">
          ${entry.isDir ? '' : `<button class="btn tiny ghost" data-download="${esc(entry.path)}">下载</button>`}
          ${entry.isDir ? '' : `<button class="btn tiny ghost" data-edit="${esc(entry.path)}">编辑</button>`}
          <button class="btn tiny ghost" data-rename="${esc(entry.path)}" data-name="${esc(entry.name)}">重命名</button>
          <button class="btn tiny danger-ghost" data-delete="${esc(entry.path)}" data-dir="${entry.isDir ? '1' : '0'}" data-name="${esc(entry.name)}">删除</button>
        </td>
      </tr>`;
  }).join('');

  const crumbs = (data.crumbs || []).map((c, i) => `
    ${i ? '<span class="sep">/</span>' : ''}
    <a href="#" data-enter="${esc(c.path)}">${esc(c.name)}</a>`).join('');

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="card">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:12px">
        <div class="crumbs">${crumbs}</div>
        <div class="row">
          <input id="sftp-path" value="${esc(data.path)}" class="mono" style="min-width:280px" placeholder="/绝对路径">
          <button id="sftp-go" class="btn sm">跳转</button>
          <button id="sftp-refresh" class="btn ghost sm">刷新</button>
        </div>
      </div>
      <div class="row" style="margin-top:12px;flex-wrap:wrap">
        <label class="btn sm ghost" style="cursor:pointer">上传文件
          <input id="sftp-file" type="file" class="hidden">
        </label>
        <label class="check"><input type="checkbox" id="sftp-overwrite"> 覆盖同名文件</label>
        <button id="sftp-mkdir" class="btn sm ghost">新建文件夹</button>
        <button id="sftp-test" class="btn sm ghost">测试 SFTP 会话</button>
        <span class="muted tiny" id="sftp-hint">${(data.entries || []).length} 个条目</span>
      </div>
      <div class="table-wrap" style="margin-top:12px">
        <table>
          <thead><tr><th>名称</th><th class="num">大小</th><th>权限</th><th>修改时间</th><th></th></tr></thead>
          <tbody>${rows || '<tr><td colspan="5"><div class="empty">空目录</div></td></tr>'}</tbody>
        </table>
      </div>
      <div class="dropzone" id="dropzone" style="margin-top:12px">拖放文件到此处上传到当前目录</div>
      <p class="muted tiny" style="margin-top:10px">双击/点击文件名可进入目录或预览；上传单文件上限 100 MiB，在线编辑上限 256 KiB。</p>
    </div>`;

  const open = (path) => {
    sftpState.path = path;
    $('#view').querySelector('.card')?.classList.add('hidden');
    viewLoading();
    loadSftp().catch((err) => {
      if (epoch !== S.epoch) return;
      $('#view').innerHTML = banner('bad', '无法打开目录', err.message);
    });
  };

  $$('#view [data-enter]').forEach((a) => {
    a.onclick = (e) => { e.preventDefault(); open(a.dataset.enter); };
  });
  $$('#view [data-view]').forEach((a) => {
    a.onclick = (e) => { e.preventDefault(); previewFile(a.dataset.view); };
  });
  $$('#view [data-edit]').forEach((b) => {
    b.onclick = () => editFile(b.dataset.edit);
  });
  $$('#view [data-download]').forEach((b) => {
    b.onclick = () => {
      const link = document.createElement('a');
      link.href = `/api/sftp/download?path=${encodeURIComponent(b.dataset.download)}`;
      link.download = '';
      document.body.appendChild(link);
      link.click();
      link.remove();
    };
  });
  $$('#view [data-rename]').forEach((b) => {
    b.onclick = () => renameFile(b.dataset.rename, b.dataset.name);
  });
  $$('#view [data-delete]').forEach((b) => {
    b.onclick = () => deletePath(b.dataset.delete, b.dataset.dir === '1', b.dataset.name);
  });

  $('#sftp-go').onclick = () => {
    const value = $('#sftp-path').value.trim();
    if (!value) return;
    open(value);
  };
  $('#sftp-path').onkeydown = (e) => { if (e.key === 'Enter') $('#sftp-go').click(); };
  $('#sftp-refresh').onclick = () => open(sftpState.path);
  $('#sftp-test').onclick = async (e) => {
    const btn = e.currentTarget;
    busy(btn, true, '测试中…');
    try {
      const res = await api('/api/sftp/test', { method: 'POST' });
      noticeOf(res, 'SFTP 正常');
    } catch (err) {
      toast('error', 'SFTP 测试失败', err.message);
    } finally {
      busy(btn, false);
    }
  };
  $('#sftp-mkdir').onclick = () => mkdir(sftpState.path);
  $('#sftp-file').onchange = (e) => {
    const file = e.target.files[0];
    if (file) uploadFile(file, sftpState.path);
    e.target.value = '';
  };
  const dz = $('#dropzone');
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add('drag'); };
  dz.ondragleave = () => dz.classList.remove('drag');
  dz.ondrop = (e) => {
    e.preventDefault();
    dz.classList.remove('drag');
    const file = e.dataTransfer.files[0];
    if (file) uploadFile(file, sftpState.path);
  };

  const uploadBtn = document.createElement('span');
  uploadBtn.className = 'muted tiny';
  $('#top-actions').appendChild(uploadBtn);
}

async function uploadFile(file, dir) {
  if (file.size > 100 * 1024 * 1024) return toast('error', '文件过大', '单文件上限 100 MiB。');
  const form = new FormData();
  form.append('path', dir);
  if ($('#sftp-overwrite') && $('#sftp-overwrite').checked) form.append('overwrite', 'on');
  form.append('file', file, file.name);
  const t = toast('info', '开始上传', `${file.name}（${fmtSize(file.size)}）`);
  try {
    const res = await api('/api/sftp/upload', { method: 'POST', form });
    noticeOf(res, '上传成功');
    loadSftp();
  } catch (err) {
    toast('error', '上传失败', err.message);
    if (t) t.remove();
  }
}

async function mkdir(dir) {
  const name = prompt('新文件夹名称');
  if (!name) return;
  try {
    const res = await api('/api/sftp/mkdir', { method: 'POST', body: { path: dir, name } });
    noticeOf(res, '文件夹已创建');
    loadSftp();
  } catch (err) {
    toast('error', '创建失败', err.message);
  }
}

async function renameFile(path, oldName) {
  const name = prompt('新名称', oldName);
  if (!name || name === oldName) return;
  try {
    const res = await api('/api/sftp/rename', { method: 'POST', body: { path, name } });
    noticeOf(res, '重命名完成');
    loadSftp();
  } catch (err) {
    toast('error', '重命名失败', err.message);
  }
}

async function deletePath(path, isDir, name) {
  const tip = isDir ? `确定递归删除目录 ${name} 及其全部内容吗？` : `确定删除文件 ${name} 吗？`;
  if (!confirm(tip)) return;
  try {
    const res = await api('/api/sftp/delete', { method: 'POST', body: { path, recursive: isDir } });
    noticeOf(res, '删除完成');
    loadSftp();
  } catch (err) {
    toast('error', '删除失败', err.message);
  }
}

async function previewFile(path) {
  const body = document.createElement('div');
  body.innerHTML = '<div class="skeleton" style="width:60%"></div>';
  const m = modal({ title: path, body, wide: true, footer: [] });
  try {
    const data = await api(`/api/sftp/view?path=${encodeURIComponent(path)}`);
    const p = data.preview;
    body.innerHTML = `
      <div class="editor-meta">
        <span class="muted tiny">${fmtSize(p.size)} · ${esc(p.mode || '')} · ${fmtTime(p.modTime)}</span>
        <span>${p.binary ? pill('warn', '二进制文件') : ''} ${p.truncated ? pill('warn', '预览已截断') : ''} ${p.tooLarge ? pill('warn', '文件过大') : ''}</span>
      </div>
      <pre class="terminal-body mono" style="max-height:60vh;border:1px solid var(--border);border-radius:8px">${esc(p.text)}</pre>`;
    if (data.canEdit) {
      const btn = document.createElement('button');
      btn.className = 'btn primary';
      btn.textContent = '编辑此文件';
      btn.onclick = () => { m.close(); editFile(path); };
      m.wrap.querySelector('.modal-foot').appendChild(btn);
    } else {
      const note = document.createElement('span');
      note.className = 'muted tiny';
      note.textContent = '该文件不支持在线编辑（二进制或超过限制）。';
      m.wrap.querySelector('.modal-foot').appendChild(note);
    }
  } catch (err) {
    body.innerHTML = banner('bad', '预览失败', err.message);
  }
}

async function editFile(path) {
  const body = document.createElement('div');
  body.innerHTML = '<div class="skeleton" style="width:60%"></div>';
  const m = modal({ title: `编辑 · ${path}`, body, wide: true, footer: [] });
  let text = '';
  try {
    const data = await api(`/api/sftp/view?path=${encodeURIComponent(path)}`);
    if (!data.canEdit) {
      body.innerHTML = banner('warn', '不可编辑', '该文件为二进制、已截断或超过 256 KiB 上限。');
      return;
    }
    text = data.preview.text;
    body.innerHTML = `
      <div class="editor-meta">
        <span class="muted tiny">${fmtSize(data.preview.size)} · ${esc(data.preview.mode || '')}</span>
        <span class="muted tiny">上限 ${fmtSize(data.editLimit)}</span>
      </div>
      <textarea id="editor" spellcheck="false">${esc(text)}</textarea>`;
    const ta = $('#editor', body);
    const save = document.createElement('button');
    save.className = 'btn primary';
    save.textContent = '保存';
    save.onclick = async () => {
      busy(save, true, '保存中…');
      try {
        const res = await api('/api/sftp/save', { method: 'POST', body: { path, content: ta.value } });
        noticeOf(res, '保存成功');
        m.close();
        loadSftp();
      } catch (err) {
        toast('error', '保存失败', err.message);
        busy(save, false);
      }
    };
    const cancel = document.createElement('button');
    cancel.className = 'btn ghost';
    cancel.textContent = '取消';
    cancel.onclick = m.close;
    m.wrap.querySelector('.modal-foot').append(save, cancel);
  } catch (err) {
    body.innerHTML = banner('bad', '读取失败', err.message);
  }
}

/* ---------------------------------------------------------------- 终端 */

const termState = { lines: [], history: [], cursor: 0 };

async function loadTerminal(epoch = S.epoch) {
  const target = S.connection ? S.connection.target : '';
  if (epoch !== S.epoch) return;
  $('#view').innerHTML = `
    <div class="terminal">
      <div class="terminal-head">
        <span>命令终端 · <span class="mono">${esc(target)}</span></span>
        <span class="row">
          <span class="muted tiny">单条命令 · 超时 30s · 输出上限 128 KiB</span>
          <button id="term-clear" class="btn tiny ghost">清空</button>
        </span>
      </div>
      <pre id="term-body" class="terminal-body"></pre>
      <form id="term-form" class="terminal-in">
        <span class="prompt">$</span>
        <input id="term-input" autocomplete="off" spellcheck="false" placeholder="输入命令后回车，例如：systemctl status ssh">
        <button class="btn primary sm" id="term-run">执行</button>
      </form>
    </div>`;

  const body = $('#term-body');
  const render = () => {
    body.textContent = termState.lines.join('\n');
    body.scrollTop = body.scrollHeight;
  };
  if (!termState.lines.length) {
    termState.lines.push(`GuardShell 终端 · ${target}\n提示：命令以当前登录用户身份执行；需要 root 的操作请使用 sudo。`);
  }
  render();

  $('#term-clear').onclick = () => { termState.lines = []; render(); };

  const input = $('#term-input');
  const form = $('#term-form');
  input.focus();
  input.onkeydown = (e) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (termState.history.length) {
        termState.cursor = Math.max(0, termState.cursor - 1);
        input.value = termState.history[termState.cursor] || '';
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      termState.cursor = Math.min(termState.history.length, termState.cursor + 1);
      input.value = termState.history[termState.cursor] || '';
    }
  };

  form.onsubmit = async (e) => {
    e.preventDefault();
    const command = input.value.trim();
    if (!command) return;
    termState.history.push(command);
    termState.cursor = termState.history.length;
    input.value = '';
    termState.lines.push(`\n$ ${command}`);
    render();
    const btn = $('#term-run');
    busy(btn, true, '执行中…');
    try {
      const res = await api('/api/terminal/run', { method: 'POST', body: { command } });
      termState.lines.push(res.output || '');
      if (res.truncated) termState.lines.push('（输出过长，已截断）');
      render();
    } catch (err) {
      termState.lines.push(`[错误] ${err.message}`);
      render();
    } finally {
      busy(btn, false);
      input.focus();
    }
  };
}

/* ---------------------------------------------------------------- 审计 */

/* ---------------------------------------------------------------- 软件设置 */

const PAGE_OPTIONS = [
  ['dashboard', '总览'],
  ['ssh', 'SSH 管理'],
  ['users', '用户管理'],
  ['fail2ban', 'Fail2ban'],
  ['firewall', '防火墙'],
  ['sftp', '文件管理'],
  ['terminal', '命令终端'],
  ['audit', '审计日志'],
];

async function loadSettings(epoch = S.epoch) {
  const data = await api('/api/settings');
  if (epoch !== S.epoch) return;
  renderSettings(data);
}

function renderSettings(data) {
  let draft = { ...DEFAULT_SETTINGS, ...(data.settings || {}) };
  S.paths = data.paths || S.paths;

  const kv = (label, value) => `<dt>${esc(label)}</dt><dd class="mono">${esc(value || '—')}</dd>`;
  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-8">
        <div class="card-head"><h3>界面外观</h3><span class="hint">保存后立即生效</span></div>
        <div class="setting-row">
          <div class="setting-label"><strong>主题</strong><p class="muted tiny">深色适合长时间运维；跟随系统会随 Windows 外观切换。</p></div>
          <div class="seg" id="set-theme">
            <button type="button" data-value="dark">深色</button>
            <button type="button" data-value="light">浅色</button>
            <button type="button" data-value="system">跟随系统</button>
          </div>
        </div>
        <div class="setting-row">
          <div class="setting-label"><strong>界面密度</strong><p class="muted tiny">紧凑模式压缩表格与卡片间距，一屏显示更多内容。</p></div>
          <div class="seg" id="set-density">
            <button type="button" data-value="comfortable">舒适</button>
            <button type="button" data-value="compact">紧凑</button>
          </div>
        </div>
        <div class="card-head" style="margin-top:18px"><h3>使用偏好</h3><span class="hint">仅影响本机控制台</span></div>
        <div class="setting-row">
          <div class="setting-label"><strong>默认打开页面</strong><p class="muted tiny">连接成功后自动进入的模块。</p></div>
          <select id="set-page" class="setting-select">
            ${PAGE_OPTIONS.map(([value, label]) => `<option value="${value}">${label}</option>`).join('')}
          </select>
        </div>
        <div class="setting-row">
          <div class="setting-label"><strong>指标刷新间隔</strong><p class="muted tiny">总览页 CPU / 内存 / 存储的自动采样频率。</p></div>
          <select id="set-interval" class="setting-select">
            ${[5, 8, 15, 30].map((n) => `<option value="${n}">${n} 秒</option>`).join('')}
          </select>
        </div>
        <div class="setting-row">
          <div class="setting-label"><strong>用户列表显示系统账号</strong><p class="muted tiny">关闭后只显示普通登录用户，root 仍会保留。</p></div>
          <label class="switch"><input type="checkbox" id="set-system"><i></i></label>
        </div>
        <div class="row end settings-actions">
          <button type="button" class="btn ghost" id="set-reset">恢复默认</button>
          <button type="button" class="btn primary" id="set-save">保存设置</button>
        </div>
      </div>
      <div class="card col-4">
        <div class="card-head"><h3>本机数据</h3><span class="hint">只读</span></div>
        <dl class="kv settings-paths">
          ${kv('版本', `GuardShell ${data.version || S.version}`)}
          ${kv('设置文件', S.paths.settings)}
          ${kv('连接配置', S.paths.profiles)}
          ${kv('审计日志', S.paths.audit)}
          ${kv('known_hosts', S.paths.knownHosts)}
        </dl>
        <p class="muted tiny settings-note">密码、私钥口令不会写入这些文件；设置文件权限为 0600。</p>
      </div>
    </div>`;

  const sync = () => {
    $$('#set-theme button').forEach((b) => b.classList.toggle('active', b.dataset.value === draft.theme));
    $$('#set-density button').forEach((b) => b.classList.toggle('active', b.dataset.value === draft.density));
    $('#set-page').value = draft.defaultPage || 'dashboard';
    $('#set-interval').value = String(draft.metricsInterval || 8);
    $('#set-system').checked = draft.showSystemUsers !== false;
  };
  sync();

  $$('#set-theme button').forEach((b) => {
    b.onclick = () => { draft.theme = b.dataset.value; sync(); };
  });
  $$('#set-density button').forEach((b) => {
    b.onclick = () => { draft.density = b.dataset.value; sync(); };
  });
  $('#set-page').onchange = (e) => { draft.defaultPage = e.target.value; };
  $('#set-interval').onchange = (e) => { draft.metricsInterval = Number(e.target.value); };
  $('#set-system').onchange = (e) => { draft.showSystemUsers = e.target.checked; };

  $('#set-save').onclick = async () => {
    const button = $('#set-save');
    busy(button, true, '保存中…');
    try {
      const res = await api('/api/settings', { method: 'POST', body: draft });
      applySettings(res.settings);
      S.paths = res.paths || S.paths;
      noticeOf(res, '设置已保存');
    } catch (err) {
      toast('error', '保存设置失败', err.message);
    } finally {
      busy(button, false);
    }
  };

  $('#set-reset').onclick = async () => {
    if (!confirm('恢复默认设置？主题、密度、默认页面与刷新间隔都会重置。')) return;
    const button = $('#set-reset');
    busy(button, true, '重置中…');
    try {
      const res = await api('/api/settings/reset', { method: 'POST' });
      draft = { ...DEFAULT_SETTINGS, ...(res.settings || {}) };
      applySettings(res.settings);
      sync();
      noticeOf(res, '已恢复默认设置');
    } catch (err) {
      toast('error', '恢复默认失败', err.message);
    } finally {
      busy(button, false);
    }
  };
}

/* ---------------------------------------------------------------- 审计日志 */

async function loadAudit(epoch = S.epoch) {
  const data = await api('/api/audit');
  const rows = (data.entries || []).map((e) => `
    <tr>
      <td class="mono" style="white-space:nowrap">${esc(e.time)}</td>
      <td><span class="mono">${esc(e.action)}</span></td>
      <td class="mono">${esc(e.target || '—')}</td>
      <td>${esc(e.user || '—')}</td>
      <td>${String(e.outcome || '').startsWith('失败') ? pill('bad', e.outcome) : pill('ok', e.outcome || '成功')}</td>
    </tr>`).join('');

  if (epoch !== S.epoch) return;

  $('#view').innerHTML = `
    <div class="card">
      <div class="card-head">
        <h3>最近 200 条记录</h3>
        <span class="hint">${data.connection ? `当前连接：<span class="mono">${esc(data.connection)}</span>` : '未连接'}</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>时间</th><th>操作</th><th>对象</th><th>用户</th><th>结果</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="5"><div class="empty">暂无审计记录</div></td></tr>'}</tbody>
        </table>
      </div>
      <p class="muted tiny" style="margin-top:10px">审计日志保存在本地配置目录；连接成功/失败、安全操作与文件操作都会记录。</p>
    </div>`;

  const refresh = document.createElement('button');
  refresh.className = 'btn ghost sm';
  refresh.textContent = '刷新';
  refresh.onclick = () => navigate('audit', true);
  $('#top-actions').appendChild(refresh);
}

/* ---------------------------------------------------------------- 启动 */

boot();
