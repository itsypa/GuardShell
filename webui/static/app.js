/* GuardShell 前端：单页控制台。
 * 与本地 axum 服务交互；所有写操作带 X-CSRF-Token。 */
'use strict';

// WebView2 注入脚本可能受 CSP 限制；这里用运行时能力兜底识别桌面壳。
(function markDesktop() {
  const desktop = !!(window.__GUARDSHELL_DESKTOP__ || (window.chrome && window.chrome.webview) || window.ipc);
  if (desktop) document.documentElement.classList.add('desktop');
})();

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const S = {
  csrf: '',
  version: '',
  connected: false,
  connection: null,
  profiles: [],
  serversTimer: null,
  defaultUser: '',
  knownHostsPath: '',
  route: '',
  pendingTrust: null,
  settings: { theme: 'dark', density: 'comfortable', defaultPage: 'dashboard', metricsInterval: 8, showSystemUsers: true },
  paths: {},
  serverQuery: '',
  serverGroup: '',
  modalMode: '',
  editingName: '',
  pendingSave: null,
  pendingEditOld: '',
  tab: 'servers',
  lastManageRoute: '',
  connectIntent: '',
};

const DEFAULT_SETTINGS = { theme: 'dark', density: 'comfortable', defaultPage: 'dashboard', metricsInterval: 8, showSystemUsers: true };

const ROUTES = {
  servers: { title: '服务器', sub: '保存的服务器与连接入口', load: loadServers },
  settings: { title: '设置', sub: '界面外观、默认页面与本机数据', load: loadSettings },
  about: { title: '关于', sub: '版本、技术栈与本机数据', load: loadAbout },
  dashboard: { title: '总览', sub: '资源占用与主机安全概况', load: loadDashboard },
  ssh: { title: 'SSH 管理', sub: '端口、ROOT 登录、认证方式与登录日志', load: loadSsh },
  users: { title: '用户管理', sub: '管理系统用户、用户组与登录权限', load: loadUsers },
  fail2ban: { title: 'Fail2ban', sub: '封禁记录、白名单与策略参数', load: loadFail2ban },
  firewall: { title: '防火墙', sub: '封禁 / 放行规则与端口开放', load: loadFirewall },
  sftp: { title: '文件管理', sub: '远端文件浏览、上传下载与在线编辑', load: loadSftp },
  terminal: { title: '命令终端', sub: '登录用户身份的内联终端，回车执行命令', load: loadTerminal },
  audit: { title: '审计日志', sub: '最近的连接与操作记录', load: loadAudit },
};

const MANAGEMENT_ROUTES = new Set([
  'dashboard', 'ssh', 'users', 'terminal', 'audit', 'fail2ban', 'firewall', 'sftp',
]);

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
    $('#app').classList.remove('hidden');
    openServerModal(null, 'add');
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
  if (!$('#connect-user').value) $('#connect-user').value = 'root';

  $('#app').classList.remove('hidden');
  if (S.connected) enterApp();
  else showLauncher();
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

function showLauncher() {
  closeServerModal(true);
  S.tab = 'servers';
  syncShell();
  navigate('servers', true);
}

function enterApp() {
  closeServerModal(true);
  $('#app').classList.remove('hidden');
  S.tab = 'server';
  syncShell();
  renderProfiles();
  const hash = (location.hash || '').replace(/^#\/?/, '');
  let route = ROUTES[hash] && MANAGEMENT_ROUTES.has(hash) ? hash : '';
  // 未指定页面或停留在总览时，使用“默认打开页面”设置。
  if (!route || route === 'dashboard') {
    const preferred = S.settings.defaultPage;
    route = MANAGEMENT_ROUTES.has(preferred) ? preferred : 'dashboard';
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

/** 同步标题栏、工作台标签与侧栏管理分组。 */
function syncShell() {
  const onServer = S.connected && S.tab === 'server';
  // 连接标签页只显示主机管理；服务器/设置/关于仅在“服务器”标签页显示。
  const workbench = $('#nav-workbench');
  if (workbench) workbench.classList.toggle('hidden', onServer);
  $('#nav-manage').classList.toggle('hidden', !onServer);
  const card = $('#conn-card');
  if (card) card.classList.toggle('hidden', !onServer);
  const serverTab = $('#tab-server');
  if (serverTab) serverTab.classList.toggle('hidden', !S.connected);
  if (serverTab) serverTab.classList.toggle('active', onServer);
  const serversTab = $('#tab-servers');
  if (serversTab) serversTab.classList.toggle('active', !onServer);
  const name = $('#tab-server-name');
  if (name) name.textContent = (S.connection && S.connection.label) || '服务器';
  updateConnBadge();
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
  if (!ROUTES[route]) route = S.connected ? 'dashboard' : 'servers';
  if (MANAGEMENT_ROUTES.has(route) && !S.connected) {
    toast('warn', '尚未连接服务器', '请先从服务器列表连接一台主机。');
    route = 'servers';
  }
  const wantTab = MANAGEMENT_ROUTES.has(route) && S.connected ? 'server' : 'servers';
  if (S.connected && S.tab !== wantTab) {
    S.tab = wantTab;
    syncShell();
  }
  if (MANAGEMENT_ROUTES.has(route)) S.lastManageRoute = route;
  if (!force && S.route === route) return;
  if (location.hash !== `#/${route}`) history.replaceState(null, '', `#/${route}`);
  S.route = route;
  S.epoch = (S.epoch || 0) + 1;
  const epoch = S.epoch;
  stopMetrics();
  stopServerPoll();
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
      S.connected = false;
      S.connection = null;
      showLauncher();
      return;
    }
    $('#view').innerHTML = banner('bad', '加载失败', err.message);
  });
}

window.addEventListener('hashchange', () => {
  const route = (location.hash || (S.connected ? '#/dashboard' : '#/servers')).replace(/^#\/?/, '');
  navigate(ROUTES[route] ? route : (S.connected ? 'dashboard' : 'servers'));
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

const keyFile = $('#key-file');
if (keyFile) {
  $('#key-upload').addEventListener('click', () => keyFile.click());
  keyFile.addEventListener('change', async () => {
    const file = keyFile.files && keyFile.files[0];
    if (!file) return;
    const text = await file.text();
    $('#connect-form').keyText.value = text;
    $('#key-file-name').textContent = `${file.name}（${(file.size / 1024).toFixed(1)} KB）`;
    toast('success', '已读取密钥文件', '可继续填写密钥口令后连接。');
  });
}

function activateServerTab() {
  if (!S.connected) return;
  S.tab = 'server';
  syncShell();
  const preferred = S.lastManageRoute
    || (MANAGEMENT_ROUTES.has(S.route) ? S.route : S.settings.defaultPage);
  const route = MANAGEMENT_ROUTES.has(preferred) ? preferred : 'dashboard';
  navigate(route, true);
}

$('#tab-servers').addEventListener('click', () => navigate('servers', true));
$('#tab-server').addEventListener('click', () => activateServerTab());
$('#tab-server-close').addEventListener('click', async (e) => {
  e.stopPropagation();
  await disconnectCurrent();
});

(() => {
  if (!window.__GUARDSHELL_DESKTOP__ || !window.ipc) return;
  const send = (action) => { try { window.ipc.postMessage(action); } catch (_) { /* 忽略 */ } };
  $('#win-min').addEventListener('click', () => send('minimize'));
  $('#win-max').addEventListener('click', () => send('toggle-max'));
  $('#win-close').addEventListener('click', () => send('close'));
  $('#titlebar').addEventListener('mousedown', (e) => {
    if (e.button !== 0 || e.target.closest('.tb-actions')) return;
    send('drag');
  });
  $('#titlebar').addEventListener('dblclick', (e) => {
    if (e.target.closest('.tb-actions')) return;
    send('toggle-max');
  });
})();

$('#auth-close').addEventListener('click', () => closeServerModal());
$('#auth-cancel').addEventListener('click', () => closeServerModal());
$('#auth').addEventListener('click', (e) => {
  if (e.target === $('#auth')) closeServerModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && $('#auth').classList.contains('open')) closeServerModal();
});

$('#connect-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const data = Object.fromEntries(new FormData(form).entries());
  const button = $('#connect-btn');
  const method = authMethod();
  const saveIntent = S.connectIntent === 'save-connect' && S.modalMode !== 'connect';
  if (S.connectIntent === 'save-connect' && !data.name.trim()) {
    toast('warn', '请填写机器名称', '保存并连接需要先为这台服务器命名。');
    return;
  }
  S.pendingSave = saveIntent && data.name.trim()
    ? {
        name: data.name.trim(),
        host: data.host,
        port: Number(data.port) || 22,
        user: data.user,
        authMethod: method,
        password: method === 'password' ? data.password : '',
        keyText: method === 'key' ? data.keyText : '',
        passphrase: method === 'key' ? data.passphrase : '',
        group: data.group || '',
        remark: data.remark || '',
      }
    : null;
  S.pendingEditOld = saveIntent && S.modalMode === 'edit' ? S.editingName : '';
  busy(button, true, '连接中…');
  $('#auth-notice').innerHTML = '';
  $('#trust-panel').classList.add('hidden');
  try {
    const payload = {
      name: data.name,
      host: data.host,
      port: Number(data.port) || 22,
      user: data.user,
      keyText: method === 'key' ? data.keyText : '',
      password: method === 'password' ? data.password : '',
      passphrase: method === 'key' ? data.passphrase : '',
      profileName: S.modalMode !== 'add' ? (S.editingName || data.name.trim()) : '',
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
      closeServerModal(true);
      await flushPendingSave();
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
      closeServerModal(true);
      await flushPendingSave();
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

$('#connect-btn').addEventListener('click', () => { S.connectIntent = 'connect'; });
$('#save-connect').addEventListener('click', () => {
  S.connectIntent = 'save-connect';
  $('#connect-form').requestSubmit();
});

$('#save-profile').addEventListener('click', async () => {
  const form = $('#connect-form');
  const data = Object.fromEntries(new FormData(form).entries());
  if (!data.name.trim()) return toast('warn', '请填写配置名称', '配置名称用于在已保存配置中识别。');
  const button = $('#save-profile');
  busy(button, true, '保存中…');
  try {
    if (S.modalMode === 'edit' && S.editingName && S.editingName !== data.name.trim()) {
      await api('/api/profiles/delete', { method: 'POST', body: { name: S.editingName } });
    }
    const res = await api('/api/profiles/save', {
      method: 'POST',
      body: {
        name: data.name.trim(),
        host: data.host,
        port: Number(data.port) || 22,
        user: data.user,
        authMethod: authMethod(),
        password: authMethod() === 'password' ? data.password : '',
        keyText: authMethod() === 'key' ? data.keyText : '',
        passphrase: authMethod() === 'key' ? data.passphrase : '',
        group: data.group,
        remark: data.remark,
      },
    });
    S.profiles = res.profiles || S.profiles;
    S.editingName = '';
    S.connectIntent = '';
    renderProfiles();
    noticeOf(res, '配置已保存');
    closeServerModal(true);
    if (!S.connected || S.route === 'servers') navigate('servers', true);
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
  form.keyText.value = '';
  form.password.value = '';
  form.passphrase.value = '';
  form.password.placeholder = profile.hasSecret ? '已保存密码，留空沿用' : '留空则使用已保存的密码';
  form.passphrase.placeholder = profile.hasSecret ? '已保存口令，留空沿用' : '留空则使用已保存的密钥口令';
  setAuthMethod(profile.authMethod === 'key' || (!profile.authMethod && profile.keyPath) ? 'key' : 'password');
});

async function disconnectCurrent(button = null) {
  if (button) busy(button, true, '断开中…');
  try {
    const res = await api('/api/disconnect', { method: 'POST' });
    S.connected = false;
    S.connection = null;
    S.tab = 'servers';
    noticeOf(res, '已断开');
    showLauncher();
  } catch (err) {
    toast('error', '断开失败', err.message);
  } finally {
    if (button) busy(button, false);
  }
}

$('#disconnect').addEventListener('click', (e) => disconnectCurrent(e.currentTarget));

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
      <div class="card host-card col-12">
        <div class="host-head">
          <div class="host-avatar">◈</div>
          <div class="host-meta">
            <div class="host-name">${esc(info ? info.hostname : (S.connection && S.connection.label) || '目标主机')}
              ${pill('ok', '已连接')}</div>
            <div class="host-sub">${esc(S.connection ? S.connection.target : '')}${info ? ` · ${esc(info.os)}` : ''}</div>
          </div>
          <div class="host-links">
            <a class="btn tiny" href="#/terminal">命令终端</a>
            <a class="btn tiny" href="#/sftp">文件管理</a>
            <a class="btn tiny" href="#/ssh">SSH 管理</a>
          </div>
        </div>
        <div class="host-metrics">
          <div class="host-metric">
            <div class="hm-top"><span>CPU</span><span class="hm-number"><b id="m-cpu-pct">—</b><i>%</i></span></div>
            <div class="bar"><i id="m-cpu-bar"></i></div>
            <div class="hm-foot"><span id="m-cpu-meta">正在采集…</span><span id="m-cpu-load"></span></div>
          </div>
          <div class="host-metric">
            <div class="hm-top"><span>内存</span><span class="hm-number"><b id="m-mem-used">—</b><i>/ <span id="m-mem-total">—</span></i></span></div>
            <div class="bar"><i id="m-mem-bar"></i></div>
            <div class="hm-foot"><span>MemAvailable 口径</span><span id="m-mem-pct">—</span></div>
          </div>
          <div class="host-metric">
            <div class="hm-top"><span>存储</span><span class="hm-number"><b id="m-disk-used">—</b><i>/ <span id="m-disk-total">—</span></i></span></div>
            <div class="bar"><i id="m-disk-bar"></i></div>
            <div class="hm-foot"><span id="m-disk-mount">根分区</span><span id="m-disk-pct">—</span></div>
          </div>
        </div>
      </div>

      <div class="card col-3"><div class="stat"><span class="k">SSH 端口</span>
        <span class="v">${ssh ? esc(ssh.port || ssh.ports.join(', ')) : '—'}</span>
        <span class="muted tiny">${ssh ? (ssh.daemonActive ? 'sshd 运行中' : 'sshd 未运行') : '状态未知'}</span></div></div>
      <div class="card col-3"><div class="stat"><span class="k">密码认证</span>
        <span class="v small">${ssh ? boolPill(ssh.passwordAuthentication, '已开启', '已关闭') : '—'}</span>
        <span class="muted tiny">公钥：${ssh ? boolPill(ssh.pubkeyAuthentication, '已开启', '已关闭') : '—'}</span></div></div>
      <div class="card col-3"><div class="stat"><span class="k">Fail2ban</span>
        <span class="v small">${f2b ? (f2b.installed ? (f2b.running ? pill('ok', '运行中') : pill('warn', '未运行')) : pill('bad', '未安装')) : '—'}</span>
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

async function installFail2ban(btn) {
  busy(btn, true, '安装中…');
  try {
    const res = await api('/api/fail2ban/install', { method: 'POST', body: {} });
    noticeOf(res, 'Fail2ban 已启用');
    navigate('fail2ban', true);
  } catch (err) {
    toast('error', '安装失败', err.message);
    busy(btn, false);
  }
}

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

  if (st && !st.installed) {
    $('#view').innerHTML = `
      <div class="grid">
        <div class="card install-hero col-12">
          <div class="install-icon">⚑</div>
          <div class="grow">
            <h3>Fail2ban 未安装</h3>
            <p class="muted">安装并启用后，可根据 SSH 登录失败日志自动封禁暴力破解 IP，并提供 jail 状态、封禁记录与白名单管理。</p>
            <p class="muted tiny">将使用系统包管理器（apt-get / dnf / yum / zypper / apk）安装，并设置开机自启；需要目标用户具备免密 sudo。</p>
          </div>
          <button id="f2b-install" class="btn primary">安装并启用</button>
        </div>
        ${(st.warnings || []).length ? `<div class="col-12 stack">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
      </div>`;
    $('#f2b-install').onclick = (e) => installFail2ban(e.currentTarget);
    return;
  }

  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-12">
        <div class="card-head">
          <h3>${st ? (st.installed ? (st.running ? pill('ok', '运行中') : pill('warn', '未运行')) : pill('bad', '未安装')) : pill('warn', '读取失败')}
            ${st && st.version ? `<span class="muted tiny">v${esc(st.version)}</span>` : ''}</h3>
          <div class="row">
            ${st && st.installed && !st.running ? '<button id="f2b-enable" class="btn tiny primary">启动并启用</button>' : ''}
            <span class="hint">${st && st.serviceUnit ? `服务单元：<span class="mono">${esc(st.serviceUnit)}</span>` : ''}</span>
          </div>
        </div>
        ${(st && st.warnings && st.warnings.length) ? `<div class="stack" style="margin-bottom:12px">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
        ${st && st.docker && !st.dockerFixed ? `<div class="row" style="margin:-4px 0 12px"><button id="f2b-docker-fix" class="btn tiny">修复 Docker 封禁</button><span class="muted tiny">将封禁动作写入 DOCKER-USER 链并重启 fail2ban</span></div>` : ''}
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

  const enable = $('#f2b-enable');
  if (enable) enable.onclick = (e) => installFail2ban(e.currentTarget);

  const dockerFix = $('#f2b-docker-fix');
  if (dockerFix) dockerFix.onclick = async (e) => {
    if (!confirm('将把 fail2ban 的封禁动作切换到 DOCKER-USER 链并重启服务，继续吗？')) return;
    const button = e.currentTarget;
    busy(button, true, '修复中…');
    try {
      const res = await api('/api/fail2ban/docker-fix', { method: 'POST' });
      noticeOf(res, 'Docker 封禁已修复');
      await loadFail2ban(S.epoch);
    } catch (err) {
      toast('error', '修复失败', err.message);
    } finally {
      busy(button, false);
    }
  };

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
          <span class="hint">${esc(st && st.persistReady ? st.persistHint || '' : '')}</span>
        </div>
        ${(st && st.warnings && st.warnings.length) ? `<div class="stack">${st.warnings.map((w) => banner('warn', '注意', w)).join('')}</div>` : ''}
        ${st && st.kind === 'iptables' && st.persistReady === false ? `<div class="row" style="margin:10px 0 14px"><button id="fw-persist" class="btn primary">安装持久化并保存</button><span class="muted tiny">安装 iptables-persistent / netfilter-persistent，然后保存当前规则</span></div>` : ''}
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

  const persist = $('#fw-persist');
  if (persist) persist.onclick = async (e) => {
    if (!confirm('将安装 iptables 持久化组件并保存当前规则，继续吗？')) return;
    const button = e.currentTarget;
    busy(button, true, '处理中…');
    try {
      const res = await api('/api/firewall/persist', { method: 'POST' });
      noticeOf(res, 'iptables 规则已持久化');
      await loadFirewall(S.epoch);
    } catch (err) {
      toast('error', '持久化失败', err.message);
    } finally {
      busy(button, false);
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

  $('#top-actions').innerHTML = '';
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

const termState = {
  lines: [],
  history: [],
  cursor: 0,
  cwd: '',
  home: '',
  user: '',
  host: '',
  busy: false,
  ready: false,
};

function stripAnsi(text) {
  return String(text || '').replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '');
}

function termPath() {
  const home = termState.home;
  const cwd = termState.cwd || '~';
  if (!home) return cwd;
  if (cwd === home) return '~';
  if (cwd.startsWith(home + '/')) return '~' + cwd.slice(home.length);
  return cwd;
}

function termPromptText() {
  const path = termPath();
  return `${termState.user || 'user'}@${termState.host || 'host'}:${path}${termState.user === 'root' ? '#' : '$'}`;
}

function renderTermPrompt() {
  const el = $('#term-prompt');
  if (!el) return;
  const path = termPath();
  el.innerHTML = `${esc(termState.user || 'user')}@${esc(termState.host || 'host')}:<span class="term-path">${esc(path)}</span>${termState.user === 'root' ? '#' : '$'}`;
}

async function loadTerminal(epoch = S.epoch) {
  const target = S.connection ? S.connection.target : '';
  if (epoch !== S.epoch) return;
  $('#view').innerHTML = `
    <div class="terminal">
      <div class="terminal-head">
        <span class="row"><span class="term-dots"><i></i><i></i><i></i></span> 命令终端 · <span class="mono">${esc(target)}</span> <span id="term-status" class="term-status">正在准备…</span></span>
        <span class="row">
          <span class="muted tiny">回车执行 · ↑↓ 历史 · Ctrl+L 清屏</span>
          <button id="term-clear" class="btn tiny ghost">清空</button>
        </span>
      </div>
      <div class="term-scroll" id="term-scroll">
        <pre id="term-output" class="term-output"></pre>
        <div class="term-line">
          <span id="term-prompt" class="term-prompt">user@host:~$</span>
          <input id="term-input" class="term-input" autocomplete="off" autocapitalize="off" spellcheck="false" disabled>
        </div>
      </div>
    </div>`;

  termState.lines = [];
  termState.history = [];
  termState.cursor = 0;
  const output = $('#term-output');
  const scroll = $('#term-scroll');
  const input = $('#term-input');
  const status = $('#term-status');
  const box = $('#view .terminal');
  const render = () => {
    output.textContent = termState.lines.join('');
    scroll.scrollTop = scroll.scrollHeight;
  };
  const setStatus = (text, cls = '') => {
    status.textContent = text;
    status.className = 'term-status ' + cls;
  };
  render();
  $('#term-clear').onclick = () => {
    termState.lines = [];
    render();
    input.focus();
  };

  const exec = async (command) => api('/api/terminal/run', { method: 'POST', body: { command } });
  const append = (text) => {
    const clean = stripAnsi(text);
    if (!clean) return;
    termState.lines.push(clean.endsWith('\n') ? clean : clean + '\n');
    if (termState.lines.length > 500) termState.lines = termState.lines.slice(-400);
    render();
  };
  // 流式输出直接追加分片，不强制补换行（否则会打断进度条/慢速输出）。
  const appendChunk = (text) => {
    const clean = stripAnsi(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    if (!clean) return;
    termState.lines.push(clean);
    if (termState.lines.length > 1200) termState.lines = termState.lines.slice(-900);
    render();
  };
  const ensureNewline = () => {
    const last = termState.lines[termState.lines.length - 1];
    if (last && !last.endsWith('\n')) {
      termState.lines.push('\n');
      render();
    }
  };

  // 以 NDJSON 流读取 /api/terminal/stream：命令执行过程中边收边显示。
  const streamExec = async (command, onData) => {
    const headers = { 'Content-Type': 'application/json' };
    if (S.csrf) headers['X-CSRF-Token'] = S.csrf;
    const res = await fetch('/api/terminal/stream', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify({ command }),
    });
    if (!res.ok) {
      let message = `请求失败（HTTP ${res.status}）`;
      try {
        const data = await res.json();
        if (data && data.error) message = data.error;
      } catch {}
      throw new Error(message);
    }
    if (!res.body) throw new Error('当前环境不支持流式响应');
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let done = null;
    const handleLine = (line) => {
      const text = line.trim();
      if (!text) return;
      let event;
      try {
        event = JSON.parse(text);
      } catch {
        return;
      }
      if (event.type === 'data') {
        onData(event.stream, event.text || '');
      } else if (event.type === 'error') {
        appendChunk(`\n[错误] ${event.message || '执行失败'}\n`);
      } else if (event.type === 'done') {
        done = event;
      }
    };
    for (;;) {
      const { value, done: eof } = await reader.read();
      if (eof) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf('\n')) >= 0) {
        handleLine(buffer.slice(0, idx));
        buffer = buffer.slice(idx + 1);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) handleLine(buffer);
    return done || { failed: true, output: '' };
  };

  // 读取当前用户、主机名、目录，用于构造 MobaXterm/OrcaTerm 风格的提示符。
  try {
    const boot = await exec(`printf '%s\\n' "$(whoami)" "$(hostname -s)" "$PWD" "$HOME"`);
    const parts = stripAnsi(boot.output || '').trim().split('\n');
    termState.user = (parts[0] || '').trim() || 'user';
    termState.host = (parts[1] || '').trim() || 'host';
    termState.cwd = (parts[2] || '').trim();
    termState.home = (parts[3] || '').trim() || termState.cwd;
    termState.ready = true;
    input.disabled = false;
    renderTermPrompt();
    setStatus('就绪', 'ok');
    append(`GuardShell 终端 · ${target}\n提示：命令以当前登录用户身份执行；需要 root 权限请使用 sudo。\n\n`);
    input.focus();
  } catch (err) {
    setStatus('初始化失败', 'bad');
    append(`[错误] 无法读取终端环境：${err.message}\n`);
    termState.ready = true;
    input.disabled = false;
    renderTermPrompt();
  }

  const runCommand = async (command) => {
    if (termState.busy) return;
    termState.busy = true;
    input.disabled = true;
    box.classList.add('running');
    const startedAt = Date.now();
    setStatus('执行中 0.0s');
    const timer = setInterval(() => {
      setStatus(`执行中 ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);
    }, 100);
    const promptText = termPromptText();
    termState.lines.push(`${promptText} ${command}\n`);
    render();
    let failed = false;
    try {
      if (command === 'clear') {
        termState.lines = [];
        render();
      } else if (command === 'cd' || command.startsWith('cd ')) {
        const arg = command.slice(2).trim();
        const target = arg || termState.home || '~';
        const res = await exec(`cd ${shQuote(termState.cwd || '~')} && cd ${target} && pwd`);
        const out = stripAnsi(res.output || '').trim();
        if (res.failed) {
          append(out || '[错误] 切换目录失败\n');
          failed = true;
        } else {
          const lines = out.split('\n').filter(Boolean);
          const dir = lines.length ? lines[lines.length - 1].trim() : '';
          if (dir) termState.cwd = dir;
          if (arg === '-') append(out + '\n');
        }
      } else {
        const wrapped = `cd ${shQuote(termState.cwd || '~')} && ${command}`;
        const res = await streamExec(wrapped, (_stream, text) => appendChunk(text));
        failed = !!res.failed;
        ensureNewline();
        if (failed && res.exitStatus !== null && res.exitStatus !== undefined) {
          appendChunk(`[命令退出码 ${res.exitStatus}]\n`);
        }
      }
    } catch (err) {
      append(`[错误] ${err.message}\n`);
      failed = true;
    } finally {
      clearInterval(timer);
      const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1);
      termState.busy = false;
      input.disabled = false;
      box.classList.remove('running');
      renderTermPrompt();
      setStatus(`${failed ? '失败' : '完成'} · ${elapsed}s`, failed ? 'bad' : 'ok');
      input.focus();
      scroll.scrollTop = scroll.scrollHeight;
    }
  };

  input.onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const command = input.value.trim();
      input.value = '';
      if (!command) {
        termState.lines.push(`${termPromptText()} \n`);
        render();
        return;
      }
      termState.history.push(command);
      termState.cursor = termState.history.length;
      runCommand(command);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!termState.history.length) return;
      termState.cursor = Math.max(0, termState.cursor - 1);
      input.value = termState.history[termState.cursor] || '';
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      termState.cursor = Math.min(termState.history.length, termState.cursor + 1);
      input.value = termState.history[termState.cursor] || '';
    } else if (e.key === 'l' && e.ctrlKey) {
      e.preventDefault();
      termState.lines = [];
      render();
    } else if (e.key === 'c' && e.ctrlKey) {
      e.preventDefault();
      termState.lines.push(`${termPromptText()} ${input.value}^C\n`);
      input.value = '';
      render();
    }
  };

  scroll.onclick = () => input.focus();
}

function shQuote(text) {
  return `'${String(text).replace(/'/g, `'\\''`)}'`;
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
          ${kv('本机凭据', S.paths.secrets || '—')}
          ${kv('审计日志', S.paths.audit)}
          ${kv('known_hosts', S.paths.knownHosts)}
        </dl>
        <p class="muted tiny settings-note">密码与私钥仅保存在本机凭据文件中，不会上传或写入远端服务器；Unix 下权限为 0600。</p>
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

/* ---------------------------------------------------------------- 服务器 / 启动台 */

function serverKey(p) {
  return `${p.user || ''}@${p.host || ''}:${p.port || 22}`;
}

function activeServer(p) {
  return !!(S.connected && S.connection && S.connection.target === serverKey(p));
}

async function connectSaved(profile, button = null) {
  if (button) busy(button, true, '连接中…');
  try {
    const res = await api('/api/connect', {
      method: 'POST',
      body: {
        name: profile.name,
        host: profile.host,
        port: profile.port || 22,
        user: profile.user,
        keyPath: profile.authMethod === 'key' ? (profile.keyPath || '') : '',
        profileName: profile.name,
        trust: false,
      },
    });
    if (res && res.code === 'unknown_host_key') {
      openServerModal(profile, 'connect');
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
      closeServerModal(true);
      enterApp();
    }
  } catch (err) {
    toast('error', '连接失败', err.message);
  } finally {
    if (button) busy(button, false);
  }
}

async function flushPendingSave() {
  const payload = S.pendingSave;
  const oldName = S.pendingEditOld;
  S.pendingSave = null;
  S.pendingEditOld = '';
  if (!payload) return;
  try {
    if (oldName && oldName !== payload.name) {
      await api('/api/profiles/delete', { method: 'POST', body: { name: oldName } });
    }
    const res = await api('/api/profiles/save', { method: 'POST', body: payload });
    S.profiles = res.profiles || S.profiles;
    renderProfiles();
  } catch (err) {
    toast('error', '服务器信息未保存', err.message);
  }
}

async function loadServers(epoch = S.epoch) {
  const groups = Array.from(new Set(S.profiles.map((p) => (p.group || '').trim()).filter(Boolean))).sort();
  $('#view').innerHTML = `
    <div class="server-toolbar">
      <button type="button" class="btn primary sm" id="server-add">＋ 添加服务器</button>
      <input id="server-search" placeholder="搜索名称、地址、用户名或分组" value="${esc(S.serverQuery)}">
      <select id="server-group">
        <option value="">全部分组</option>
        ${groups.map((g) => `<option value="${esc(g)}" ${g === S.serverGroup ? 'selected' : ''}>${esc(g)}</option>`).join('')}
      </select>
      <span class="grow"></span>
      <span class="muted tiny" id="server-count"></span>
    </div>
    <div id="server-grid"></div>`;

  $('#server-add').onclick = () => openServerModal(null, 'add');
  $('#server-search').oninput = (e) => {
    S.serverQuery = e.target.value;
    renderServerCards();
  };
  $('#server-group').onchange = (e) => {
    S.serverGroup = e.target.value;
    renderServerCards();
  };
  const grid = $('#server-grid');
  grid.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const card = btn.closest('[data-name]');
    const profile = S.profiles.find((p) => p.name === (card && card.dataset.name));
    if (!profile) return;
    if (btn.dataset.act === 'manage') {
      if (activeServer(profile)) activateServerTab();
      else if (profile.hasSecret) connectSaved(profile, btn);
      else openServerModal(profile, 'connect');
    }
    if (btn.dataset.act === 'connect') {
      if (profile.hasSecret) connectSaved(profile, btn);
      else openServerModal(profile, 'connect');
    }
    if (btn.dataset.act === 'edit') openServerModal(profile, 'edit');
    if (btn.dataset.act === 'delete') {
      if (!confirm(`删除服务器「${profile.name}」？\n只删除本机保存的连接配置与凭据，不会修改远端主机。`)) return;
      busy(btn, true, '删除中…');
      try {
        const res = await api('/api/profiles/delete', { method: 'POST', body: { name: profile.name } });
        S.profiles = res.profiles || S.profiles;
        noticeOf(res, '服务器已删除');
        renderProfiles();
        renderServerCards();
      } catch (err) {
        toast('error', '删除失败', err.message);
        busy(btn, false);
      }
    }
  });
  try {
    const data = await api('/api/servers');
    if (epoch !== S.epoch) return;
    S.profiles = data.servers || S.profiles;
  } catch (err) {
    if (epoch !== S.epoch) return;
    toast('warn', '读取服务器状态失败', err.message);
  }
  renderServerCards();
  startServerPoll();
}

function stopServerPoll() {
  if (S.serversTimer) clearInterval(S.serversTimer);
  S.serversTimer = null;
}

function startServerPoll() {
  stopServerPoll();
  S.serversTimer = setInterval(async () => {
    if (S.route !== 'servers') return;
    try {
      const data = await api('/api/servers');
      S.profiles = data.servers || S.profiles;
      renderServerCards();
    } catch (_) { /* 静默轮询失败 */ }
  }, 10000);
}

function fmtGB(bytes) {
  return `${(Number(bytes || 0) / 1073741824).toFixed(2)}GB`;
}

function metricBar(value) {
  const pct = Math.max(0, Math.min(100, Number(value) || 0));
  return `<div class="sc-bar ${pct >= 85 ? 'warn' : ''}"><i style="width:${pct.toFixed(1)}%"></i></div>`;
}

function serverMetrics(m) {
  if (!m) return '';
  const cpu = Number(m.cpu && m.cpu.usagePercent) || 0;
  const memPct = Number(m.memory && m.memory.percent) || 0;
  const diskPct = Number(m.disk && m.disk.percent) || 0;
  return `<div class="sc-metrics">
    <div class="sc-metric"><div class="k"><span>CPU</span><span>${cpu.toFixed(1)}%</span></div><div class="v">${m.cpu && m.cpu.cores ? `${m.cpu.cores} 核` : '—'}</div>${metricBar(cpu)}</div>
    <div class="sc-metric"><div class="k"><span>内存</span><span>${memPct.toFixed(1)}%</span></div><div class="v">${fmtGB(m.memory && m.memory.usedBytes)} / ${fmtGB(m.memory && m.memory.totalBytes)}</div>${metricBar(memPct)}</div>
    <div class="sc-metric"><div class="k"><span>存储</span><span>${diskPct.toFixed(1)}%</span></div><div class="v">${fmtGB(m.disk && m.disk.usedBytes)} / ${fmtGB(m.disk && m.disk.totalBytes)}</div>${metricBar(diskPct)}</div>
  </div>`;
}

function renderServerCards() {
  const grid = $('#server-grid');
  if (!grid) return;
  const q = S.serverQuery.trim().toLowerCase();
  const list = S.profiles.filter((p) => {
    if (S.serverGroup && (p.group || '') !== S.serverGroup) return false;
    if (!q) return true;
    return [p.name, p.host, p.user, p.group, p.remark]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });
  const count = $('#server-count');
  if (count) count.textContent = S.profiles.length ? `显示 ${list.length} / 共 ${S.profiles.length} 台` : '';

  if (!S.profiles.length) {
    grid.innerHTML = `
      <div class="card server-empty">
        <div class="big">▤</div>
        <h3>还没有服务器</h3>
        <p class="muted tiny">添加服务器后，这里会像极目「我的桌面」一样列出所有主机。</p>
        <button type="button" class="btn primary" id="server-empty-add">＋ 添加第一台服务器</button>
      </div>`;
    const add = $('#server-empty-add');
    if (add) add.onclick = () => openServerModal(null, 'add');
    return;
  }
  if (!list.length) {
    grid.innerHTML = '<div class="card"><div class="empty">没有匹配的服务器，试试其他关键词。</div></div>';
    return;
  }
  grid.innerHTML = `<div class="server-grid">${list.map((p) => {
    const active = !!p.connected || activeServer(p);
    const initial = (p.name || p.host || '?').trim().charAt(0).toUpperCase();
    const group = p.group ? `<span class="pill info">${esc(p.group)}</span>` : '';
    const key = (p.authMethod === 'key' || (!p.authMethod && p.keyPath)) ? '<span class="pill neutral">密钥</span>' : '';
    const metrics = p.connected && p.metrics ? serverMetrics(p.metrics) : '';
    const status = active
      ? '<span class="pill ok">已连接</span>'
      : '<span class="pill neutral">未连接</span>';
    return `<article class="server-card" data-name="${esc(p.name)}">
      <div class="sc-head">
        <div class="sc-avatar ${active ? '' : 'off'}">${esc(initial)}</div>
        <div class="sc-meta">
          <h3>${esc(p.name)}</h3>
          <p class="mono">${esc(p.user)}@${esc(p.host)}:${esc(p.port || 22)}</p>
        </div>
        ${status}
      </div>
      ${group || key ? `<div class="sc-tags">${group}${key}</div>` : ''}
      <div class="sc-remark">${esc(p.remark || '未填写备注')}</div>
      ${metrics}
      <div class="sc-actions">
        ${active
          ? '<button type="button" class="btn primary sm" data-act="manage">管理</button>'
          : '<button type="button" class="btn primary sm" data-act="connect">连接</button>'}
        <span class="grow"></span>
        <button type="button" class="btn ghost sm" data-act="edit">编辑</button>
        <button type="button" class="btn danger-ghost sm" data-act="delete">删除</button>
      </div>
    </article>`;
  }).join('')}</div>`;
}

function openServerModal(profile = null, mode = 'add') {
  S.modalMode = mode;
  S.editingName = profile && mode === 'edit' ? profile.name : '';
  S.pendingTrust = null;
  const form = $('#connect-form');
  form.reset();
  form.port.value = 22;
  if (profile) {
    form.name.value = profile.name || '';
    form.host.value = profile.host || '';
    form.port.value = profile.port || 22;
    form.user.value = profile.user || 'root';
    form.group.value = profile.group || '';
    form.remark.value = profile.remark || '';
    form.keyText.value = '';
    form.keyText.placeholder = profile.hasKey
      ? '已保存密钥；留空沿用，或粘贴新密钥 / 上传文件'
      : '粘贴 OpenSSH / PEM 私钥内容，或上传密钥文件';
    form.password.placeholder = profile.hasSecret
      ? '已保存密码，留空沿用'
      : '留空则使用已保存的密码';
    form.passphrase.placeholder = profile.hasSecret ? '已保存口令，留空沿用' : '留空则使用已保存的密钥口令';
    setAuthMethod(profile.authMethod === 'key' || (!profile.authMethod && profile.keyPath) ? 'key' : 'password');
  } else {
    form.user.value = 'root';
    form.keyText.value = '';
    form.keyText.placeholder = '粘贴 OpenSSH / PEM 私钥内容，或上传密钥文件';
    form.password.placeholder = '留空则使用已保存的密码';
    form.passphrase.placeholder = '留空则使用已保存的密钥口令';
    setAuthMethod('password');
  }
  form.password.value = '';
  form.passphrase.value = '';
  const file = $('#key-file');
  if (file) file.value = '';
  const fileName = $('#key-file-name');
  if (fileName) fileName.textContent = '未选择文件';
  $('#auth-context').textContent = mode === 'edit' ? '编辑服务器' : (mode === 'connect' ? '连接服务器' : '添加服务器');
  const canSave = mode !== 'connect';
  $('#save-profile').classList.toggle('hidden', !canSave);
  $('#save-connect').classList.toggle('hidden', !canSave);
  $('#connect-btn').textContent = '连接';
  S.connectIntent = '';
  $('#auth-notice').innerHTML = '';
  $('#trust-panel').classList.add('hidden');
  $('#auth').classList.remove('hidden');
  $('#auth').classList.add('open');
  document.body.classList.add('modal-open');
  setTimeout(() => form.host.focus(), 60);
}

function closeServerModal(silent = false) {
  const el = $('#auth');
  if (!el) return;
  el.classList.add('hidden');
  el.classList.remove('open');
  document.body.classList.remove('modal-open');
  S.modalMode = '';
  S.connectIntent = '';
  if (!silent) {
    S.pendingSave = null;
    S.pendingEditOld = '';
    S.editingName = '';
  }
  if (!silent && S.route === 'servers') renderServerCards();
}

async function loadAbout(epoch = S.epoch) {
  const paths = S.paths || {};
  const row = (k, v) => `<div class="about-row"><span class="k">${esc(k)}</span><span class="v mono">${esc(v || '—')}</span></div>`;
  $('#view').innerHTML = `
    <div class="grid">
      <div class="card col-8">
        <div class="brand" style="margin-bottom:16px">
          <div class="brand-logo"><svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true"><path fill="currentColor" d="M12 2 4 5.5v6.2c0 5 3.4 9.1 8 10.3 4.6-1.2 8-5.3 8-10.3V5.5L12 2Zm0 3.1 5 2.2v4.4c0 3.6-2.2 6.7-5 7.8-2.8-1.1-5-4.2-5-7.8V7.3l5-2.2Zm-1 9.6 4.3-4.3-1.4-1.4L11 12l-1.6-1.6-1.4 1.4L11 14.7Z"/></svg></div>
          <div><h1>GuardShell</h1><p class="muted">SSH 安全面板 · 远程连接加固与审计</p></div>
        </div>
        <p class="muted" style="line-height:1.8">面向单台 Linux 主机的 SSH 安全控制台：连接管理、SSH 加固、用户与登录审计、Fail2ban、防火墙、文件管理与命令终端。所有控制只在目标主机上执行，界面、配置与连接凭据只保存在本机。</p>
        <div class="about-list" style="margin-top:16px">
          ${row('版本', `GuardShell ${S.version}`)}
          ${row('技术栈', 'Rust · axum · russh · WebView2')}
          ${row('界面', '单页 HTML/CSS/JS，本地回环访问')}
          ${row('安全模型', '仅监听 127.0.0.1，Cookie + CSRF 保护')}
          ${row('密码与密钥', '仅保存在本机 secrets.json；不会上传或写入目标服务器')}
        </div>
      </div>
      <div class="card col-4">
        <div class="card-head"><h3>本机数据</h3><span class="hint">只读</span></div>
        <div class="about-list">
          ${row('设置文件', paths.settings)}
          ${row('服务器配置', paths.profiles)}
          ${row('本机凭据', paths.secrets || '—')}
          ${row('审计日志', paths.audit)}
          ${row('known_hosts', paths.knownHosts)}
        </div>
        <div class="notice warn" style="margin-top:16px">
          <strong>提示</strong>
          <span>管理操作依赖目标用户的免密 sudo（NOPASSWD）。密码与私钥只保存在本机凭据文件中，不会上传或写入远端主机。</span>
        </div>
      </div>
    </div>`;
}

/* ---------------------------------------------------------------- 启动 */

boot();
