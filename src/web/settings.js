'use strict';

// Names, tools and errors come from other servers. They are only ever inserted as text
// (never as HTML), so they cannot run code on this page.

const $ = id => document.getElementById(id);

/** Create an element. Children may be nodes, strings, or null/false (skipped). */
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  const { data, ...rest } = props || {};
  Object.assign(node, rest);
  Object.assign(node.dataset, data);
  node.append(...children.flat().filter(child => child != null && child !== false));
  return node;
}

const button = (label, className, onclick, disabled) =>
  el('button', { type: 'button', className: 'btn-sm ' + className, onclick, disabled: !!disabled }, label);

let servers = [];
let profiles = [];

// ── API ──

async function api(path, method, body) {
  let response;
  try {
    response = await fetch(path, {
      method: method || 'GET',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body && JSON.stringify(body),
    });
  } catch (e) {
    throw new Error('The proxy is not reachable. Is it still running?');
  }
  if (!response.ok) {
    throw new Error(await response.text() || 'HTTP ' + response.status + ' ' + response.statusText);
  }
  return response.status === 204 ? null : response.json();
}

const url = (...parts) => '/settings/' + parts.map(encodeURIComponent).join('/');

// ── Messages ──

/** Success messages disappear; errors stay until dismissed. */
function toast(message, ok) {
  const old = [...$('toasts').children].find(t => t.dataset.message === message);
  if (old) old.remove();
  const node = el('div', { className: 'toast ' + (ok ? 'msg-ok' : 'msg-err'), data: { message } },
    el('span', {}, message),
    el('button', { type: 'button', ariaLabel: 'Dismiss', onclick: () => node.remove() }, '×'));
  if (!ok) node.setAttribute('role', 'alert');
  $('toasts').append(node);
  if (ok) setTimeout(() => node.remove(), 3000);
}

function formMessage(id, message, ok) {
  $(id).textContent = message || '';
  $(id).className = 'form-message ' + (ok ? 'msg-ok' : 'msg-err');
}

/** Run an action with its button disabled, so it cannot be started twice. */
async function busy(btn, label, action) {
  const before = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try {
    await action();
  } finally {
    btn.disabled = false;
    btn.textContent = before;
  }
}

// ── Servers ──

let pollTimer;
let connectionLost = false;

/** Load the status of all servers; repeats quickly while something is in progress. */
async function loadServers() {
  clearTimeout(pollTimer);
  try {
    const latest = await api('/settings/status');
    // Rebuilding the table drops keyboard focus, so only do it if something changed.
    if (JSON.stringify(latest) !== JSON.stringify(servers) || !latest.length) {
      servers = latest;
      renderServers();
    }
    connectionLost = false;
  } catch (e) {
    if (!connectionLost) toast('Could not load the servers: ' + e.message, false);
    connectionLost = true;
  }
  const inProgress = servers.some(s => s.state === 'checking' || s.login_url);
  clearTimeout(pollTimer);
  pollTimer = setTimeout(loadServers, inProgress && !connectionLost ? 1000 : 10000);
}

function statusOf(server) {
  if (server.login_url) return ['login', 'Login required'];
  return {
    ok: ['ok', 'Working'],
    error: ['error', 'Error'],
    checking: ['neutral', 'Checking…'],
  }[server.state] || ['neutral', 'Not checked'];
}

const time = iso => new Date(iso).toLocaleString();

function renderStatus(server) {
  const [kind, label] = statusOf(server);
  const error = server.last_error;
  const loginUrl = /^https?:/.test(server.login_url || '') ? server.login_url : null;
  return el('td', {},
    el('span', { className: 'badge badge-' + kind }, label),
    loginUrl && el('div', { className: 'detail' },
      'A browser window should have opened. If not, ',
      el('a', { href: loginUrl, target: '_blank', rel: 'noopener noreferrer' }, 'log in here'), '.'),
    error && el('div', { className: 'detail detail-error' }, error.message),
    error && el('div', { className: 'detail' }, time(error.at)),
    !error && server.last_checked && el('div', { className: 'detail' }, 'Checked ' + time(server.last_checked)),
    server.warning && el('div', { className: 'detail detail-warning' }, 'Warning: ' + server.warning));
}

function toolTags(names) {
  return names.length
    ? names.flatMap(name => [el('span', { className: 'tag tag-tool' }, name), ' '])
    : el('span', { className: 'muted' }, 'none');
}

function renderServers() {
  $('servers-table').hidden = !servers.length;
  $('servers-empty').hidden = !!servers.length;
  $('servers-empty').textContent = 'No servers yet. Add one here or in the config file.';
  $('servers-body').replaceChildren(...servers.map(server => {
    const checking = server.state === 'checking';
    return el('tr', {},
      el('td', {},
        el('strong', {}, server.name),
        server.from_config && el('span', { className: 'tag', title: 'Defined in the config file' }, 'config'),
        server.log_mcp_traffic && el('span', { className: 'tag' }, 'logging'),
        el('div', { className: 'detail' }, server.url || server.transport),
        el('div', { className: 'detail' }, 'Use: ' + location.origin + '/' + server.name)),
      renderStatus(server),
      el('td', {}, server.tools ? toolTags(server.tools.map(toolName)) : el('span', { className: 'muted' }, 'unknown')),
      el('td', {}, el('div', { className: 'actions' },
        button(server.state === 'error' ? 'Retry' : 'Check', '', () => checkServer(server.name), checking),
        !server.from_config && button('Edit', '', () => openServer(server.name)),
        !server.from_config && button('Delete', 'btn-danger', () => deleteServer(server.name)))));
  }));
}

const toolName = tool => String(tool.name ?? '?');

/** The outcome, good or bad, shows up in the server's status. */
async function checkServer(name) {
  const check = api(url('tools', name, 'refresh'), 'POST').catch(() => {});
  setTimeout(loadServers, 100);
  await check;
  await loadServers();
}

let editingServer = null;

async function openServer(name) {
  let server = { auth_header: 'Authorization' };
  if (name) {
    try {
      server = await api(url('servers', name));
    } catch (e) {
      toast('Could not load the server: ' + e.message, false);
      return;
    }
  }
  editingServer = name || null;
  $('server-title').textContent = name ? 'Edit MCP server' : 'Add MCP server';
  $('server-save').textContent = name ? 'Save' : 'Add';
  $('server-name').value = server.name || '';
  $('server-name').disabled = !!name;
  $('server-url').value = server.url || '';
  $('server-auth-header').value = server.auth_header || '';
  $('server-auth-prefix').value = server.auth_prefix || '';
  $('server-credential-ref').value = server.credential_ref || '';
  $('server-log-mcp-traffic').checked = !!server.log_mcp_traffic;
  formMessage('server-message');
  openOverlay('server-overlay', name ? 'server-url' : 'server-name');
}

/** Read the server form; reports the first missing field and returns null. */
function readServerForm() {
  const value = id => $(id).value.trim();
  for (const [id, label] of [['server-name', 'Name'], ['server-url', 'URL'], ['server-credential-ref', 'Credential reference']]) {
    if (!value(id)) {
      formMessage('server-message', label + ' is required.', false);
      $(id).focus();
      return null;
    }
  }
  return {
    name: value('server-name'),
    url: value('server-url'),
    auth_header: value('server-auth-header') || 'Authorization',
    auth_prefix: value('server-auth-prefix') || null,
    credential_ref: value('server-credential-ref'),
    log_mcp_traffic: $('server-log-mcp-traffic').checked,
  };
}

async function saveServer(event) {
  event.preventDefault();
  const server = readServerForm();
  if (!server) return;
  await busy($('server-save'), 'Saving…', async () => {
    try {
      if (editingServer) await api(url('servers', editingServer), 'PUT', server);
      else await api('/settings/servers', 'POST', server);
      closeOverlays();
      toast('Saved ' + server.name + '. Checking the connection…', true);
      await loadServers();
    } catch (e) {
      formMessage('server-message', 'Not saved: ' + e.message, false);
    }
  });
}

async function testServer() {
  const server = readServerForm();
  if (!server) return;
  formMessage('server-message');
  await busy($('server-test'), 'Testing…', async () => {
    try {
      const { tools } = await api('/settings/test-server', 'POST', server);
      formMessage('server-message', 'It works: ' + tools.length + ' tools found.', true);
    } catch (e) {
      formMessage('server-message', 'The test failed: ' + e.message, false);
    }
  });
}

async function deleteServer(name) {
  if (!confirm('Delete MCP server "' + name + '"?')) return;
  try {
    await api(url('servers', name), 'DELETE');
    toast('Deleted ' + name, true);
  } catch (e) {
    toast('Could not delete ' + name + ': ' + e.message, false);
  }
  await loadServers();
}

// ── Profiles ──

async function loadProfiles() {
  try {
    profiles = await api('/settings/profiles');
    renderProfiles();
  } catch (e) {
    toast('Could not load the profiles: ' + e.message, false);
  }
}

function renderProfiles() {
  profiles.sort((a, b) => a.name.localeCompare(b.name));
  $('profiles-table').hidden = !profiles.length;
  $('profiles-empty').hidden = !!profiles.length;
  $('profiles-empty').textContent = 'No profiles yet. A profile is a URL that offers only the tools you choose.';
  $('profiles-body').replaceChildren(...profiles.map(profile => {
    const allowed = Object.entries(profile.allowed_tools || {})
      .flatMap(([server, tools]) => tools.map(tool => server + '/' + tool));
    return el('tr', {},
      el('td', {}, el('strong', {}, profile.name)),
      el('td', {}, el('code', {}, '/' + profile.name + '/<server>')),
      el('td', {}, toolTags(allowed.sort())),
      el('td', {}, el('div', { className: 'actions' },
        button('Edit', '', () => openProfile(profile.name)),
        button('Delete', 'btn-danger', () => deleteProfile(profile.name)))));
  }));
}

let editingProfile = null;

async function openProfile(name) {
  let profile = { allowed_tools: {} };
  if (name) {
    try {
      profile = await api(url('profiles', name));
    } catch (e) {
      toast('Could not load the profile: ' + e.message, false);
      return;
    }
  }
  editingProfile = name || null;
  $('profile-title').textContent = name ? 'Edit profile' : 'New profile';
  $('profile-save').textContent = name ? 'Save' : 'Create';
  $('profile-name').value = profile.name || '';
  $('profile-name').disabled = !!name;
  renderToolPicker(profile.allowed_tools || {});
  formMessage('profile-message');
  openOverlay('profile-overlay', name ? null : 'profile-name');
}

/** List every tool that is available or already allowed. Allowed tools of a server that is
 *  currently down must be listed too, or saving would remove them from the profile. */
function renderToolPicker(allowed) {
  const names = [...new Set([...servers.map(s => s.name), ...Object.keys(allowed)])].sort();
  const groups = names.map(name => {
    const server = servers.find(s => s.name === name);
    const available = ((server && server.tools) || []).map(toolName);
    const selected = allowed[name] || [];
    const missing = selected.filter(tool => !available.includes(tool));
    const tools = [...new Set([...available, ...missing])];

    const boxes = tools.map(tool => el('input', {
      type: 'checkbox', checked: selected.includes(tool), data: { server: name, tool },
    }));
    const all = el('input', { type: 'checkbox', disabled: !tools.length });
    const syncAll = () => {
      all.checked = boxes.length > 0 && boxes.every(box => box.checked);
      all.indeterminate = !all.checked && boxes.some(box => box.checked);
    };
    all.onchange = () => boxes.forEach(box => { box.checked = all.checked; });
    boxes.forEach(box => { box.onchange = syncAll; });
    syncAll();

    let note = null;
    if (!server) note = 'this server no longer exists';
    else if (!server.tools) note = 'tools unknown — check the server on the main page';
    return el('div', { className: 'tool-picker-group' },
      el('div', { className: 'tool-picker-group-header' },
        el('label', {}, all, name + ' (' + tools.length + ')'),
        note && el('span', { className: 'optional' }, note)),
      tools.map((tool, i) => el('div', { className: 'tool-item' },
        el('label', {}, boxes[i], tool,
          server && server.tools && missing.includes(tool)
            ? el('span', { className: 'optional' }, 'not offered by the server at the moment') : null))));
  });
  $('tool-picker').replaceChildren(...(groups.length
    ? groups : [el('div', { className: 'empty' }, 'Add an MCP server first')]));
}

function selectedTools() {
  const result = {};
  for (const box of $('tool-picker').querySelectorAll('input[data-tool]:checked')) {
    (result[box.dataset.server] ||= []).push(box.dataset.tool);
  }
  return result;
}

async function saveProfile(event) {
  event.preventDefault();
  const name = $('profile-name').value.trim();
  if (!name) {
    formMessage('profile-message', 'Profile name is required.', false);
    $('profile-name').focus();
    return;
  }
  const profile = { name, allowed_tools: selectedTools() };
  await busy($('profile-save'), 'Saving…', async () => {
    try {
      if (editingProfile) await api(url('profiles', editingProfile), 'PUT', profile);
      else await api('/settings/profiles', 'POST', profile);
      closeOverlays();
      toast('Saved ' + name, true);
      await loadProfiles();
    } catch (e) {
      formMessage('profile-message', 'Not saved: ' + e.message, false);
    }
  });
}

async function deleteProfile(name) {
  if (!confirm('Delete profile "' + name + '"?')) return;
  try {
    await api(url('profiles', name), 'DELETE');
    toast('Deleted ' + name, true);
  } catch (e) {
    toast('Could not delete ' + name + ': ' + e.message, false);
  }
  await loadProfiles();
}

// ── Dialogs ──

function openOverlay(id, focusId) {
  $(id).classList.add('open');
  if (focusId) $(focusId).focus();
}

function closeOverlays() {
  document.querySelectorAll('.overlay').forEach(overlay => overlay.classList.remove('open'));
}

document.querySelectorAll('[data-close]').forEach(btn => { btn.onclick = closeOverlays; });
document.querySelectorAll('.overlay').forEach(overlay => {
  // Not "click": selecting text in a field and releasing outside must not discard the form.
  overlay.onmousedown = event => { if (event.target === overlay) closeOverlays(); };
});
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeOverlays(); });

$('add-server').onclick = () => openServer();
$('add-profile').onclick = () => openProfile();
$('server-form').onsubmit = saveServer;
$('profile-form').onsubmit = saveProfile;
$('server-test').onclick = testServer;
$('check-all').onclick = () => busy($('check-all'), 'Checking…',
  () => Promise.all(servers.map(server => checkServer(server.name))));

loadServers();
loadProfiles();
