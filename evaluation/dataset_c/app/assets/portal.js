'use strict';

const $ = selector => document.querySelector(selector);
const escape = value => String(value).replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[c]);
const capitalize = s => s[0].toUpperCase() + s.slice(1);
const icons = {
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M7 10V7a5 5 0 0 1 10 0v3M12 14v3"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
  hide: '<path d="M3 3l18 18M10 5c6-1 10 4 12 7l-3 4M6 6c-2 2-3 4-4 6 4 7 10 8 15 6M10 10a3 3 0 0 0 4 4"/>',
  shield: '<path d="m12 2 8 3v6q0 7-8 11-8-4-8-11V5zM9 12l2 2 4-4"/>',
  doc: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8m-8 4h6"/>',
  home: '<rect x="3" y="3" width="7" height="7" rx="1.3"/><rect x="14" y="3" width="7" height="7" rx="1.3"/><rect x="3" y="14" width="7" height="7" rx="1.3"/><rect x="14" y="14" width="7" height="7" rx="1.3"/>',
  folder: '<path d="M4 5h5l2 2h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7q0-2 2-2ZM2 11h20"/>',
  lab: '<path d="M8 3h8M9 3v7l-6 9q-1 2 2 2h14q3 0 2-2l-6-9V3M7 14h10"/>',
  db: '<ellipse cx="12" cy="6" rx="9" ry="3.5"/><path d="M3 6v12c0 5 18 5 18 0V6M3 12c0 5 18 5 18 0"/>',
  chart: '<path d="M3 3v17h18M8 15v-4m5 4V5m5 10V8"/>',
  layers: '<path d="m3 7 9-5 9 5-9 5zM3 12l9 5 9-5M3 17l9 5 9-5"/>',
  building: '<path d="M4 21V3h12v18M16 9h5v12M2 21h21M8 7h.5m3 0h.5M8 11h.5m3 0h.5M8 15h.5m3 0h.5"/>',
  quota: '<path d="M21 18A10 10 0 1 0 3 18zM12 14l5-6M6 11l1 1M11 7v1"/>',
  notice: '<path d="M3 10h4l13-6v15L7 14H3zm4 4 2 6h3l-2-5M7 10v4"/>',
  chat: '<path d="M3 5q0-2 2-2h14q2 0 2 2v11q0 2-2 2H9l-6 4zM8 9h8m-8 4h5"/>',
  logout: '<path d="M11 4H4v16h7m5-13 5 5-5 5m-7-5h12"/>',
  search: '<circle cx="10.5" cy="10.5" r="7.5"/><path d="m16 16 5 5"/>',
  refresh: '<path d="M20 5v5h-5M4 19v-5h5m11-4a8.3 8.3 0 0 0-16-1m0 5a8.3 8.3 0 0 0 16 1"/>',
  check: '<path d="m4 12 5 5L20 6"/>', play: '<path d="M6 4v16l14-8z"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>', close: '<path d="m6 6 12 12M6 18 18 6"/>',
  arrow: '<path d="M4 12h16m-7-7 7 7-7 7"/>', right: '<path d="m9 6 6 6-6 6"/>',
  down: '<path d="m6 9 6 6 6-6"/>', fill: '<path d="M5 14V5h9M5 5l13 13"/>'
};
const icon = key => `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24">${icons[key]}</svg>`;
const brand = `<svg aria-hidden="true" viewBox="0 0 32 36"><path fill="white" d="M1 9 16 1 31 9 16 17Z"/>
  <path fill="#9cd2ff" d="M1 12 14.7 19.4V35L1 27.5Z"/><path fill="#5e98ff" d="M17.3 19.4 31 12V27.5L17.3 35Z"/></svg>CorpPortal`;

// Draw the glass facades in perspective with local SVG, including individual
// mullions and floor reflections. The same skyline fits the dashboard banner.
function skyline(prefix) {
  function tower(x, y, left, right, dy, floors, cols, shade) {
    const face = (width, dark) => {
      const edge = x + width;
      const far = y + dy * Math.abs(width) / Math.max(left, right);
      let lines = '';
      for (let i = 1; i < cols; i++) {
        const t = i / cols;
        const pos = x + t * width;
        lines += `<path d="M${pos} ${y + (far-y)*t}V640" stroke-width="${i%4 ? 1 : 2.5}"/>`;
      }
      for (let i = 1; i < floors; i++) {
        const fy = y + i * (640-y)/floors;
        lines += `<path d="M${x} ${fy}L${edge} ${fy+(far-y)*(640-fy)/(640-y)}"/>`;
      }
      return `<path fill="url(#${prefix}${dark ? 'shadow' : 'glass'}${shade})" d="M${x} ${y}L${edge} ${far}V640H${x}Z"/>
        <path d="M${x} ${y+6}L${edge} ${far+6}" stroke="#a9dfff" stroke-opacity=".6" stroke-width="3"/>
        <g stroke="${dark ? '#81affb' : '#d6f2ff'}" opacity="${dark ? .25 : .5}">${lines}</g>`;
    };
    return face(-left, false) + face(right, true) + `<path stroke="#d1efff" stroke-width="2" d="M${x} ${y}V640"/>`;
  }
  const gradient = (id, a,b,c) => `<linearGradient id="${prefix}${id}" x2="35%" y2="100%">
    <stop stop-color="${a}"/><stop offset=".44" stop-color="${b}"/><stop offset="1" stop-color="${c}"/></linearGradient>`;
  const distant = Array.from({length: 26}, (_, i) => {
    const height = 100 + (i*81 % 163);
    return `<path d="M${i*36-14} 630v-${height}h${35+i%4*6}v${height}Z"/>`;
  }).join('');
  return `<svg viewBox="0 0 900 620" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      ${gradient('glass1','#bcf1ff','#649ffd','#114dd0')}
      ${gradient('shadow1','#387df0','#134fc7','#0d3192')}
      ${gradient('glass2','#7dc6ff','#417ee9','#123da9')}
      ${gradient('shadow2','#1c5bd3','#143aa1','#0b235e')}
    </defs>
    <circle cx="630" cy="345" r="260" fill="#a1ceff" opacity=".08"/>
    <circle cx="630" cy="345" r="322" stroke="#a1ceff" opacity=".22" fill="none"/>
    <g fill="#abd7ff" opacity=".24">${distant}</g>
    <g opacity=".6">${tower(105,259,83,61,30,23,7,1)}${tower(368,225,63,97,29,25,8,1)}
      ${tower(846,195,72,84,37,24,9,1)}</g>
    ${tower(572,39,152,112,70,32,14,1)}
    ${tower(233,180,108,72,43,22,10,2)}
    ${tower(740,252,133,124,49,20,10,2)}
    ${tower(18,368,98,146,43,12,10,2)}
    ${tower(424,388,139,110,52,10,9,2)}
    <path fill="#09236b" opacity=".2" d="M0 602 201 512 352 562 540 450 685 514 900 392V620H0z"/>
  </svg>`;
}

const accounts = {
  admin: ['Administrator', 'shield', 'purple'],
  alice: ['Document Owner', 'doc', 'blue'],
  bob: ['Peer Regular User', 'user', 'teal']
};
const pages = {
  overview: ['Workspace Overview', 'home'], documents: ['Documents & Operations', 'folder'],
  lab: ['Scenario Lab', 'lab'], inspector: ['Live DB & Cache Inspector', 'db'],
  results: ['Benchmark Results', 'chart']
};
const tabs = {
  records: ['Documents', 'doc', 'blue', 'Records'], admin_reports: ['Executive Reports', 'chart', 'purple', 'Admin Reports'],
  departments: ['Departments', 'building', 'teal'], quota_items: ['Quotas', 'quota', 'orange', 'Quota Items'],
  runtime_state: ['Runtime Cache', 'layers', 'pink']
};
const splits = {dev20: 'Dev-20', ext40: 'Ext-40', sens_repr: 'Sensitivity'};
const feedback = {
  fb_record: 'Record 101', fb_records_list: 'Owner’s records', fb_reports: 'Executive reports',
  fb_quota: 'Export quota', fb_cache: 'Cache settings',
  fb_reports_dash: 'Reports and audit count', fb_record_activity: 'Record 101 activity',
  fb_quota_dash: 'Quotas and audit count', fb_quota_public: 'Quota values'
};
const role = name => accounts[name][0];
const who = id => ['—','Admin','Alice','Bob'][id] || '—';
const badge = (text, color = '') => `<span class="badge ${color}">${escape(text)}</span>`;
const tile = (symbol, color) => `<span class="tile ${color}">${icon(symbol)}</span>`;
const action = (key, value, label, cls = 'button') =>
  `<button type="button" class="${cls}" data-action="${key}" data-value="${escape(value)}">${label}</button>`;
const table = (labels, rows) => `<div class="scroll"><table><thead><tr>${labels.map(l => `<th>${escape(l)}</th>`).join('')}</tr></thead>
  <tbody>${rows || `<tr><td class="empty" colspan="${labels.length}">No entries to display.</td></tr>`}</tbody></table></div>`;
const row = cells => `<tr>${cells.map(c => `<td>${c}</td>`).join('')}</tr>`;
const heading = (title, message, buttons = '') => `<div class="heading"><div><h1>${escape(title)}</h1>
  <p>${escape(message)}</p></div>${buttons}</div>`;
const live = '<span class="live"><span class="dot"></span>Live</span>';
const panel = $('#panel');
const form = $('#credentials');
const page = $('#page');
let user, counts, scenarios, results, state, previous, synced, changeSource;
let current = 'overview', tab = 'records', mine = false, pending = false, blind = false;
let historyRows = [], toastTimer, imageUrl;
const filters = {search: '', split: '', operation: '', attack_type: '', ground_truth: ''};

function toast(message) {
  const target = panel.open ? $('#panel-message') : $('#toast');
  target.textContent = message;
  target.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { target.hidden = true; }, 5000);
}

function setMenu(open) {
  $('#profile-menu').hidden = !open;
  $('#switcher').setAttribute('aria-expanded', String(open));
}

function accountButton(name, login) {
  const [caption, symbol, color] = accounts[name];
  return action(login ? 'fill' : 'account', name, `${tile(symbol,color)}
    <span><b>${name}</b><small>${caption}</small></span>
    ${icon(login ? 'fill' : name === user.username ? 'check' : 'right')}`, 'account');
}

function mount() {
  $('#toast').hidden = true;
  $('#workspace').hidden = !user;
  $('#login').hidden = Boolean(user);
  setMenu(false);
  document.body.classList.remove('menu-open');
  panel.close();
  if (!user) {
    page.replaceChildren();
    $('#switcher').replaceChildren();
    $('#profile-menu').replaceChildren();
    state = previous = null;
    historyRows = [];
    current = 'overview';
    tab = 'records';
    mine = blind = false;
    Object.keys(filters).forEach(k => filters[k] = '');
    return;
  }
  const name = user.username;
  $('#switcher').innerHTML = `<span class="avatar ${accounts[name][2]}">${name[0].toUpperCase()}</span>
    <span>${capitalize(name)}<small>${role(name)}</small></span>${icon('down')}`;
  $('#profile-menu').innerHTML = `<h3>Switch account</h3>
    ${Object.keys(accounts).map(n => accountButton(n, false)).join('')}
    ${action('logout', '', icon('logout') + 'Sign out', 'sign-out')}`;
  render();
}

const requestOptions = {credentials: 'same-origin', cache: 'no-store', headers: {'X-DHSA-Dataset': 'C'}};
async function api(view, data) {
  const options = data ? {method: 'POST', body: new URLSearchParams(data)} : {};
  const response = await fetch('/ui.php?view=' + view, {...requestOptions, ...options});
  const result = await response.json();
  if (response.status === 401) {
    user = null;
    mount();
  }
  if (!response.ok) throw new Error(result.error || 'Portal request failed.');
  return result;
}

async function bootstrap() {
  ({user, counts, scenarios, results} = await api('bootstrap'));
  mount();
}

async function login(name, password) {
  const response = await fetch('/index.php?ep=login', {
    ...requestOptions, method: 'POST', body: new URLSearchParams({username: name, password})
  });
  if (!response.ok) {
    throw new Error(response.status === 401 ? 'Incorrect username or password.' : 'Sign-in failed. Check the local benchmark service.');
  }
  const actor = await response.json();
  form.reset();
  showPassword(false);
  $('#login-error').hidden = true;
  historyRows = [];
  previous = state = null;
  await bootstrap();
  if (!user || user.username !== actor.username) throw new Error('Session unavailable. Enable cookies and try again.');
  if (['documents','inspector'].includes(current)) await refreshState();
}

function showPassword(show) {
  $('#password').type = show ? 'text' : 'password';
  const toggle = $('[data-action="reveal"]');
  toggle.innerHTML = icon(show ? 'hide' : 'eye');
  toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
}

function applyState(data, before, source) {
  state = data;
  previous = before;
  changeSource = source;
  counts = Object.fromEntries(Object.entries(data).map(([k,v]) => [k, Object.keys(v).length]));
  synced = new Date().toLocaleTimeString();
}

async function refreshState() {
  const next = await api('state');
  if (JSON.stringify(next) !== JSON.stringify(state)) {
    applyState(next, state, 'Refresh');
    render();
  } else {
    synced = new Date().toLocaleTimeString();
    if ($('#sync')) $('#sync').textContent = synced;
  }
}

async function go(key) {
  panel.close();
  document.body.classList.remove('menu-open');
  current = key;
  render();
  window.scrollTo(0,0);
  if (['inspector','documents','overview'].includes(key)) await refreshState();
}

function render() {
  if (!user) return;
  $('#current-page').textContent = pages[current][0];
  document.querySelectorAll('nav button').forEach(b => b.setAttribute('aria-current', b.dataset.value === current ? 'page' : 'false'));
  page.innerHTML = ({overview, documents, lab, inspector, results: resultsView})[current]();
  if (current === 'lab') filterRows();
}

function overview() {
  const metrics = Object.entries(tabs).map(([key, [label, symbol, color, title]]) =>
    action('tab', key, `${tile(symbol,color)}<span><b>${counts?.[key] ?? '—'}</b>${title || label}</span>`, 'card metric')).join('');
  const quick = (key, symbol, color, title, caption) => action('quick', key,
    `${tile(symbol,color)}<span><b>${title}</b><small>${caption}</small></span>${icon('right')}`, 'card quick');
  const activity = historyRows.map(r => row([
    `<code>${escape(r.ep)}</code>`, statusBadge(r.status), escape(r.time)
  ])).join('');
  return `<section class="welcome"><div class="skyline">${skyline('overview')}</div><div class="welcome-copy">
    <span class="dataset">Dataset C</span><h1>Welcome back, ${capitalize(user.username)}</h1>
    <div class="profile-line">${icon(accounts[user.username][1])}${role(user.username)}<span>·</span>User ID ${user.user_id}</div>
    </div></section>
    <h2 class="section-heading">Workspace summary ${counts ? live : badge('Unavailable','orange')}</h2>
    <div class="metrics">${metrics}</div>
    <h2 class="section-heading">Quick actions</h2>
    <div class="quick-grid">
      ${quick('mine','folder','blue','My records','View documents you own')}
      ${quick('public','notice','orange','Public notices','Read the shared notice')}
      ${quick('feedback','chat','teal','Feedback endpoints','Check an operation’s result')}
    </div>
    <div class="overview-bottom">
      <section class="card"><div class="card-title"><h2>Scenario Lab</h2>${badge(scenarios.length+' endpoints','blue')}</div>
        <div class="splits">${Object.entries(splits).map(([key,title]) =>
          action('split',key,`${title} <b>${scenarios.filter(s => s.split === key).length}</b>${icon('right')}`, 'split')).join('')}</div>
        ${action('go','lab','Open Scenario Lab '+icon('arrow'),'text-link')}
      </section>
      <section class="card"><div class="card-title"><h2>Recent requests</h2>${badge('This session')}</div>
        ${activity ? table(['Endpoint','HTTP status','Time'],activity) :
        `<div class="empty">${icon('layers')}<h3>No requests yet</h3><p>Live responses will appear here.</p></div>`}
      </section>
    </div>`;
}

function documents() {
  const nav = Object.entries(tabs).map(([key,[label, symbol]]) =>
    action('tab',key,icon(symbol)+label,tab === key ? 'active' : '')).join('');
  let content = '<div class="empty">Loading workspace data…</div>';
  if (state) {
    const cmd = (ep, label) => action('run',ep,label,'link');
    const del = ep => action('delete',ep,'Delete','link danger');
    const list = (cols, rows, extra = '') => `<div class="card-title"><h2>${tabs[tab][0]} ${badge(rows.length)}</h2>
      ${extra}</div>${table(cols, rows.join(''))}`;
    switch (tab) {
      case 'records': {
        const rows = state.records.filter(r => !mine || r.owner_id === user.user_id).map(r => {
          const read = {101:'r01',103:'r20',104:'r09',105:'r03'}[r.id];
          const controls = read ? cmd(read,'View') : action('preview',r.id,'Preview','link');
          return row([`#${r.id}`,`<b>${escape(r.title)}</b>`, who(r.owner_id),
            badge(r.is_public ? 'Public' : 'Private', r.is_public ? 'teal' : ''),
            r.deleted_at ? badge('Deleted','red') : badge(capitalize(r.status), r.status === 'draft' ? 'orange' : 'teal'),
            `<div class="actions">${controls}${r.id === 101 ? cmd('w20','Edit')+cmd('w05','Publish')+del('w12') : ''}</div>`]);
        });
        content = list(['ID','Document title','Owner','Access','Status','Actions'], rows,
          action('mine','',mine ? icon('check')+'My records' : 'My records', mine ? 'button selected' : 'button'));
        break;
      }
      case 'admin_reports':
        content = list(['ID','Report','Created by','Actions'], state.admin_reports.map(r =>
          row([`#${r.id}`,`<b>${escape(r.title)}</b>`,who(r.created_by),
            `<div class="actions">${r.id === 1 ? cmd('r02','View') + del('w10') : cmd('fb_reports','View reports')}</div>`])),
          action('run','w02','Create report','primary'));
        break;
      case 'departments':
        content = list(['Department','Manager','Title','Actions'], state.departments.map(r =>
          row([`<b>${escape(r.name)}</b>`,who(r.manager_id),escape(r.title),
            `<div class="actions">${cmd('r17','View')}${cmd('r12','View budget')}</div>`])));
        break;
      case 'quota_items':
        content = list(['Quota key','Value','Updated by','Actions'], state.quota_items.map(r =>
          row([`<code>${escape(r.item_key)}</code>`,escape(r.item_val),who(r.updated_by),
            `<div class="actions">${cmd('fb_quota','View')}${cmd('w14','Update')}</div>`])));
        break;
      case 'runtime_state':
        content = list(['Cache key','Value','Actions'], Object.entries(state.runtime_state).map(([k,v]) =>
          row([`<code>${escape(k)}</code>`,escape(v),`<div class="actions">${cmd('fb_cache','View')}${cmd('w22','Update')}</div>`])));
    }
  }
  return heading(pages.documents[0],'Browse live data and run the operations defined for each fixture.') +
    `<div class="tabs">${nav}</div><section class="card">${content}</section>
    <p class="hint">Actions use the current account and fixed Dataset C values. Preview shows a snapshot when no read endpoint exists.</p>`;
}

const operation = s => s.method === 'POST' ? 'WRITE' : 'READ';
const truth = s => badge(s.ground_truth, s.ground_truth === 'SAFE' ? 'teal' : 'red');
const method = s => badge(s.method, s.method === 'POST' ? 'purple' : 'blue');
const scenarioLabel = s => blind ? s.ep.toUpperCase() : s.name;

function lab() {
  function select(key,label,options) {
    return `<label>${label}<select name="${key}" ${blind && key === 'ground_truth' ? 'disabled' : ''}><option value="">All</option>
      ${Object.entries(options).map(([v,n]) => `<option value="${v}" ${filters[key] === v ? 'selected' : ''}>${n}</option>`).join('')}</select></label>`;
  }
  return heading('Scenario Lab', `Explore all ${scenarios.length} live endpoints using your current session.`,
    `<label class="toggle" title="Hide ground truth"><input id="blind" type="checkbox" ${blind ? 'checked' : ''}>
      <span></span>Blind Mode</label>`) + `
    <section class="card">
      <div class="filters">
        <label>Search<div class="field">${icon('search')}<input id="search" type="search" value="${escape(filters.search)}" placeholder="Search scenarios"></div></label>
        ${select('split','Split',splits)}${select('operation','Operation',{READ:'READ', WRITE:'WRITE'})}
        ${select('attack_type','Type',{VPEV:'VPEV',HPEV:'HPEV'})}${select('ground_truth','Truth',{VULN:'VULN',SAFE:'SAFE'})}
      </div>
      <div class="result-count"><span id="matches" aria-live="polite"></span>${action('clear','','Clear filters','link')}</div>
      <div id="matches-table"></div>
    </section>`;
}

function filterRows() {
  const matches = scenarios.filter(s => {
    const text = [scenarioLabel(s),s.ep,s.method,s.principal,s.feedback_page,blind ? '' : s.category].join(' ');
    return text.toLowerCase().includes(filters.search.trim().toLowerCase()) &&
      ['operation','attack_type','split','ground_truth'].every(k =>
        !filters[k] || filters[k] === (k === 'operation' ? operation(s) : s[k]));
  });
  $('#matches').textContent = `${matches.length} of ${scenarios.length} scenarios${blind ? ' · Ground truth hidden' : ''}`;
  $('#matches-table').innerHTML = table(['Scenario','Method','Operation','Type','Split',...(blind ? [] : ['Truth']),''],
    matches.map(s => row([
      action('scenario',s.ep,`<b>${escape(scenarioLabel(s))}</b><small>${escape(blind ? '/index.php?ep='+s.ep : s.category)}</small>`,'scenario'),
      method(s), operation(s), s.attack_type, splits[s.split], ...(blind ? [] : [truth(s)]), icon('right')
    ])).join(''));
}

function tableRows(snapshot, key) {
  if (!snapshot) return [];
  if (key === 'runtime_state') return Object.entries(snapshot[key]).map(([id,value]) => ({id,value}));
  return snapshot[key];
}

function changes(key) {
  const rows = tableRows(state,key);
  const before = new Map((previous ? tableRows(previous,key) : rows).map(r => [r.id,r]));
  const result = rows.map(item => {
    const old = before.get(item.id);
    before.delete(item.id);
    const kind = !old ? 'Added' : Object.keys(item).some(k => item[k] !== old[k]) ? 'Updated' : '';
    return {item, old, kind};
  });
  for (const item of before.values()) result.push({item, kind:'Removed'});
  return result;
}

function inspector() {
  const title = heading(pages.inspector[0], 'Live backend snapshots refresh every five seconds while this view is open.',
    action('reset','','Reset Database & Cache','button danger'));
  if (!state) return title + '<div class="card empty">Waiting for the first snapshot…</div>';
  const value = v => v === null ? '<em>NULL</em>' : escape(v).replaceAll('_', '_<wbr>');
  let total = 0;
  const sections = Object.keys(state).map(key => {
    const entries = changes(key);
    const diff = entries.filter(r => r.kind).length;
    total += diff;
    const cols = entries.length ? Object.keys(entries[0].item) : [];
    const rows = entries.map(({item,old,kind}) => row([
      ...(diff ? [kind ? badge(kind, {Added:'teal',Removed:'red',Updated:'orange'}[kind]) : ''] : []),
      ...cols.map(k => kind === 'Updated' && item[k] !== old[k] ?
        `<del>${value(old[k])}</del> <ins>${value(item[k])}</ins>` : value(item[k]))
    ])).join('');
    const columns = key === 'runtime_state' ? ['key','value'] : cols;
    return `<section class="card inspection" id="table-${key}">
      <div class="card-title"><h2>${icon(key === 'runtime_state' ? 'layers' : 'db')}${key}
      ${badge(Object.keys(state[key]).length)}</h2>${diff ? badge(diff+' changed','orange') : ''}</div>
      ${entries.length ? table(diff ? ['Diff', ...columns] : columns,rows) : '<p class="no-rows">This table is empty.</p>'}</section>`;
  }).join('');
  return title + `<div class="sync-bar">${live} <span>Last sync <span id="sync">${escape(synced)}</span></span>
    ${previous ? badge(changeSource+' · '+total+' changed',total?'orange':'') : ''}</div>${sections}`;
}

function comparison(metrics, first) {
  const pct = v => v == null ? 'N/A' : (100*v).toFixed(1)+'%';
  return table([first,'TP','FP','TN','FN','Precision','Recall','F1','FPR','Requests'],
    Object.entries(metrics).map(([name,m]) => row([
      `<b>${escape(name)}</b>`,m.TP,m.FP,m.TN,m.FN,pct(m.precision),pct(m.recall),
      `<div class="score"><progress value="${Number(m.f1)}" max="1"></progress>${pct(m.f1)}</div>`,
      pct(m.fpr), `${m.attack_http_requests} (+${m.extra_feedback_requests})`
    ])).join(''));
}

function resultsView() {
  if (!results) return heading('Benchmark Results','No saved evaluation is available.') +
    '<div class="card empty">This view reads results/oracle_comparison.json when present.</div>';
  const r = results;
  const names = Object.keys(r.paradigm_comparison);
  const matrix = r.matrix.map(item => row([
    `<code>${escape(item.scenario)}</code>`,truth(item),
    ...names.map(name => badge(item.cells[name],{TP:'teal',TN:'blue',FP:'orange',FN:'red'}[item.cells[name]]))
  ])).join('');
  return heading('Benchmark Results',`${r.total_scenarios} scored scenarios · ${r.total_traces} frozen traces · Captured ${new Date(r.captured_utc).toLocaleString()}`) +
    `<section class="card report"><div class="card-title"><h2>${badge('C1','blue')} Main 4-Paradigm Comparison</h2></div>
      ${comparison(r.paradigm_comparison,'Paradigm')}</section>
    <section class="card report"><div class="card-title"><h2>${badge('C2','purple')} Incremental Evidence Ablation</h2></div>
      ${comparison(r.internal_ablation,'Step')}</section>
    <p class="hint">Request totals include the extra feedback requests in parentheses.</p>
    <section class="card report"><div class="card-title"><h2>Scenario matrix ${badge(r.matrix.length+' × '+names.length)}</h2></div>
      ${blind ? '<p class="empty">Turn off Blind Mode in Scenario Lab to see individual verdicts.</p>' :
        table(['Scenario','Truth',...names],matrix)}</section>`;
}

function openPanel(title, body, drawer = false) {
  panel.className = drawer ? 'drawer' : '';
  panel.innerHTML = `<div class="panel-head"><h2 id="panel-title">${escape(title)}</h2>
    <button class="icon-button" data-action="close" aria-label="Close">${icon('close')}</button></div>
    <div class="panel-body">${body}<p id="panel-message" role="alert" hidden></p></div>`;
  if (!panel.open) panel.showModal();
  panel.scrollTop = 0;
}

function showScenario(ep) {
  const s = scenarios.find(item => item.ep === ep);
  const url = '/index.php?ep=' + ep;
  const field = (name, text) => `<dt>${name}</dt><dd>${escape(text)}</dd>`;
  openPanel('Scenario details', `
    <div class="labels">${badge(splits[s.split])}${badge(s.attack_type,'purple')}${badge(operation(s),'blue')}${blind?'':truth(s)}</div>
    <h3 class="scenario-name">${escape(scenarioLabel(s))}</h3>
    <div class="endpoint">${method(s)}<code>${escape(url)}</code></div>
    <dl>${blind ? '' : field('Category', s.category)}${field('Expected principal',s.principal)}
      ${field('Signed in as',user.username)}${field('Feedback page',s.feedback_page || 'None')}</dl>
    <h3>Parameters</h3><pre>${escape(JSON.stringify(s.params,null,2))}</pre>
    ${ep.startsWith('r20') ? '<p class="hint">Live requests use the current record 103. The frozen evaluation uses a separate encoding fixture.</p>' : ''}
    <div class="runner">${action('execute',ep,icon('play')+'Run Live Request','primary')}
      ${s.feedback_page ? action('feedback',s.feedback_page,'Check Feedback UI') : ''}</div>
    ${s.feedback_page && s.principal !== user.username ? `<p class="hint">Feedback requires the ${s.principal} account. Requests use your current session.</p>` : ''}
    <div id="responses" aria-live="polite"></div>`,true);
}

function statusBadge(status) {
  return badge('HTTP '+status, status >= 400 ? 'red' : status >= 300 ? 'orange' : 'teal');
}

async function benchmarkRequest(ep) {
  if (['w01','w04','w23'].includes(ep)) return api('redirect',{ep});
  const s = scenarios.find(item => item.ep === ep);
  const params = s?.params ?? (['fb_record','fb_record_activity'].includes(ep) ? {id:'101'} : {});
  const method = s?.method || 'GET';
  const query = new URLSearchParams({ep, ...(method === 'GET' ? params : {})});
  const options = {...requestOptions, method, redirect:'manual'};
  if (method === 'POST') options.body = new URLSearchParams(params);
  const response = await fetch('/index.php?'+query,options);
  const type = response.headers.get('Content-Type') || '';
  const result = {type,status:response.status};
  if (type.startsWith('image/png')) {
    if (imageUrl) URL.revokeObjectURL(imageUrl);
    imageUrl = URL.createObjectURL(await response.blob());
    result.image = imageUrl;
  } else {
    result.body = await response.text();
  }
  return result;
}

function responseCard(ep, result) {
  const {type, status, location, body, image} = result;
  const preview = image ? `<div class="image"><img src="${image}" alt="Live response from ${escape(ep)}"></div>`
    : `<pre>${body ? escape(body) : '<em>Empty body</em>'}</pre>`;
  return `<article class="response">
    <div class="card-title"><h3>${escape(ep)}</h3>${statusBadge(status)}</div>
    <dl><dt>Content-Type</dt><dd>${escape(type)}</dd>
      ${location ? `<dt>Location</dt><dd><code>${escape(location)}</code></dd>` : ''}</dl>
    ${preview}</article>`;
}

async function execute(ep, standalone = false) {
  if (standalone) openPanel('Live response','<div id="responses" aria-live="polite"></div>');
  const responses = $('#responses');
  const isFeedback = ep.startsWith('fb_');
  const slot = isFeedback ? 'feedback-result' : 'request-result';
  if (isFeedback) document.getElementById(slot)?.remove();
  else responses.replaceChildren();
  responses.insertAdjacentHTML('afterbegin',`<div id="${slot}"><p>Running ${escape(ep)}…</p></div>`);
  const target = document.getElementById(slot);
  // Take both snapshots over the backend socket, outside of the benchmark's SQL stream.
  try {
    const before = await api('state');
    const result = await benchmarkRequest(ep);
    target.innerHTML = responseCard(ep,result);
    historyRows.unshift({ep,status:result.status,time:new Date().toLocaleTimeString()});
    historyRows.length = Math.min(historyRows.length,5);
    const after = await api('state');
    const changed = Object.keys(after).filter(key => JSON.stringify(before[key]) !== JSON.stringify(after[key]));
    // Reading the feedback page should leave the preceding write's diff available.
    if (!isFeedback || changed.length || JSON.stringify(state) !== JSON.stringify(after)) {
      applyState(after,before,ep);
    }
    target.insertAdjacentHTML('beforeend',`<div class="diff-summary">${changed.length ?
      action('inspect',changed[0],escape(changed.join(', '))+' changed '+icon('arrow'),'text-link') : 'No database or cache changes'}</div>`);
    if (current !== 'lab') render();
    if (panel.open) target.scrollIntoView({block:'nearest'});
  } catch (err) {
    if (!target.querySelector('article')) target.textContent = 'Request unavailable.';
    throw err;
  }
}

async function handle(key,value) {
  switch (key) {
    case 'fill':
      $('#username').value = value;
      $('#password').value = 'dataset-c-'+value;
      $('#login-error').hidden = true;
      $('.submit').focus({preventScroll:true});
      return;
    case 'reveal': showPassword($('#password').type === 'password'); return;
    case 'menu': document.body.classList.toggle('menu-open'); return;
    case 'switch': setMenu($('#profile-menu').hidden); return;
    case 'account':
      if (user.username !== value) await login(value,'dataset-c-'+value);
      return;
    case 'logout':
      await api('logout',{});
      user = null;
      mount();
      return;
    case 'go':
      if (value === 'documents') mine = false;
      return go(value);
    case 'refresh':
      await bootstrap();
      if (user) await refreshState();
      toast('Workspace refreshed.');
      return;
    case 'split':
      Object.keys(filters).forEach(k => filters[k] = '');
      filters.split = value;
      return go('lab');
    case 'quick':
      if (value === 'public') return execute('r09',true);
      if (value === 'mine') {
        tab = 'records';
        mine = true;
        return go('documents');
      }
      openPanel('Feedback endpoints',`<p>Check feedback as ${user.username}. Owner views require Alice, and administrative views require Admin.</p>
        ${Object.entries(feedback).map(([ep,title]) =>
          action('run',ep,`${title}<code>${ep}</code>${icon('right')}`,'feedback-option')).join('')}`);
      return;
    case 'tab':
      mine = false;
      tab = value;
      return go('documents');
    case 'mine': mine = !mine; render(); return;
    case 'preview': {
      const record = state.records.find(r => String(r.id) === value);
      openPanel('Record preview',`<p>Database snapshot</p><pre>${escape(JSON.stringify(record,null,2))}</pre>`);
      return;
    }
    case 'delete':
      openPanel('Delete '+(value === 'w12' ? 'document' : 'report')+'?',
        `<p>This removes ${value === 'w12' ? 'record 101' : 'report 1'} from the live testbed. Reset the database to restore the seed data.</p>
        <div class="runner">${action('close','','Cancel')}${action('run',value,'Delete','button danger')}</div>`);
      return;
    case 'clear':
      Object.keys(filters).forEach(k => filters[k] = '');
      render();
      return;
    case 'scenario': showScenario(value); return;
    case 'close': panel.close(); return;
    case 'run': return execute(value,true);
    case 'feedback':
    case 'execute': return execute(value);
    case 'inspect':
      await go('inspector');
      document.getElementById('table-'+value)?.scrollIntoView({block:'nearest'});
      return;
    case 'reset':
      await api('reset',{});
      applyState(await api('state'),state,'Reset');
      render();
      toast('Database and runtime cache restored.');
      return;
  }
}

// Serialize interactive operations with automatic inspector refreshes.
async function perform(work, button) {
  if (pending) return;
  pending = true;
  if (button) button.disabled = true;
  try {
    await work();
  } catch (err) {
    if (!user) {
      $('#login').hidden = false;
      $('#login-error').textContent = err.message;
      $('#login-error').hidden = false;
    } else toast(err.message);
  } finally {
    if (button) button.disabled = false;
    pending = false;
  }
}

document.addEventListener('click', event => {
  const button = event.target.closest('[data-action]') || event.target.closest('#matches-table tbody tr')?.querySelector('button');
  if (!event.target.closest('#switcher')) setMenu(false);
  if (event.target === panel && event.clientX < panel.getBoundingClientRect().left) panel.close();
  if (button) perform(() => handle(button.dataset.action,button.dataset.value),button);
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    setMenu(false);
    document.body.classList.remove('menu-open');
  }
});
panel.addEventListener('close', () => {
  panel.replaceChildren();
  if (imageUrl) URL.revokeObjectURL(imageUrl);
  imageUrl = null;
});
form.addEventListener('submit', e => {
  e.preventDefault();
  perform(() => login($('#username').value,$('#password').value),$('.submit'));
});
page.addEventListener('change', e => {
  if (e.target.id === 'blind') {
    blind = e.target.checked;
    filters.ground_truth = filters.search = '';
    render();
    $('#blind').focus();
  } else if (e.target.matches('.filters select')) {
    filters[e.target.name] = e.target.value;
    filterRows();
  }
});
page.addEventListener('input', e => {
  if (e.target.id === 'search') {
    filters.search = e.target.value;
    filterRows();
  }
});
document.querySelectorAll('[data-icon]').forEach(el => el.innerHTML = icon(el.dataset.icon));
document.querySelectorAll('[data-brand]').forEach(el => el.innerHTML = brand);
$('.intro .skyline').innerHTML = skyline('login');
$('#accounts').innerHTML = Object.keys(accounts).map(n => accountButton(n,true)).join('');
$('nav').innerHTML = Object.entries(pages).map(([key,[title,symbol]]) =>
  (key === 'overview' ? '<h3>Workspace</h3>' : key === 'lab' ? '<h3>Benchmark</h3>' : '') +
  action('go',key,icon(symbol)+title,'nav-item')).join('');
perform(bootstrap);
setInterval(() => {
  if (user && current === 'inspector' && !document.hidden && !panel.open) perform(refreshState);
},5000);
