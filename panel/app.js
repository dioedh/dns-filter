/* Delete& DNS Filter - 本地面板前端（纯 HTTP 后端，无 KSU 依赖）
 * 约束：零外链、只走 cgi-bin/api、长任务异步轮询、渲染不拼 HTML
 */
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

/* 请求体格式：第一行 action，其后每行一个 base64 参数（避免 URL 编码问题） */
async function api(action, ...args) {
  const body = [action].concat(args.map(a => b64encode(String(a)))).join('\n');
  let resp;
  try {
    resp = await fetch('/cgi-bin/api', {
      method: 'POST',
      body: body,
      cache: 'no-store',
      headers: { 'Content-Type': 'text/plain;charset=UTF-8' }
    });
  } catch (e) {
    throw new Error('面板服务未响应，请在面具里点一次「操作」重开面板');
  }
  if (!resp.ok) throw new Error('HTTP ' + resp.status);
  const txt = (await resp.text()).trim();
  if (!txt) throw new Error('后端无返回，请检查模块是否已安装');
  let j;
  try { j = JSON.parse(txt); } catch (e) { throw new Error('返回格式异常：' + txt.slice(0, 60)); }
  if (j.ok === false) throw new Error(j.msg || '操作失败');
  return j;
}

/* ---------- base64 ---------- */
function b64decode(s) {
  if (!s) return '';
  const bin = atob(s.replace(/\s/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
function b64encode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

/* ---------- UI 基础 ---------- */
let toastTimer = null;
function toast(msg, ms) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), ms || 2200);
}
function $(id) { return document.getElementById(id); }

document.querySelectorAll('nav button').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('nav button').forEach(b => b.classList.remove('on'));
    btn.classList.add('on');
    document.querySelectorAll('section').forEach(s => s.classList.remove('on'));
    $('tab-' + btn.dataset.tab).classList.add('on');
    if (btn.dataset.tab === 'subs') { loadSubs(); loadSettings(); }
    if (btn.dataset.tab === 'rules') { loadManual(); loadWhitelist(); loadSettings(); }
    if (btn.dataset.tab === 'settings') loadSettings();
    if (btn.dataset.tab === 'logs') loadLog('main');
    if (btn.dataset.tab === 'status') loadStatus();
  });
});

/* ---------- 状态 ---------- */
async function loadStatus() {
  try {
    const r = await api('status');
    const d = r.data;
    $('ver').textContent = d.ver || 'v1.0.0';
    $('k-mos').textContent = d.mosdns ? '运行中' : '未运行';
    $('k-mos').style.color = d.mosdns ? 'var(--ok)' : 'var(--err)';
    $('k-nft').textContent = d.conflict ? '已让路' : (d.hijack ? '已启用' : '未启用');
    $('k-nft').style.color = d.conflict ? 'var(--warn)' : (d.hijack ? 'var(--ok)' : 'var(--err)');
    $('k-block').textContent = d.block;
    $('k-wl').textContent = d.whitelist;
    $('k-manual').textContent = d.manual;
    $('k-rej').textContent = d.rejects;
    $('k-time').textContent = '上次更新：' + d.updated;
    const c = $('k-conflict');
    c.textContent = d.conflict ? ('已让路：检测到 ' + d.conflict + ' 占用 DNS，本模块不劫持') : '';
    const dot = $('dot');
    dot.className = 'dot ' + (!d.mosdns ? 'warn' : (d.hijack || d.conflict ? 'on' : 'warn'));
    const sw = d.sw || {};
    document.querySelectorAll('.sw').forEach(el => {
      const k = el.dataset.key;
      el.classList.toggle('on', !!sw[k]);
    });
  } catch (e) {
    toast(e.message, 3200);
  }
}

/* ---------- 订阅 ---------- */
async function loadSubs() {
  const box = $('sub-list');
  box.textContent = '';
  const tip = document.createElement('div');
  tip.className = 'empty';
  tip.textContent = '加载中…';
  box.appendChild(tip);
  try {
    const r = await api('sub.list');
    box.textContent = '';
    const list = r.data || [];
    if (!list.length) {
      const e = document.createElement('div');
      e.className = 'empty';
      e.textContent = '还没有订阅，先在上面添加一条';
      box.appendChild(e);
      return;
    }
    list.forEach(item => box.appendChild(renderSubRow(item)));
  } catch (e) {
    box.textContent = '';
    const er = document.createElement('div');
    er.className = 'empty';
    er.textContent = e.message;
    box.appendChild(er);
  }
}

function renderSubRow(item) {
  const row = document.createElement('div');
  row.className = 'row';

  const grow = document.createElement('div');
  grow.className = 'grow';
  const nm = document.createElement('div');
  nm.className = 'nm';
  nm.textContent = item.name || ('订阅 ' + item.idx);
  const sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = item.url + ' · ' + item.count + ' 行';
  grow.appendChild(nm);
  grow.appendChild(sub);

  const sw = document.createElement('button');
  sw.className = 'sw' + (item.on ? ' on' : '');
  sw.addEventListener('click', async () => {
    try { await api('sub.toggle', String(item.idx)); loadSubs(); toast('已切换'); }
    catch (e) { toast(e.message, 3000); }
  });

  const test = document.createElement('button');
  test.className = 'btn ghost sm';
  test.textContent = '测速';
  test.addEventListener('click', async () => {
    test.textContent = '…';
    try {
      const r = await api('sub.test', String(item.idx));
      const code = r.data.http;
      test.textContent = code === '200' ? '正常' : ('HTTP ' + code);
      toast(code === '200' ? '链接可访问' : '返回 HTTP ' + code, 2600);
    } catch (e) { test.textContent = '失败'; toast(e.message, 3000); }
  });

  const del = document.createElement('button');
  del.className = 'btn danger sm';
  del.textContent = '删除';
  del.addEventListener('click', async () => {
    del.disabled = true;
    try { await api('sub.del', String(item.idx)); loadSubs(); toast('已删除'); }
    catch (e) { del.disabled = false; toast(e.message, 3000); }
  });

  row.appendChild(grow);
  row.appendChild(sw);
  row.appendChild(test);
  row.appendChild(del);
  return row;
}

$('btn-sub-add').addEventListener('click', async () => {
  const name = $('sub-name').value.trim();
  const url = $('sub-url').value.trim();
  if (!/^https?:\/\//i.test(url)) { toast('请填写 http/https 链接', 2600); return; }
  try {
    await api('sub.add', b64encode((name || '订阅') + '|' + url));
    $('sub-name').value = '';
    $('sub-url').value = '';
    loadSubs();
    toast('已添加，点“更新订阅并应用”生效');
  } catch (e) { toast(e.message, 3200); }
});

/* ---------- 手动规则 ---------- */
async function readAllManual() {
  let all = '', off = 1, total = 1, guard = 0;
  while (off <= total && guard < 60) {
    guard++;
    const r = await api('manual.get', String(off), '500');
    const d = r.data;
    total = d.total || 0;
    if (!d.b64) break;
    all += atobLines(d.b64);
    off += 500;
    if (total === 0) break;
  }
  return all;
}
function atobLines(b64) {
  const bin = atob((b64 || '').replace(/\s/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function loadManual() {
  const ta = $('manual-editor');
  ta.value = '载入中…';
  try {
    ta.value = await readAllManual();
    updateManualStat();
  } catch (e) {
    ta.value = '';
    toast(e.message, 3200);
  }
}

function updateManualStat() {
  const v = $('manual-editor').value;
  const lines = v.split('\n');
  let n = 0;
  lines.forEach(l => {
    const t = l.trim();
    if (!t || t[0] === '!' || t[0] === '#') return;
    n++;
  });
  $('manual-stat').textContent = '共 ' + lines.length + ' 行，有效规则 ' + n + ' 条';
}

async function saveText(target, text) {
  const b64 = b64encode(text);
  const begin = await api('blob.begin');
  const id = begin.data.id;
  const CH = 2800;
  for (let i = 0; i < b64.length; i += CH) {
    const r = await api('blob.add', id, b64.slice(i, i + CH));
    if (!r.ok) { await api('blob.cancel', id); throw new Error(r.msg); }
  }
  const r = await api('blob.save', id, target);
  return r.data;
}

$('manual-editor').addEventListener('input', updateManualStat);
$('btn-manual-load').addEventListener('click', loadManual);

$('btn-manual-save').addEventListener('click', async () => {
  const btn = $('btn-manual-save');
  btn.disabled = true; btn.textContent = '保存中…';
  try {
    const r = await saveText('manual', $('manual-editor').value);
    toast('已保存 ' + r.lines + ' 行，正在编译…');
    const a = await api('apply');
    const st = await waitJob(a.data.job);
    toast(st === 'done' ? '规则已生效' : '编译未成功，详见日志', 3000);
    loadStatus();
  } catch (e) {
    toast(e.message, 3600);
  } finally {
    btn.disabled = false; btn.textContent = '保存并应用';
  }
});

/* ---------- 白名单 ---------- */
async function loadWhitelist() {
  try {
    const r = await api('whitelist.get');
    $('wl-editor').value = atobLines(r.data.b64);
  } catch (e) { toast(e.message, 3000); }
}
$('btn-wl-save').addEventListener('click', async () => {
  try {
    await saveText('whitelist', $('wl-editor').value);
    toast('白名单已保存，正在应用…');
    const a = await api('apply');
    await waitJob(a.data.job);
    toast('已生效');
  } catch (e) { toast(e.message, 3600); }
});

/* ---------- 任务 ---------- */
async function waitJob(id, onTick) {
  if (!id) return 'none';
  for (let i = 0; i < 120; i++) {
    await sleep(1000);
    let d = null;
    try { const r = await api('job.status', id); d = r.data; } catch (e) { return 'fail'; }
    const st = d && d.state ? d.state : 'none';
    if (onTick) onTick(st, d && d.msg);
    if (st === 'done' || st === 'fail') return st;
  }
  return 'timeout';
}

async function runUpdate() {
  const btn = $('btn-update-all');
  const line = $('job-line');
  btn.disabled = true; btn.textContent = '更新中…';
  try {
    const a = await api('update');
    const st = await waitJob(a.data.job, (s, m) => { line.textContent = m || ('状态：' + s); });
    line.textContent = st === 'done' ? '已完成' : '未成功：' + st;
    toast(st === 'done' ? '订阅已更新并生效' : '更新失败，已保留旧规则', 3000);
    loadStatus();
  } catch (e) {
    toast(e.message, 3600);
    line.textContent = e.message;
  } finally {
    btn.disabled = false; btn.textContent = '更新订阅并应用';
  }
}
$('btn-update-all').addEventListener('click', runUpdate);
$('btn-refresh-status').addEventListener('click', loadStatus);

/* ---------- 设置 ---------- */
async function loadSettings() {
  try {
    const r = await api('config.get');
    const d = r.data;
    const map = { v6: 'v6', doh_block: 'doh_block', query_log: 'query_log', regex: 'regex', strict: 'strict', auto_update: 'auto_update', whitelist: 'whitelist', blacklist: 'blacklist' };
    document.querySelectorAll('.sw').forEach(el => {
      const k = map[el.dataset.key];
      if (k) el.classList.toggle('on', !!d[k]);
    });
    const hi = $('in-hours');
    if (hi) hi.value = d.hours || 6;
    const up = await api('upstream.get');
    const uVal = atobLines(up.data.b64).trim();
    const shown = (up.data.sys || '').trim();
    $('up-current').textContent = (uVal === 'system')
      ? (shown ? '已跟随：' + shown : '已跟随（当前网络未下发，将回退公共 DNS）')
      : (uVal ? '固定：' + uVal.replace(/\n/g, ' / ') : '未设置');
  } catch (e) { toast(e.message, 3000); }
}

document.querySelectorAll('.sw').forEach(el => {
  el.addEventListener('click', async () => {
    const key = el.dataset.key;
    const next = el.classList.contains('on') ? 0 : 1;
    try {
      await api('config.set', key, String(next));
      el.classList.toggle('on', !!next);
      if (key === 'whitelist' || key === 'blacklist') {
        toast(next ? '已开启，正在重新编译规则…' : '已关闭，正在重新编译规则…', 3000);
        const a = await api('recompile');
        const st = await waitJob(a.data.job);
        toast(st === 'done' ? '已生效' : '编译未成功，详见日志', 3000);
        loadStatus();
        return;
      }
      toast(key === 'doh_block' && next ? '已开启，重启模块后生效（私有 DNS 会失效）' : '已保存', 2800);
    } catch (e) { toast(e.message, 3000); }
  });
});

$('btn-hours-save').addEventListener('click', async () => {
  const v = parseInt($('in-hours').value, 10);
  if (!(v >= 1 && v <= 720)) { toast('周期需在 1-720 小时之间', 3200); return; }
  try {
    await api('config.set', 'hours', String(v));
    toast('已保存：每 ' + v + ' 小时自动更新', 2800);
  } catch (e) { toast(e.message, 3200); }
});

/* ---------- 日志 ---------- */
let logTarget = 'main';
document.querySelectorAll('[data-log]').forEach(b => {
  b.addEventListener('click', () => { logTarget = b.dataset.log; loadLog(logTarget); });
});
async function loadLog(which) {
  if (which) logTarget = which;
  const box = $('log-box');
  box.textContent = '加载中…';
  try {
    const r = await api('log.tail', logTarget === 'rejects' ? 'rejects' : 'main', '200');
    const txt = atobLines(r.data.b64 || '');
    box.textContent = txt || '（暂无内容）';
    box.scrollTop = box.scrollHeight;
  } catch (e) { box.textContent = e.message; }
}
$('btn-log-refresh').addEventListener('click', () => loadLog());

/* ---------- 启动 ---------- */
window.addEventListener('load', () => {
  loadStatus();
});
