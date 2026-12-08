'use strict';

const $ = id => document.getElementById(id);
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const label = theme === 'dark' ? 'Включить светлую тему' : 'Включить тёмную тему';
  $('theme').setAttribute('aria-label', label);
  $('theme').title = label;
}
applyTheme(localStorage.getItem('sentra.theme') || 'light');
$('theme').onclick = () => {
  const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(theme);
  localStorage.setItem('sentra.theme', theme);
};

const levels = {low: 'Низкий риск', medium: 'Средний риск', high: 'Высокий риск'};
const states = {queued: 'В очереди', running: 'Выполняется', failed: 'Ошибка'};
const pending = row => row.status === 'queued' || row.status === 'running';
let watched, watchTimer, historyTimer;
let kind = 'url';
let busy = false;

function select(next) {
  kind = next;
  const url = next === 'url';
  $('urlBox').hidden = !url;
  $('modelPicker').hidden = !url;
  $('fileBox').hidden = url;
  $('fileHint').hidden = url;
  $('urlTab').setAttribute('aria-pressed', url);
  $('fileTab').setAttribute('aria-pressed', !url);
  $('note').textContent = url ? 'Проверка без перехода на сайт' : 'Анализ заголовков без запуска файла';
  $('error').textContent = '';
  $('report').hidden = true;
}

$('urlTab').onclick = () => select('url');
$('fileTab').onclick = () => select('file');
$('urlProfile').onchange = () => select('url');
const filePlaceholder = $('filename').textContent;
$('file').onchange = () => {
  const file = $('file').files[0];
  $('filename').textContent = file ? file.name : filePlaceholder;
  $('error').textContent = '';
  $('report').hidden = true;
};
$('url').oninput = () => {
  $('error').textContent = '';
  $('report').hidden = true;
};
$('paste').onclick = async () => {
  try {
    $('url').value = (await navigator.clipboard.readText()).trim();
    $('url').oninput();
  } catch {
    $('error').textContent = 'Браузер ограничил доступ к буферу обмена. Вставьте ссылку в поле вручную.';
  }
  $('url').focus();
};

async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) {
    const error = Error(data.error || 'Ошибка сервера.');
    error.status = response.status;
    throw error;
  }
  return data;
}

function verdict(row) {
  const value = row.level || row.status;
  return el('span', levels[value] || states[value], 'risk ' + value);
}

function facts(items) {
  const grid = el('dl', undefined, 'detailgrid');
  for (const [key, value] of Object.entries(items)) grid.append(el('dt', key), el('dd', value));
  return grid;
}

function showReport(box, row) {
  const heading = el('div', undefined, 'heading');
  heading.append(el('h3', row.name), verdict(row));
  box.replaceChildren(heading);
  if (row.error) box.append(el('p', row.error));
  if (pending(row) || row.status === 'failed') return;
  box.append(el('p', 'Оценка риска ' + row.score.toLocaleString('ru-RU') + ' из 100 · модель ' + (row.model_version || 'v1')));
  if (row.observations) box.append(facts(row.observations));
  const details = el('details');
  details.append(el('summary', 'Признаки объекта'), facts(row.features));
  box.append(details);
}

function formatTime(date) {
  const time = date.toLocaleTimeString('ru-RU', {hour:'2-digit', minute:'2-digit'});
  const today = new Date();
  const day = date.toDateString() === today.toDateString() ? 'Сегодня' :
    date.toLocaleDateString('ru-RU', {day:'numeric', month:'short', year:date.getFullYear() === today.getFullYear() ? undefined : 'numeric'});
  return day + ', ' + time;
}

function list(box, rows) {
  box.replaceChildren();
  if (!rows.length) {
    box.append(el('p', 'Здесь появятся результаты ваших проверок.', 'empty'));
    return;
  }
  const labels = el('div', undefined, 'columns');
  for (const name of ['Тип', 'Объект', 'Дата и время', 'Балл из 100', 'Результат']) {
    labels.append(el('span', name));
  }
  box.append(labels);
  for (const row of rows) {
    const button = el('button', undefined, 'record');
    const time = el('time', formatTime(new Date(row.created)));
    time.dateTime = row.created;
    const type = el('span', row.kind === 'url' ? 'URL' : 'PE', 'type');
    const score = el('span', '—', 'score');
    if (Number.isFinite(row.score)) {
      score.textContent = row.score.toLocaleString('ru-RU');
      score.style.setProperty('--score', row.score + '%');
      score.append(el('span', ' из 100', 'sr-only'));
    }
    button.append(type, el('strong', row.name), time, score, verdict(row));
    button.onclick = () => {
      showReport($('detail'), row);
      $('dialog').dataset.scanId = row.id;
      $('dialog').dataset.status = row.status;
      $('dialog').showModal();
    };
    box.append(button);
  }
}

async function refresh() {
  clearTimeout(historyTimer);
  try {
    const rows = await api('/api/scans');
    list($('recent'), rows.slice(0,4));
    list($('all'), rows);
    const dialog = $('dialog');
    const detail = rows.find(row => row.id === dialog.dataset.scanId);
    if (dialog.open && detail && dialog.dataset.status !== detail.status) {
      dialog.dataset.status = detail.status;
      showReport($('detail'), detail);
    }
    if (rows.some(pending)) historyTimer = setTimeout(refresh, 2000);
  } catch {
    for (const id of ['recent','all']) $(id).textContent = 'Не удалось загрузить журнал.';
    historyTimer = setTimeout(refresh, 5000);
  }
}

function watch(id) {
  clearTimeout(watchTimer);
  watched = id;
  sessionStorage.setItem('sentra.pending', id);
  async function poll() {
    try {
      const row = await api('/api/scans/' + id);
      if (watched !== id) return;
      showReport($('report'), row);
      if (!pending(row)) {
        watched = null;
        sessionStorage.removeItem('sentra.pending');
        await refresh();
        return;
      }
    } catch (error) {
      if (watched !== id) return;
      $('error').textContent = error.message;
      if (error.status === 404) {
        sessionStorage.removeItem('sentra.pending');
        watched = null;
        return;
      }
    }
    watchTimer = setTimeout(poll, 1200);
  }
  poll();
}

$('close').onclick = () => $('dialog').close();
$('form').onsubmit = async event => {
  event.preventDefault();
  if (busy) return;
  const url = kind === 'url';
  const file = $('file').files[0];
  const address = $('url').value.trim();
  $('error').textContent = '';
  $('report').hidden = true;
  if ((url && !address) || (!url && !file)) {
    $(url ? 'url' : 'file').focus();
    $('error').textContent = url ? 'Введите адрес сайта.' : 'Выберите файл.';
    return;
  }
  if (!url && file.size > 10 * 1024 * 1024) {
    $('error').textContent = 'Допустимый размер файла — до 10 МБ.';
    return;
  }
  busy = true;
  const controls = $('form').querySelectorAll('button, input, select');
  controls.forEach(control => control.disabled = true);
  $('submitText').textContent = 'Отправляем…';
  try {
    const headers = url ? {'Content-Type':'application/json'} :
      {'Content-Type':'application/octet-stream', 'X-File-Name': encodeURIComponent(file.name)};
    const body = url ? JSON.stringify({url:address, profile:$('urlProfile').value}) : file;
    const row = await api('/api/scans/' + kind, {method:'POST', headers, body});
    showReport($('report'), row);
    $('report').hidden = false;
    $('report').focus({preventScroll:true});
    watch(row.id);
    await refresh();
  } catch (error) {
    $('error').textContent = error.message;
  } finally {
    busy = false;
    controls.forEach(control => control.disabled = false);
    $('submitText').textContent = 'Проверить';
  }
};

function resultTable(caption, columns, rows) {
  const table = el('table');
  table.append(el('caption', caption));
  const heading = table.createTHead().insertRow();
  for (const name of columns) {
    const th = el('th', name);
    th.scope = 'col';
    heading.append(th);
  }
  const body = table.createTBody();
  for (const values of rows) {
    const tr = body.insertRow();
    values.forEach((value, index) => {
      const cell = tr.insertCell();
      cell.dataset.label = columns[index];
      cell.textContent = value;
    });
  }
  return table;
}
function showBenchmarks(b){
 const names={url:'Основная',url_brand:'Бренды в URL',url_mixed:'Смешанная'};
 const fmt=n=>n.toLocaleString('ru-RU',{maximumFractionDigits:1});
 const urlRows=Object.entries(b.url.arms).map(([k,arm])=>{
  const {tp,fp,fn,tn}=arm.test;
  return [names[k],fmt(arm.threshold),tp+' / '+(tp+fn),fmt(1000*fp/(fp+tn))];
 });
 const fileRows=[];
 const range=a=>a[0]===a[1]?a[0]:a.join('–');
 for(const [arch,models] of Object.entries(b.files)){
  for(const [engine,m] of Object.entries(models)){
   fileRows.push([arch.toUpperCase(),engine==='ember'?'EMBER':'Sentra',range(m.tp_range)+' / '+m.positive,range(m.fp_range)+' / '+m.negative]);
  }
 }
 $('benchmarkBody').replaceChildren(
  el('p','Пороги подобраны на валидации с бюджетом '+b.url.budget_per_1000+' ложных тревог на 1 000 легитимных адресов. Тест охватывает '+fmt(b.url.test.rows)+' адресов за '+b.url.test.start+' — '+b.url.test.end+'.'),
  resultTable('Фишинговые адреса', ['Модель','Порог','Найдено угроз','Ложных на 1 000'],urlRows),
  resultTable('Исполняемые файлы', ['Набор','Модель','Найдено угроз','Тревог среди легитимных'],fileRows),
  el('p','Диапазоны учитывают поля PE-заголовка, отсутствующие в наборе. Бюджет ложных тревог на валидации — 5%.'),
  el('p','Медианы на '+b.cost_files+' подписанных файлах Windows. Sentra — '+b.cost.sentra.ms.toLocaleString('ru-RU',{maximumFractionDigits:2})+' мс и '+fmt(b.cost.sentra.peak_rss_mib)+' МиБ пиковой памяти процесса. EMBER — '+fmt(b.cost.ember.ms)+' мс и '+fmt(b.cost.ember.peak_rss_mib)+' МиБ.'));
}

const modelInfo = {
  url: ['Основная модель', 'GramBeddings', 'Случайный лес и фрагменты URL'],
  url_brand: ['Бренды в URL', 'PhreshPhish', 'Случайный лес с признаками брендов'],
  url_mixed: ['Три источника', 'GramBeddings, Ebbu2017, PhreshPhish', 'Структура, бренды и фрагменты URL'],
  file: ['Файлы Windows', 'ClaMP', 'Случайный лес по заголовкам PE']
};

function showModels(models) {
  const format = number => number.toLocaleString('ru-RU', {maximumFractionDigits:1});
  $('metrics').replaceChildren();
  for (const [key, [title, dataset, method]] of Object.entries(modelInfo)) {
    const m = models[key];
    const card = el('article');
    const info = el('details');
    info.append(el('summary', 'О модели'), el('p', method), el('p', dataset),
      facts({'Обучение':format(m.train), 'Тест':format(m.test), 'Порог высокого риска':format(m.threshold),
             'Пропущено угроз':format(m.fn)}));
    card.append(el('h3', title), facts({
      'Полнота': format(100*m.tp/(m.tp+m.fn))+'%',
      'Точность (precision)': format(100*m.tp/(m.tp+m.fp))+'%',
      'Ложных на 1 000 легитимных': format(1000*m.fp/(m.fp+m.tn))
    }), info);
    $('metrics').append(card);
  }
}

async function route() {
  const hash = location.hash.slice(1);
  const view = ['history','models'].includes(hash) ? hash : 'scanner';
  document.querySelectorAll('.view').forEach(section => section.hidden = section.id !== view);
  document.querySelectorAll('nav a').forEach(link => {
    if (link.hash === '#' + view) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  document.title = $(view).querySelector('h1').textContent + ' — Sentra';
  if (view === 'models') {
    try {
      const [models, benchmarks] = await Promise.all([api('/api/models'), api('/api/benchmarks')]);
      showModels(models);
      showBenchmarks(benchmarks);
      $('benchmarks').hidden = false;
    } catch {
      $('metrics').textContent = 'Не удалось загрузить метрики.';
      $('benchmarks').hidden = true;
    }
  } else {
    await refresh();
  }
}

window.addEventListener('hashchange', route);
route();
const saved = sessionStorage.getItem('sentra.pending');
if (saved && /^[0-9a-f]{32}$/.test(saved)) {
  $('report').hidden = false;
  $('report').textContent = 'Загрузка результата…';
  watch(saved);
}
