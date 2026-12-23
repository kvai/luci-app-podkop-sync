'use strict';
'require view';
'require rpc';
'require poll';
'require uci';
'require ui';
'require dom';
'require form';

/* ubus-методы провайдера luci.podkop_sub */
/* urltest: человек согласился перевести целевую секцию podkop в режим URLTest */
var callSync = rpc.declare({ object: 'luci.podkop_sub', method: 'sync', params: [ 'urltest' ] });
var callAssign = rpc.declare({ object: 'luci.podkop_sub', method: 'assign',
	params: [ 'action', 'dest', 'key', 'expected', 'revision' ] });
var callAssignStatus = rpc.declare({ object: 'luci.podkop_sub', method: 'assign_status', params: [ 'ticket' ] });
var callRoute = rpc.declare({ object: 'luci.podkop_sub', method: 'route', nobatch: true });
var callStatus = rpc.declare({ object: 'luci.podkop_sub', method: 'status' });
var callCronStatus = rpc.declare({ object: 'luci.podkop_sub', method: 'cron_status' });
/* обновление самого плагина из GitHub Release */
var callCheckUpdate = rpc.declare({ object: 'luci.podkop_sub', method: 'check_update' });
var callUpdate = rpc.declare({ object: 'luci.podkop_sub', method: 'update' });
var callUpdateStatus = rpc.declare({ object: 'luci.podkop_sub', method: 'update_status' });

/* ВАЖНО: данные из подписки и статуса передаём в E() только МАССИВОМ детей.
   Строка третьим аргументом уходит в innerHTML, и имя/хост ноды из чужой
   подписки исполнились бы как HTML в сессии администратора (XSS). */

/* Разбор ссылки для таблицы (имя/протокол/сеть/хост/порт).
   Полностью percent-encoded фрагмент декодируется здесь. */
function parseNode(link) {
	/* хост не содержит «:» — иначе «:цифры» в имени ноды принимались бы за порт */
	var m = /^(?:vless|hy2|hysteria2):\/\/([^@]+)@([^:\/?#]+):(\d+)\/?(?:\?([^#]*))?(?:#(.*))?$/i.exec(link);
	if (!m)
		return null;

	var params = {};
	(m[4] || '').split('&').forEach(function(kv) {
		if (!kv) return;
		var i = kv.indexOf('=');
		var k = (i < 0) ? kv : kv.slice(0, i);
		var v = (i < 0) ? '' : kv.slice(i + 1);
		try { params[k] = decodeURIComponent(v.replace(/\+/g, ' ')); }
		catch (e) { params[k] = v; }
	});

	var name = m[5] || '';
	try { name = decodeURIComponent(name); } catch (e) {}

	if (/^(?:hy2|hysteria2):/i.test(link))
		return { name: name || '—', proto: 'Hysteria 2', net: 'quic', host: m[2], port: m[3] };

	var sec = params.security || 'none';
	var net = params.type || 'tcp';
	var proto = 'VLESS';
	if (sec === 'reality') proto += ' · REALITY';
	else if (sec === 'tls') proto += ' · TLS';

	return { name: name || '—', proto: proto, net: net, host: m[2], port: m[3] };
}

function fmtTime(epoch) {
	epoch = parseInt(epoch, 10);
	if (!epoch)
		return _('никогда');
	return new Date(epoch * 1000).toLocaleString();
}

/* scoped-стили: theme-agnostic (rgba-оверлеи + currentColor), работают в
   тёмной и светлой теме LuCI без знания её палитры. */
var PKS_CSS =
	'.pks-route{font-size:13px;margin:6px 0;line-height:1.45}' +
	'.pks-route-note{font-size:12px;opacity:.8;margin-top:3px}' +
	'.pks-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:.4rem 0 .6rem}' +
	'.pks-tile{background:rgba(128,128,128,.12);border-radius:8px;padding:10px 14px}' +
	'.pks-tile .l{font-size:12px;opacity:.7}' +
	'.pks-tile .v{font-size:22px;font-weight:500;line-height:1.3}' +
	'.pks-cap{font-size:12px;opacity:.7;margin:0 0 1rem}' +
	'.pks-bar{display:flex;align-items:center;gap:10px;margin:.2rem 0 .5rem;flex-wrap:wrap}' +
	'.pks-bar .t{font-size:15px;font-weight:500}' +
	'.pks-pill{font-size:12px;opacity:.85;background:rgba(128,128,128,.15);border-radius:20px;padding:2px 9px}' +
	'.pks-flt{margin-left:auto}' +
	'.pks-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin:.2rem 0 1.1rem}' +
	/* Заголовок и значок версии центрируются обычным flex. Чтобы середина считалась
	   по строчным буквам заголовка (их большинство, глаз видит центр там), строка
	   заголовка обрезается по их высоте (text-box). Браузер без поддержки свойства
	   просто проигнорирует его и отцентрирует по строке. min-height возвращает заголовку
	   высоту обычной строки, чтобы буквы не выступали за его границы. */
	'.pks-head h2{margin:0;padding:0;min-height:1.2em;display:flex;align-items:center;gap:10px}' +
	'.pks-title{display:block;line-height:1.2;text-box:trim-both ex alphabetic}' +
	'.pks-upd{font-size:12px;font-weight:400;display:inline-flex;align-items:center;gap:8px;white-space:nowrap}' +
	'.pks-upd .btn{font-size:12px;padding:2px 10px;line-height:1.4;min-height:0}' +
	'.pks-upd-off{opacity:.7}' +
	'.pks-ver{font-size:12px;font-weight:400;line-height:1;color:#fff;background:tomato;border:1px solid tomato;border-radius:5px;padding:3px 6px;white-space:nowrap}' +
	'.pks-card{border:1px solid rgba(128,128,128,.2);border-radius:10px;background:rgba(128,128,128,.04);padding:14px 16px;margin:0 0 14px}' +
	'.pks-card>.pks-bar{border-bottom:1px solid rgba(128,128,128,.2);padding-bottom:10px;margin:0 0 4px}' +
	'.pks-card .pks-tiles{margin:0 0 .5rem}' +
	'.pks-card>.pks-cap:last-child{margin:0}' +
	'.pks-wrap{border:1px solid rgba(128,128,128,.28);border-radius:8px;overflow:hidden}' +
	'.pks-scroll{max-height:360px;overflow:auto}' +
	'.pks-tbl{width:100%;border-collapse:collapse;font-size:13px}' +
	'.pks-tbl th{text-align:left;font-weight:500;opacity:.7;padding:9px 12px;border-bottom:1px solid rgba(128,128,128,.28)}' +
	'.pks-tbl td{padding:8px 12px;border-bottom:1px solid rgba(128,128,128,.16)}' +
	'.pks-tbl tr:nth-child(even) td{background:rgba(128,128,128,.06)}' +
	'.pks-r{text-align:right}' +
	'.pks-mono{font-family:monospace;opacity:.85}' +
	'.pks-chip{font-family:monospace;font-size:11px;opacity:.85;background:rgba(128,128,128,.15);border:1px solid rgba(128,128,128,.28);border-radius:4px;padding:1px 6px;white-space:nowrap}' +
	'.pks-presets{display:flex;flex-wrap:wrap;gap:8px}' +
	'.pks-presets button{display:inline-flex;align-items:center;gap:6px;border-radius:20px;padding:6px 12px;border:1px solid rgba(128,128,128,.5);background:transparent;color:inherit;cursor:pointer;font:inherit}' +
	'.pks-presets button[aria-pressed=true]{background:#17664f;border-color:#17664f;color:white}' +
	'.pks-presets button:focus-visible{outline:2px solid #399cda;outline-offset:3px}' +
	'.pks-presets button::before{content:"+";font-weight:bold}' +
	'.pks-presets button[aria-pressed=true]::before{content:"✓"}' +
	'.pks-dot{width:8px;height:8px;border-radius:50%;display:inline-block;vertical-align:middle;margin-right:7px}' +
	'.pks-set{margin-top:1.2rem;border-top:1px solid rgba(128,128,128,.22);padding-top:.3rem}' +
	'.pks-set>summary{cursor:pointer;font-size:15px;font-weight:500;padding:8px 0;list-style:none}' +
	'.pks-set>summary::-webkit-details-marker{display:none}' +
	'.pks-set>summary::before{content:"\\25B8\\00A0";opacity:.6}' +
	'.pks-set[open]>summary::before{content:"\\25BE\\00A0"}' +
	/* мягкая стилизация нативной формы CBI — только внутри .pks-set */
	'.pks-form .cbi-section-node{background:rgba(128,128,128,.06);border:1px solid rgba(128,128,128,.2);border-radius:8px;padding:2px 14px;margin-top:.4rem}' +
	'.pks-form .cbi-value{padding:12px 2px;border-bottom:1px solid rgba(128,128,128,.14);margin:0}' +
	'.pks-form .cbi-section-node>div:last-child .cbi-value,.pks-form .cbi-value:last-child{border-bottom:0}' +
	'.pks-form .cbi-value-title{font-weight:500;opacity:.9}' +
	'.pks-form .cbi-value-description{font-size:12px;opacity:.65;margin-top:5px}' +
	'.pks-form input.cbi-input-text,.pks-form select.cbi-input-select,.pks-form textarea.cbi-input-textarea{border-radius:6px}' +
	'.pks-form input.cbi-input-text{max-width:440px}' +
	'.pks-form .cbi-button-add{border-radius:6px}' +
	'.pks-form .cbi-dynlist .btn{margin-left:8px}' +
	'.pks-form .cbi-section{margin:0 0 1rem}' +
	'.pks-form .cbi-section>h3{font-size:12px;font-weight:500;opacity:.55;text-transform:uppercase;letter-spacing:.6px;margin:1rem 0 .3rem}' +
	'.pks-form .cbi-section:first-of-type>h3{margin-top:.3rem}';

function pksTile(label, val) {
	return E('div', { 'class': 'pks-tile' }, [
		E('div', { 'class': 'l' }, [ label ]),
		E('div', { 'class': 'v' }, [ String(val) ])
	]);
}

/* После Save & Apply сравниваем режим UCI с живым экземпляром procd. */
function renderCronError(initial) {
	var box = E('div', { 'class': 'alert-message danger', 'role': 'alert' });
	function show(result) {
		var ok = result && result.ok;
		box.style.display = ok === true ? 'none' : '';
		box.textContent = ok === false ? _('Настроенное расписание Podkop Sync не применено. Проверьте конфигурацию и системный журнал.')
			: _('Не удалось подтвердить состояние таймера Podkop Sync.');
	}
	show(initial);
	poll.add(function() {
		return callCronStatus().then(show, function() { show(null); });
	}, 5);
	return box;
}

/* Храним оба переключателя в одном штатном поле LuCI. Явное none
   сохраняет отключение обоих правил даже после обновления пакета. */
function renderPresets(section, index, value) {
	var field = form.Value.prototype.renderWidget.call(this, section, index, value);
	var mode = value || this.default, option = this;
	var selected = { ru: mode === 'both' || mode === 'ru', bs: mode === 'both' || mode === 'bs' };
	function preset(key, label, title) {
		return E('button', {
			'type': 'button', 'title': title, 'aria-pressed': String(selected[key]),
			'disabled': option.readonly || option.map.readonly || null,
			'click': function() {
				selected[key] = !selected[key];
				this.setAttribute('aria-pressed', String(selected[key]));
				var next = selected.ru ? (selected.bs ? 'both' : 'ru') : (selected.bs ? 'bs' : 'none');
				option.getUIElement(section).setValue(next);
				field.dispatchEvent(new Event('change', { bubbles: true }));
			}
		}, [ label ]);
	}
	return E('div', { 'class': 'pks-presets', 'role': 'group', 'aria-label': _('Исключения нод') }, [
		E('div', { 'style': 'display:none' }, [ field ]),
		preset('ru', _('🇷🇺 Россия'), _('Исключать названия с флагом 🇷🇺 или словом «Россия»')),
		preset('bs', _('Белые списки'), _('Исключать «БС-», «белые списки» и «белых списков»'))
	]);
}

function renderImportStats(raw) {
	var stats;
	try { stats = JSON.parse(raw); } catch (e) { return ''; }
	if (!stats || !stats.protocols) return '';
	var names = { vless: 'VLESS', hy2: 'Hysteria 2', hysteria: 'Hysteria',
		ss: 'Shadowsocks', vmess: 'VMess', trojan: 'Trojan', other: _('Другие') };
	var reasons = { excluded: _('по исключениям'), disabled: _('отключено'), unsupported: _('протокол не поддерживается'),
		invalid: _('неподходящие параметры'), transport: _('транспорт не поддерживается') };
	var rows = [], total = 0, selected = 0, duplicates = 0, skipped = 0, excluded = 0;
	Object.keys(names).forEach(function(key) {
		var r = stats.protocols[key];
		if (!r || !r.received) return;
		var notes = [];
		total += r.received;
		excluded += r.excluded || 0;
		selected += r.selected || 0;
		duplicates += r.duplicates || 0;
		Object.keys(reasons).forEach(function(reason) {
			if (!r[reason]) return;
			skipped += r[reason];
			notes.push(reasons[reason] + ' (' + r[reason] + ')');
		});
		rows.push(E('tr', {}, [ names[key], r.received, r.duplicates || 0, r.selected || 0,
			notes.join(', ') || '—' ].map(function(value) { return E('td', {}, [ String(value) ]); })));
	});
	if (!rows.length) return '';
	var namesOut = (stats.excluded_names || []).map(function(name) {
		try { return decodeURIComponent(name); } catch (e) { return name; }
	});
	return E('details', { 'class': 'pks-import' }, [
		E('summary', { 'style': 'cursor:pointer;margin-top:10px' }, [
			_('Разбор подписок · профилей %d · выходов %d · дублей %d · пропущено %d · отобрано %d')
				.format(stats.profiles, total, duplicates, skipped, selected) +
				(excluded ? _(' · исключено %d').format(excluded) : '')
		]),
		excluded ? E('details', {}, [
			E('summary', { 'style': 'cursor:pointer;margin:8px 0' },
				[ _('Исключено из URLTest · %d').format(excluded) ]),
			E('ul', {}, namesOut.map(function(name) { return E('li', {}, [ name ]); })),
			namesOut.length < excluded ? _('Часть имён не вошла в отчёт.') : ''
		]) : '',
		E('div', { 'class': 'pks-scroll' }, E('table', { 'class': 'pks-tbl' }, [
			E('thead', {}, E('tr', {}, [ _('Протокол'), _('Выходы'), _('Дубли'), _('Отобрано'), _('Причины пропуска') ]
				.map(function(label) { return E('th', {}, [ label ]); }))),
			E('tbody', {}, rows)
		])),
		E('div', { 'class': 'pks-cap' }, [
			_('Отбор до объединения с ручными нодами. Сохранены SNI или short id у %d нод.').format(stats.pinned),
			stats.groups ? ' ' + _('Профилей с несколькими выходами — %d. Podkop проверяет выходы отдельно через URLTest. Правила балансировки подписки не переносятся.').format(stats.groups) : ''
		])
	]);
}

function recoveryNote(st) {
	if (st.recovery === 'confirmed' && st.route === 'podkop')
		return _('Podkop восстановлен за %s с').format(st.seconds);
	if (st.recovery === 'unconfirmed' && st.route !== 'podkop')
		return _('После перезапуска не удалось подтвердить FakeIP за %s с').format(st.seconds);
	return '';
}

/* Один опрос для плитки и открытого диалога. Список нод и форму не трогаем. */
function routeMonitor(initial) {
	var box = E('div', { 'class': 'pks-route', 'title': _('Проверка DNS роутера по ответу FakeIP. Не проверяет соединение с каждым сайтом.') });
	var pending = null, revision = 0, observed = null, estimate = '', expires = 0, manual = false;
	var labels = {
		podkop: ['#3fb950', _('Трафик через Podkop')],
		direct: ['#f85149', _('Трафик мимо Podkop, напрямую')],
		dns_error: ['#e68a30', _('DNS не отвечает или не вернул адрес')],
		down: ['#f85149', _('Sing-box не запущен')],
		stopped: ['#8b949e', _('Podkop остановлен')],
		none: ['#8b949e', _('Podkop не установлен')],
		restarting: ['#d29922', _('Podkop перезапускается')],
		unknown: ['#8b949e', _('Нет связи с роутером')],
		checking: ['#8b949e', _('Проверка Podkop…')]
	};

	function show(st) {
		var state = st.route || 'checking', item = labels[state] || labels.unknown;
		var text = item[1], now = performance.now(), note = recoveryNote(st);
		if (estimate && now >= expires) estimate = '';
		if (state === 'restarting') {
			estimate = '';
			if (st.recovery === 'measuring') {
				observed = null;
				text += ' · ' + _('%s с').format(st.seconds);
			} else {
				/* Внешний restart замечаем только при следующем опросе. */
				if (observed === null) observed = now;
				text += ' · ≈' + _('%s с').format(Math.round((now - observed) / 1000));
			}
		} else {
			if (st.running || state === 'stopped' || state === 'none') {
				estimate = '';
				observed = null;
			}
			if (observed !== null && now - observed > 120000) observed = null;
			if (state === 'podkop' && observed !== null) {
				expires = now + 300000;
				estimate = _('Podkop восстановлен примерно за %s с').format(Math.round((now - observed) / 1000));
				observed = null;
			}
			if (state === 'podkop' && estimate) note = estimate;
		}
		function paint(node) {
			dom.content(node, [
				E('span', { 'class': 'pks-dot', 'style': 'background:' + item[0] }), text,
				note ? E('div', { 'class': 'pks-route-note' }, [ note ]) : ''
			]);
		}
		paint(box);
		var modal = document.getElementById('pks-route-modal');
		if (modal) paint(modal);
	}

	function read() {
		if (pending) return pending;
		var id = revision;
		pending = callRoute().catch(function() { return { route: 'unknown', running: true }; })
			.then(function(st) {
				pending = null;
				if (!st || !st.route) st = { route: 'unknown', running: true };
				if (id === revision) show(st);
				return st;
			});
		return pending;
	}

	show(initial);
	poll.add(function() {
		if (!manual && !document.hidden) return read();
	}, 3);
	return {
		box: box,
		read: read,
		manual: function(active) { manual = active; },
		update: function(st) { revision++; show(st); }
	};
}

function renderStatusInner(st, routeBox) {
	st = st || {};
	var ok = (st.status === 'ok'), err = (st.status === 'error'), warn = (st.status === 'warn');
	var color = ok ? '#3fb950' : (err ? '#f85149' : (warn ? '#d29922' : '#8b949e'));
	var label = ok ? _('OK') : (err ? _('Ошибка') : (warn ? _('Внимание') : _('не запускалось')));
	return [
		E('div', { 'class': 'pks-tiles' }, [
			pksTile(_('Всего нод'), String(st.count || 0)),
			pksTile(_('Из подписки'), String(st.sub || 0)),
			pksTile(_('Вручную'), String(st.manual || 0)),
			E('div', { 'class': 'pks-tile' }, [
				E('div', { 'class': 'l' }, [ _('Синхронизация') ]),
				E('div', { 'class': 'v', 'style': 'font-size:15px;display:flex;align-items:center;gap:7px' }, [
					E('span', { 'class': 'pks-dot', 'style': 'background:' + color }), label
				]),
				routeBox,
				E('div', { 'style': 'font-size:11px;opacity:.7;margin-top:2px' }, [ String(fmtTime(st.last_update)) ])
			])
		]),
		E('div', { 'class': 'pks-cap' }, [
			st.message ? _('Последнее обновление') + ' · ' + String(st.message) + ' · ' : '',
			_('секция') + ' ' + String(st.section || 'main')
		]),
		renderImportStats(st.stats)
	];
}

/* Назначение работает с сохранённой нодой. Полная ссылка остаётся на роутере. */
function urlControls(st, save) {
	var targets = st.url_targets || {}, sections = Object.keys(targets);
	var matches = st.url_matches || {}, bound = Object.create(null);
	String(st.url_bindings || '').split(' ').forEach(function(item) {
		var parts = item.split(':');
		if (parts.length === 4)
			bound[parts[0]] = { key: parts[1] + ':' + parts[2], hash: parts[3] };
	});

	function label(key) {
		var name = key.split(':')[1];
		try { return decodeURIComponent(name); } catch (e) { return name; }
	}

	function button(text, click, primary) {
		return E('button', { 'type': 'button', 'class': 'btn cbi-button' + (primary ? ' cbi-button-apply' : ''),
			'click': click }, [ text ]);
	}

	function change(action, sec, key) {
		ui.hideModal();
		return save(action, sec, key || '', targets[sec] || '', st.url_revision);
	}

	function confirmChange(sec, key) {
		var exact = key && matches[sec] === 'exact:' + key;
		var msg = !key && !targets[sec] ? _('Секция URL «%s» недоступна. Удалить её привязку из Sync?').format(sec)
			: !key ? _('Отключить автообновление секции «%s»? Ссылка останется в Podkop.').format(sec)
			: exact ? _('Ссылка в секции «%s» уже совпадает. Включить автообновление для «%s»?').format(sec, label(key))
			: _('Заменить текущую ссылку в секции «%s» на «%s» и включить автообновление?').format(sec, label(key));
		ui.showModal(_('Привязка URL'), [
			E('p', {}, [ msg ]),
			key && !exact ? E('p', {}, [ _('Будет использована ссылка из активных нод. Podkop может перезапуститься.') ]) : '',
			E('div', { 'class': 'right' }, [
				button(_('Отмена'), function() { ui.hideModal(); }),
				button(!key ? _('Отвязать') : exact ? _('Включить автообновление') : _('Заменить и привязать'),
					function() { return change(key ? 'bind' : 'detach', sec, key); }, true)
			])
		]);
	}

	function createSection(key, source) {
		var name = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'maxlength': 32,
			'placeholder': 'Video', 'aria-label': _('Имя секции') });
		var auto = E('input', { 'type': 'checkbox', 'checked': 'checked' });
		var error = E('div', { 'role': 'alert', 'class': 'error' });
		var submit = button(_('Создать и назначить'), function() {
			var sec = name.value.trim();
			if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(sec)) {
				error.textContent = _('Начните с латинской буквы. Допустимы буквы, цифры и знак подчёркивания.');
				return;
			}
			if (sec === st.section || Object.prototype.hasOwnProperty.call(targets, sec) || bound[sec]) {
				error.textContent = _('Имя уже занято. Выберите другое.');
				return;
			}
			return change(auto.checked ? 'create' : 'copy', sec, key);
		}, true);
		auto.addEventListener('change', function() {
			submit.textContent = auto.checked ? _('Создать и назначить') : _('Создать без привязки');
		});
		ui.showModal(_('Новая секция Podkop'), [
			E('p', {}, [ _('Прокси · URL · Подписка %s · %s').format(source, label(key)) ]),
			E('label', {}, [ _('Имя секции'), ' ', name ]),
			E('p', { 'class': 'pks-cap' }, [ _('До 32 символов. Латинские буквы, цифры и знак подчёркивания.') ]),
			E('label', {}, [ auto, ' ', _('Обновлять ссылку вместе с основной секцией') ]),
			E('p', {}, [ _('Секция будет создана без правил. Домены и IP-адреса добавьте в Podkop. Служба может перезапуститься.') ]),
			error,
			E('div', { 'class': 'right' }, [
				button(_('Назад'), function() { choose(key, source); }), submit
			])
		]);
		name.focus();
	}

	function choose(key, source) {
		var rows = [ E('p', {}, [ _('Подписка %s · %s').format(source, label(key)) ]) ];
		sections.forEach(function(sec) {
			var b = bound[sec], current = b && b.key === key && b.hash === targets[sec];
			var exact = matches[sec] === 'exact:' + key;
			var note = b ? label(b.key) : _('Ручная ссылка');
			if (b && b.hash !== targets[sec]) note = _('Изменена вручную');
			if (!b && exact) note = _('Ссылка совпадает');
			if (!b && matches[sec] === 'name:' + key) note = _('Совпадает имя, ссылка отличается');
			rows.push(E('div', { 'class': 'pks-bar' }, [
				E('strong', {}, [ sec ]), E('span', {}, [ note ]),
				button(current ? _('Отвязать') : exact ? _('Привязать') : _('Назначить'), function() {
					confirmChange(sec, current ? null : key);
				})
			]));
		});
		rows.push(E('div', { 'class': 'pks-bar' }, [
			button(_('＋ Создать новую секцию'), function() { createSection(key, source); }, true),
			button(_('Закрыть'), function() { ui.hideModal(); })
		]));
		ui.showModal(_('Секции URL'), rows);
	}

	return {
		cell: function(i) {
			var id = (st.node_keys || [])[i];
			if (!id) return E('span', { 'title': _('Ручная нода или неоднозначное имя') }, [ '—' ]);
			var source = id.split(':')[0], key = id.slice(source.length + 1);
			var assigned = sections.filter(function(s) { return bound[s] && bound[s].key === key; });
			return E('div', { 'class': 'pks-bar' }, [
				E('small', {}, [ _('Подписка %s').format(source) ]),
				button(assigned.join(', ') || _('Назначить'), function() { choose(key, source); })
			]);
		},
		summary: function() {
			var active = (st.node_keys || []).map(function(id) { return id.slice(id.indexOf(':') + 1); });
			var rows = Object.keys(bound).map(function(sec) {
				var b = bound[sec], note = '';
				if (!targets[sec]) note = _('Секция URL недоступна');
				else if (targets[sec] !== b.hash) note = _('Ссылка изменена. Для замены назначьте ноду снова.');
				else if (active.indexOf(b.key) < 0) note = _('Нода вне активного списка или имя неоднозначно');
				return E('div', { 'class': 'pks-bar' }, [
					E('strong', {}, [ sec + ' ← ' + label(b.key) ]),
					E('span', {}, [ note ]),
					button(_('Отвязать'), function() { confirmChange(sec, null); })
				]);
			});
			sections.forEach(function(sec) {
				if (bound[sec] || !matches[sec]) return;
				var match = matches[sec], key = match.slice(match.indexOf(':') + 1);
				if (active.indexOf(key) < 0) return;
				var exact = match.indexOf('exact:') === 0;
				rows.push(E('div', { 'class': 'pks-bar' }, [
					E('strong', {}, [ sec + ' · ' + label(key) ]),
					E('span', {}, [ exact ? _('Ручная ссылка совпадает') : _('Совпадает только имя, ссылка отличается') ]),
					button(exact ? _('Включить автообновление') : _('Проверить замену'), function() { confirmChange(sec, key); })
				]));
			});
			if (!active.some(Boolean))
				rows.push(E('small', {}, [ _('Нажмите «Обновить сейчас», чтобы получить ноды из подписок. Для привязки имя должно быть уникальным в подписке.') ]));
			return E('div', {}, rows);
		}
	};
}

function renderNodesPanel(st, save) {
	var nodes = st.nodes, urls = urlControls(st, save);
	nodes = Array.isArray(nodes) ? nodes : [];
	var tbody = E('tbody', {});
	nodes.forEach(function(link, i) {
		var n = parseNode(link);
		if (!n) return;
		var proto = n.proto.replace('VLESS · ', '');
		tbody.appendChild(E('tr', {}, [
			E('td', {}, [ E('span', { 'class': 'pks-dot', 'style': 'background:#3fb950' }), n.name ]),
			E('td', {}, [ E('span', { 'class': 'pks-chip' }, [ proto + ' · ' + String(n.net).toUpperCase() ]) ]),
			E('td', { 'class': 'pks-mono' }, [ String(n.host) ]),
			E('td', { 'class': 'pks-mono pks-r' }, [ String(n.port) ]),
			E('td', {}, [ urls.cell(i) ])
		]));
	});

	var cntPill = E('span', { 'class': 'pks-pill' }, [ String(tbody.children.length) ]);
	var filter = E('input', {
		'type': 'text', 'class': 'cbi-input-text pks-flt',
		'placeholder': _('Имя, хост или протокол'),
		'style': 'width:230px;max-width:55%'
	});
	function applyFilter() {
		var q = filter.value.trim().toLowerCase(), shown = 0;
		Array.prototype.forEach.call(tbody.children, function(tr) {
			var ok = tr.textContent.toLowerCase().indexOf(q) > -1;
			tr.style.display = ok ? '' : 'none';
			if (ok) shown++;
		});
		cntPill.textContent = String(shown);
	}
	filter.addEventListener('input', applyFilter);
	var body = tbody.children.length
		? E('div', { 'class': 'pks-scroll' },
			E('table', { 'class': 'pks-tbl' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, _('Название')),
					E('th', {}, _('Протокол')),
					E('th', {}, _('Хост / IP')),
					E('th', { 'class': 'pks-r' }, _('Порт')),
					E('th', {}, _('Секции URL'))
				])),
				tbody
			]))
		: E('em', { 'style': 'opacity:.7' }, _('Нод пока нет — запустите обновление.'));

	return E('div', { 'id': 'podkop-nodes-panel', 'class': 'pks-card' }, [
		E('div', { 'class': 'pks-bar' }, [
			E('span', { 'class': 't' }, _('Активные ноды')), cntPill, filter
		]),
		urls.summary(),
		body
	]);
}

/* Ноды подписки podkop берёт только в режиме URLTest. Проверяем целевую секцию до
   синхронизации (по свежему конфигу podkop) и, если режим другой, спрашиваем.
   Промис: { urltest: bool } — запускать синхронизацию; null — не запускать. */
function askSectionMode() {
	var sec = uci.get('podkop_sub', 'config', 'section') || 'main';
	uci.unload('podkop');
	return uci.load('podkop').catch(function() { return null; }).then(function() {
		/* нет podkop или секции — об этом скажет сама синхронизация */
		if (!uci.get('podkop', sec))
			return { urltest: false };
		var mode = uci.get('podkop', sec, 'proxy_config_type') || '';
		var ctype = uci.get('podkop', sec, 'connection_type') || '';
		if (mode === 'urltest')
			return { urltest: false };

		if (ctype && ctype !== 'proxy') {
			ui.showModal(_('Секция не в режиме прокси'), [
				E('p', {}, [ _('Секция «%s» в Podkop имеет тип «%s» — ноды подписки ей не нужны. Выберите другую секцию в «Настройки → Применение» или переключите эту секцию в Podkop.').format(sec, ctype) ]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Закрыть') ])
				])
			]);
			return null;
		}

		return new Promise(function(resolve) {
			ui.showModal(_('Секция не в режиме URLTest'), [
				E('p', {}, [ _('Секция «%s» в Podkop сейчас в режиме «%s». Ноды из подписки Podkop берёт только в режиме URLTest.').format(sec, mode || _('не задан')) ]),
				E('p', {}, [ _('Переключить? Режим сменится вместе с записью нод, Podkop перезапустится. Если на новых нодах он не поднимется, вернутся прежние режим и список.') ]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': function() { ui.hideModal(); resolve(null); } }, [ _('Отмена') ]),
					' ',
					E('button', { 'class': 'btn cbi-button-apply', 'click': function() { resolve({ urltest: true }); } }, [ _('Переключить и обновить') ])
				])
			]);
		});
	});
}

/* Перезагрузить страницу с новым кодом. LuCI подгружает файл страницы отдельным
   запросом, и браузер берёт его из кэша даже после Cmd+Shift+R. Поэтому сначала
   перекачиваем его по тому же адресу в обход кэша, потом перезагружаем страницу. */
function reloadFresh() {
	var url = L.env.base_url + '/view/podkop_sync/main.js' +
		(L.env.resource_version ? '?v=' + L.env.resource_version : '');
	return fetch(url, { cache: 'reload', credentials: 'same-origin' })
		.catch(function() {})
		.then(function() { window.location.reload(); });
}

/* Установка новой версии: запуск на роутере и опрос, пока не закончится. Во время
   установки rpcd перезапускается, отдельные запросы могут не пройти — спрашиваем снова. */
function runUpdate(info) {
	ui.showModal(_('Обновление Podkop Sync…'), [
		E('p', { 'class': 'spinning', 'id': 'pks-upd-note' }, [ _('Скачивание и установка, обычно до минуты…') ])
	]);
	function wait(left) {
		return new Promise(function(resolve) { window.setTimeout(resolve, 2000); })
			.then(function() { return callUpdateStatus().catch(function() { return { state: 'running' }; }); })
			.then(function(st) {
				st = st || {};
				if (st.state === 'running' && left > 0) {
					if (st.message)
						dom.content(document.getElementById('pks-upd-note'), [ String(st.message) ]);
					return wait(left - 1);
				}
				return st;
			});
	}
	/* Запуск не прошёл (нет прав, rpcd недоступен) — сразу ошибка: иначе опрос показал
	   бы состояние прошлой установки и ложное «Готово». */
	return callUpdate().then(function(r) {
		r = r || {};
		if (r.started || r.running)
			return wait(90);
		return callUpdateStatus().catch(function() { return {}; }).then(function(st) {
			return { state: 'error', message: (st && st.state === 'error' && st.message) || _('Не удалось запустить обновление.') };
		});
	}, function(e) {
		return { state: 'error', message: _('Не удалось запустить обновление') + ': ' + e };
	}).then(function(st) {
		if (st.state === 'done') {
			dom.content(document.getElementById('pks-upd-note'), [ _('Готово, перезагружаю страницу…') ]);
			return reloadFresh();
		}
		ui.hideModal();
		var msg = (st.state === 'running')
			? _('Обновление всё ещё идёт. Обновите страницу через минуту.')
			: String(st.message || _('Обновление не удалось.'));
		ui.addNotification(null, E('p', {}, [ msg ]), st.state === 'running' ? 'info' : 'danger');
	});
}

/* «Проверить обновление» под версией → «Доступно обновление» + «Обновить» или «Последняя версия».
   Проверяется только по нажатию: роутер не ходит на GitHub при каждом открытии страницы. */
function renderUpdateBox() {
	var box = E('span', { 'class': 'pks-upd' });

	function checkLink(label) {
		return E('a', { 'href': '#', 'click': function(ev) { ev.preventDefault(); check(); } }, [ label ]);
	}

	function confirmUpdate(r) {
		ui.showModal(_('Обновить Podkop Sync?'), [
			E('p', {}, [ _('Установлена версия %s, доступна %s.').format(String(r.current || '?'), String(r.latest || '?')) ]),
			E('p', {}, [ _('Настройки, подписки и ноды сохранятся, Podkop не перезапускается. После установки страница перезагрузится.') ]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Отмена') ]),
				' ',
				E('button', { 'class': 'btn cbi-button-apply', 'click': function(ev) { ev.target.disabled = true; runUpdate(r); } }, [ _('Обновить') ])
			])
		]);
	}

	function check() {
		dom.content(box, [ E('span', { 'class': 'pks-upd-off' }, [ _('Проверка…') ]) ]);
		return callCheckUpdate().catch(function(e) { return { error: String(e) }; }).then(function(r) {
			r = r || {};
			if (r.error) {
				dom.content(box, [
					E('span', { 'class': 'pks-upd-off', 'title': String(r.error) }, [ _('Не удалось проверить') ]),
					checkLink(_('Ещё раз'))
				]);
			} else if (r.available) {
				dom.content(box, [
					E('span', { 'title': _('Установлена %s, доступна %s').format(String(r.current || '?'), String(r.latest || '?')) },
						[ _('Доступно обновление') ]),
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': function() { confirmUpdate(r); } }, [ _('Обновить') ])
				]);
			} else {
				dom.content(box, [
					E('span', { 'class': 'pks-upd-off', 'title': String(r.current || '') }, [ _('Последняя версия') ])
				]);
			}
		});
	}

	dom.content(box, [ checkLink(_('Проверить обновление')) ]);
	return box;
}

return view.extend({
	/* Обе формы страницы пишут в один конфиг podkop_sub. Стандартный handleSave
	   сохраняет их параллельно, и общий uci-кэш отправлял одни и те же удаления
	   дважды: второе падало с «uci/delete … Resource not found» (например, если
	   снять галочку на свежей установке). Сохраняем формы по очереди. */
	handleSave: function(ev) {
		var maps = Array.prototype.slice.call(
			document.getElementById('maincontent').querySelectorAll('.cbi-map'));
		return maps.reduce(function(p, map) {
			return p.then(function() { return dom.callClassMethod(map, 'save'); });
		}, Promise.resolve());
	},

	load: function() {
		return Promise.all([
			uci.load('podkop_sub'),
			/* podkop может быть не установлен — тогда его конфига нет; страница
			   всё равно должна открыться и сказать об этом */
			uci.load('podkop').catch(function() { return null; }),
			callStatus().catch(function() { return {}; }),
			callCronStatus().catch(function() { return {}; })
		]);
	},

	render: function(data) {
		var status = data[2] || {};
		var cronError = renderCronError(data[3]);

		/* секции podkop (тип 'section') для выпадающего списка */
		var sections = uci.sections('podkop', 'section').map(function(s) {
			return s['.name'];
		});

		/* ---- форма настроек (нативный LuCI, даёт Save & Apply) ---- */
		/* без заголовка/описания у самой формы — свой компактный заголовок сверху,
		   а всю форму прячем в сворачиваемую секцию «Настройки» */
		var o, s;

		/* карта 1 — «Источники нод»: видима, над таблицей (ввёл ссылку → сразу
		   ниже видишь ноды). Форма из двух карт одного конфига; Save & Apply
		   сохраняет обе. */
		var mSrc = new form.Map('podkop_sub');
		s = mSrc.section(form.NamedSection, 'config', 'podkop_sub', _('Источники нод'));
		s.anonymous = true;

		o = s.option(form.DynamicList, 'url', _('Ссылки на подписки'),
			_('JSON, Base64 и обычные списки vless:// определяются автоматически. ' +
			  'По одной ссылке в строке.'));
		o.placeholder = 'https://example.com/sub';

		o = s.option(form.Value, 'exclude_presets', _('Исключения нод'),
			_('Отмеченные группы исключаются из URLTest. Ручные ноды и привязки URL сохраняются. Чтобы применить, нажмите «Обновить сейчас».'));
		o.default = 'both';
		o.rmempty = false;
		o.renderWidget = renderPresets;

		o = s.option(form.TextValue, 'exclude_names', _('Другие исключения'),
			_('По одной части названия в строке. Поиск без учёта регистра. Эти правила действуют независимо от кнопок.'));
		o.rows = 2;
		o.placeholder = _('Флаг или часть названия');
		o.rmempty = true;

		o = s.option(form.TextValue, 'manual_nodes', _('Ручные ноды'),
			_('Вставьте свои серверы, по одной ссылке в строке — они ' +
			  'добавляются в секцию наравне с нодами подписки и не затираются ' +
			  'при обновлении. Поддерживаются vless:// и, при включении ниже, hy2:// и hysteria2://.'));
		o.rows = 6;
		o.monospace = true;
		o.placeholder = 'vless://uuid@host:443?type=tcp&security=reality&...#Имя';

		/* карта 2 — прочие настройки (в сворачиваемом блоке ниже таблицы) */
		var mSet = new form.Map('podkop_sub');

		s = mSet.section(form.NamedSection, 'config', 'podkop_sub', _('Применение'));
		s.anonymous = true;

		o = s.option(form.ListValue, 'section', _('Целевая секция Podkop'),
			_('Ноды пишутся в urltest_proxy_links выбранной секции. ' +
			  'Работают только секции в режиме URLTest.'));
		if (sections.length === 0) o.value('main', 'main');
		sections.forEach(function(sec) {
			var t = uci.get('podkop', sec, 'proxy_config_type') || '';
			o.value(sec, (t && t !== 'urltest') ? (sec + ' — ' + t + ' (не URLTest)') : sec);
		});
		o.default = 'main';

		o = s.option(form.Flag, 'vless', _('Импортировать VLESS из подписок'),
			_('Ручные ссылки VLESS сохраняются. Если после отбора подписки не дадут ни одной ноды, текущий список останется без изменений.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'hy2', _('Включить Hysteria 2'),
			_('JSON версии 2 и ссылки hy2:// или hysteria2:// с SNI и ALPN h3. Если при первой проверке Podkop не подтвердит импорт, Sync пропустит Hysteria 2.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'deduplicate', _('Удалять дубликаты серверов'));
		o.default = '1';

		o = s.option(form.Flag, 'sticky', _('Не менять SNI и short id у работающих нод'),
			_('Панели вроде 3x-ui при каждом скачивании подписки выдают случайные SNI и ' +
			  'short id из списков ноды. Вкл — у ноды, которая сейчас работает, они ' +
			  'остаются прежними, и podkop не перезапускается без нужды; у неработающей ' +
			  'берутся свежие из подписки. Нужен включённый YACD в настройках podkop.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'preserve_manual', _('Сохранять внешние ноды'),
			_('Сохранять ноды, добавленные в секцию напрямую в podkop (не через ' +
			  'поле выше). Выкл — секция = только ручные ноды из поля + подписка.'));
		o.default = '1';
		o.rmempty = false;

		s = mSet.section(form.NamedSection, 'config', 'podkop_sub', _('Автообновление'));
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('Включить сервис'),
			_('Когда выключено — автообновление по расписанию отключено ' +
			  '(ручное «Обновить сейчас» продолжает работать).'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.ListValue, 'cron', _('Расписание'),
			_('Запускает синхронизацию автоматически по местному времени роутера.'));
		o.value('0', _('Выключено'));
		o.value('6', _('Каждые 6 часов'));
		o.value('12', _('Каждые 12 часов'));
		o.value('24', _('Раз в сутки'));
		o.default = '24';

		s = mSet.section(form.NamedSection, 'config', 'podkop_sub', _('Сеть'));
		s.anonymous = true;

		o = s.option(form.Value, 'user_agent', _('User-Agent'),
			_('Отправляется curl при скачивании подписок. Пресеты дают Xray/base64, ' +
			  'который понимает парсер; можно вписать и свой.'));
		o.value('v2rayNG/1.9.5', 'v2rayNG/1.9.5');
		o.value('Happ/1.60.0', 'Happ/1.60.0');
		o.value('v2rayN/7.0', 'v2rayN/7.0');
		o.default = 'v2rayNG/1.9.5';

		/* ---- статус + кнопка + таблица (вне формы) ---- */
		var monitor = routeMonitor(status);
		var statusBox = E('div', { 'id': 'podkop-status' }, renderStatusInner(status, monitor.box));
		function saveBindings(action, sec, key, expected, revision) {
			var messages = {
				created: _('Секция создана, автообновление включено.'),
				copied: _('Секция создана с ручной ссылкой.'),
				detached: _('Привязка удалена из Sync.'),
				bound: _('Автообновление включено.'),
				stale: _('Настройки изменились или есть неприменённые правки. Проверьте секцию и обновите страницу.'),
				missing: _('Нода больше не найдена в активном списке. Обновите подписки.'),
				invalid: _('Проверьте имя секции и данные привязки.'),
				exists: _('Имя уже занято секцией или привязкой. Выберите другое.'),
				busy: _('Сейчас выполняется другая операция. Повторите позже.'),
				preflight: _('Podkop не подтвердил импорт ссылки. Изменения не применены.'),
				rollback: _('Операцию не удалось завершить. Прежняя конфигурация восстановлена.'),
				recovery: _('Не удалось подтвердить восстановление. Проверьте Podkop и DNS.'),
				failed: _('Не удалось сохранить изменения. Проверьте конфигурацию.')
			};
			function wait(ticket, left) {
				if (!ticket || !left) throw new Error();
				return new Promise(function(resolve) { window.setTimeout(resolve, 1500); })
					.then(function() { return callAssignStatus(ticket).catch(function() { return { running: true }; }); })
					.then(function(r) { return r.running ? wait(ticket, left - 1) : r.result; });
			}
			ui.showModal(_('Секции URL'), [
				E('p', { 'class': 'spinning' }, [ _('Проверка и сохранение настроек Podkop…') ]),
				E('div', { 'class': 'pks-route', 'id': 'pks-route-modal' })
			]);
			return callAssign(action, sec, key, expected, revision)
				.then(function(r) { return wait(r.ticket, 120); })
				.then(function(code) {
					if (!messages[code]) throw new Error();
					return callStatus().then(function(res) {
						ui.hideModal();
						refreshPanels(res);
						var ok = ['created', 'copied', 'bound', 'detached'].indexOf(code) !== -1;
						var content = [ sec + ' · ' + messages[code] ];
						if (recoveryNote(res)) content.push(' ' + recoveryNote(res));
						if (code === 'created' || code === 'copied')
							content.push(' ', E('a', { 'href': L.url('admin', 'services', 'podkop'), 'target': '_blank',
								'rel': 'noopener' }, [ _('Настроить маршрутизацию в Podkop') ]));
						ui.addNotification(null, E('p', {}, content),
							!ok ? 'danger' : res.recovery === 'unconfirmed' ? 'warning' : 'info');
					});
				}).catch(function() {
					ui.hideModal();
					ui.addNotification(null, E('p', {}, [ _('Не удалось получить результат. Проверьте состояние секции перед повтором.') ]), 'danger');
				});
		}
		function refreshPanels(res) {
			monitor.update(res);
			dom.content(statusBox, renderStatusInner(res, monitor.box));
			var old = document.getElementById('podkop-nodes-panel');
			if (!old || !old.parentNode) return;
			var filter = old.querySelector('.pks-flt'), updated = renderNodesPanel(res, saveBindings);
			old.parentNode.replaceChild(updated, old);
			if (filter && filter.value) {
				var input = updated.querySelector('.pks-flt');
				input.value = filter.value;
				input.dispatchEvent(new Event('input'));
			}
		}
		var nodesBox = renderNodesPanel(status, saveBindings);

		var CANCELLED = {};
		function onSyncNow() {
			var self = this;
			/* Сохраняем форму в uci-сессию и ДОЖИДАЕМСЯ настоящего commit'а
			   (промис uci.apply() резолвится после записи в /etc/config), и только
			   потом синкаем — иначе sync читает старый конфиг (баг «со второго
			   раза»). uci.apply() зовём только при наличии изменений, иначе он
			   отвечает "code 5: No data received". После — освежаем бейдж. */
			return self.handleSave(null).then(function() {
				return uci.changes();
			}).then(function(ch) {
				var has = false, k;
				for (k in (ch || {})) {
					if (ch[k] && ch[k].length) { has = true; break; }
				}
				return has ? uci.apply() : null;
			}).then(function() {
				try { ui.changes.renderChangeIndicator(); } catch (e) {}
				return askSectionMode();
			}).then(function(choice) {
				if (!choice)
					return CANCELLED;
				ui.showModal(_('Обновление подписок…'), [
					E('p', { 'class': 'spinning', 'id': 'pks-sync-note' }, _('Скачивание и разбор, подождите…')),
					E('div', { 'class': 'pks-route', 'id': 'pks-route-modal' })
				]);
				return callSync(!!choice.urltest).then(function(res) { return res || {}; });
			}).then(function(res) {
				/* Синхронизация идёт на роутере отдельным процессом. Если она не успела
				   за первые секунды (проверка конфига, перезапуск podkop — это до минуты),
				   бэкенд отвечает running:true, и мы опрашиваем лёгкий RPC, пока она не
				   закончится. Каждый запрос короткий, поэтому таймаут LuCI не срабатывает.
				   Во время перезапуска podkop отдельные запросы могут не пройти — это не
				   ошибка, просто спрашиваем ещё раз. */
				function waitFinish(res, left) {
					if (!res || !res.running || left <= 0)
						return res;
					dom.content(document.getElementById('pks-sync-note'),
						_('Проверка и применение нового списка, podkop может перезапускаться. Обычно до минуты…'));
					return new Promise(function(resolve) { window.setTimeout(resolve, 3000); })
						.then(function() { return monitor.read(); })
						.then(function(st) {
							if (st.running) return st;
							return callStatus().catch(function() { return { running: true }; });
						})
						.then(function(st) { return waitFinish(st, left - 1); });
				}
				if (res === CANCELLED)
					return res;
				monitor.manual(true);
				return waitFinish(res || {}, 60);
			}).then(function(res) {
				monitor.manual(false);
				/* человек отказался — окно вопроса уже закрыто или ещё показывает причину */
				if (res === CANCELLED)
					return;
				ui.hideModal();
				res = res || {};

				refreshPanels(res);

				if (res.running)
					ui.addNotification(null, E('p', {}, [ _('Синхронизация всё ещё выполняется. Обновите страницу через минуту, чтобы увидеть результат.') ]), 'info');
				else if (res.status === 'ok')
					ui.addNotification(null, E('p', {}, [ String(res.message || _('Обновлено: %s нод.').format(res.count || 0)) + ' ' + recoveryNote(res) ]),
						res.recovery === 'unconfirmed' ? 'warning' : 'info');
				else
					ui.addNotification(null, E('p', {}, [ String(res.message || _('Обновление не удалось.')) ]), 'danger');
			}).catch(function(e) {
				monitor.manual(false);
				ui.hideModal();
				ui.addNotification(null, E('p', {}, [ _('Обновление не удалось') + ': ' + e ]), 'danger');
			});
		}

		var extra = E('div', { 'class': 'cbi-section' }, [
			E('style', {}, PKS_CSS),
			E('div', { 'class': 'pks-head' }, [
				E('div', {}, [
					E('h2', {}, [
						E('span', { 'class': 'pks-title' }, [ 'Podkop Sync' ]),
						status.version ? E('span', { 'class': 'pks-ver', 'title': _('Версия плагина') }, [ 'v' + String(status.version) ]) : '',
						renderUpdateBox()
					]),
					E('div', { 'class': 'pks-cap', 'style': 'margin:2px 0 0' },
						_('Подписки и ручные ноды → секция podkop (URLTest).'))
				]),
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'style': 'flex:none',
					'title': _('Сохраняет настройки и сразу обновляет'),
					'click': ui.createHandlerFn(this, onSyncNow)
				}, _('Обновить сейчас'))
			]),
			(status.podkop === false) ? E('div', { 'class': 'alert-message warning' }, [
				_('Podkop не установлен: синхронизация не работает, ноды записывать некуда. ' +
				  'Установите Podkop и обновите страницу.')
			]) : '',
			E('div', { 'class': 'pks-card' }, statusBox)
		]);

		return Promise.all([ mSrc.render(), mSet.render() ]).then(function(maps) {
			var srcCard = E('div', { 'class': 'pks-form', 'style': 'margin-bottom:1rem' },
				[ maps[0] ]);
			var settings = E('details', { 'class': 'pks-set pks-form' }, [
				E('summary', {}, _('Настройки')),
				maps[1]
			]);
			/* порядок: заголовок+статус → источники+кнопка → таблица нод → настройки */
			return E('div', {}, [ cronError, extra, srcCard, nodesBox, settings ]);
		});
	}
});
