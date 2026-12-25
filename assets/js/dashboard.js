/**
 * PulseInspector Health Dashboard — Local Inline SVG Charts & REST Interactions (Vanilla JS, 0 external CDN).
 */
(function () {
	'use strict';

	if (typeof window.pulseinspectorDashboard === 'undefined') {
		return;
	}

	var cfg = window.pulseinspectorDashboard;
	var SVG_NS = 'http://www.w3.org/2000/svg';

	function svgEl(tag, attrs, text) {
		var el = document.createElementNS(SVG_NS, tag);
		if (attrs) {
			Object.keys(attrs).forEach(function (k) {
				el.setAttribute(k, String(attrs[k]));
			});
		}
		if (typeof text === 'string') {
			el.textContent = text;
		}
		return el;
	}

	function clearNode(node) {
		while (node && node.firstChild) {
			node.removeChild(node.firstChild);
		}
	}

	function renderEmptyState(container, title, subtitle) {
		clearNode(container);
		var svg = svgEl('svg', {
			viewBox: '0 0 540 170',
			class: 'pulseinspector-svg-chart pulseinspector-svg-empty',
			role: 'img',
			'aria-label': title
		});
		svg.appendChild(svgEl('rect', { x: 1, y: 1, width: 538, height: 168, rx: 6, fill: '#f8f9fa', stroke: '#e2e4e7', 'stroke-dasharray': '4 4' }));
		svg.appendChild(svgEl('path', { d: 'M170 112 L215 88 L260 98 L305 68 L350 82 L370 74', fill: 'none', stroke: '#c3c4c7', 'stroke-width': 2.5, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
		svg.appendChild(svgEl('text', { x: 270, y: 42, 'text-anchor': 'middle', fill: '#3c434a', 'font-size': 13, 'font-weight': 600 }, title));
		svg.appendChild(svgEl('text', { x: 270, y: 142, 'text-anchor': 'middle', fill: '#646970', 'font-size': 11.5 }, subtitle));
		container.appendChild(svg);
	}

	function renderTrafficChart(data) {
		var container = document.getElementById('pulseinspector-chart-traffic');
		if (!container) {
			return;
		}
		var points = Array.isArray(data.points) ? data.points : [];
		var hasHits = points.some(function (p) {
			return (p.total_hits || 0) > 0 || (p.bot_hits || 0) > 0 || (p.blocked_hits || 0) > 0;
		});

		if (!hasHits) {
			renderEmptyState(container, cfg.i18n.emptyTrafficTitle, cfg.i18n.emptyTrafficDesc);
			return;
		}

		clearNode(container);
		var W = 540;
		var H = 190;
		var padL = 38;
		var padR = 12;
		var padT = 16;
		var padB = 28;
		var plotW = W - padL - padR;
		var plotH = H - padT - padB;

		var maxVal = 1;
		points.forEach(function (p) {
			var v = Math.max(p.total_hits || 0, p.bot_hits || 0, p.blocked_hits || 0);
			if (v > maxVal) {
				maxVal = v;
			}
		});

		var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'pulseinspector-svg-chart', role: 'img', 'aria-label': cfg.i18n.chartTrafficAria });

		// Gridlines
		for (var g = 0; g <= 3; g++) {
			var gy = padT + (plotH * g) / 3;
			var gVal = Math.round(maxVal * (1 - g / 3));
			svg.appendChild(svgEl('line', { x1: padL, y1: gy, x2: W - padR, y2: gy, stroke: '#eceef0', 'stroke-width': 1 }));
			svg.appendChild(svgEl('text', { x: padL - 6, y: gy + 4, 'text-anchor': 'end', fill: '#646970', 'font-size': 10 }, String(gVal)));
		}

		var step = plotW / points.length;
		var groupW = Math.max(6, Math.min(28, step * 0.78));
		var barW = Math.max(2, groupW / 3 - 1);
		var labelEvery = points.length > 10 ? 4 : 1;

		points.forEach(function (p, idx) {
			var xBase = padL + idx * step + (step - groupW) / 2;
			var vals = [
				{ v: p.total_hits || 0, color: '#2271b1' },
				{ v: p.bot_hits || 0, color: '#dba617' },
				{ v: p.blocked_hits || 0, color: '#00a32a' }
			];

			var tipText = p.label + ' — ' +
				cfg.i18n.hits + ': ' + (p.total_hits || 0) + ', ' +
				cfg.i18n.bots + ': ' + (p.bot_hits || 0) + ', ' +
				cfg.i18n.blocked + ': ' + (p.blocked_hits || 0);

			vals.forEach(function (item, bi) {
				var bh = item.v > 0 ? Math.max(2, (item.v / maxVal) * plotH) : 0;
				if (bh > 0) {
					var rect = svgEl('rect', {
						x: (xBase + bi * (barW + 1)).toFixed(1),
						y: (padT + plotH - bh).toFixed(1),
						width: barW.toFixed(1),
						height: bh.toFixed(1),
						rx: 1.5,
						fill: item.color
					});
					rect.appendChild(svgEl('title', null, tipText));
					svg.appendChild(rect);
				}
			});

			if (idx % labelEvery === 0 || idx === points.length - 1) {
				svg.appendChild(svgEl('text', {
					x: (padL + idx * step + step / 2).toFixed(1),
					y: H - 8,
					'text-anchor': 'middle',
					fill: '#646970',
					'font-size': 10
				}, String(p.label || '')));
			}
		});

		container.appendChild(svg);
	}

	function renderPerfChart(data) {
		var container = document.getElementById('pulseinspector-chart-perf');
		if (!container) {
			return;
		}
		var points = Array.isArray(data.points) ? data.points : [];
		var hasSamples = points.some(function (p) {
			return (p.sample_count || 0) > 0;
		});

		if (!hasSamples) {
			renderEmptyState(container, cfg.i18n.emptyPerfTitle, cfg.i18n.emptyPerfDesc);
			return;
		}

		clearNode(container);
		var W = 540;
		var H = 190;
		var padL = 42;
		var padR = 40;
		var padT = 16;
		var padB = 28;
		var plotW = W - padL - padR;
		var plotH = H - padT - padB;

		var maxPhp = 10;
		var maxRam = 10;
		points.forEach(function (p) {
			if ((p.avg_php_ms || 0) > maxPhp) {
				maxPhp = p.avg_php_ms;
			}
			if ((p.peak_ram_mb || 0) > maxRam) {
				maxRam = p.peak_ram_mb;
			}
		});

		// Apply distinct top headroom factors so PHP (ms) and RAM (MB) never overlap identically with 1 data point.
		maxPhp = Math.ceil(maxPhp * 1.15);
		maxRam = Math.ceil(maxRam * 1.42);

		var unitMs = cfg.i18n.unitMs || 'ms';
		var unitMb = cfg.i18n.unitMb || 'MB';

		var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'pulseinspector-svg-chart', role: 'img', 'aria-label': cfg.i18n.chartPerfAria });

		for (var g = 0; g <= 3; g++) {
			var gy = padT + (plotH * g) / 3;
			svg.appendChild(svgEl('line', { x1: padL, y1: gy, x2: W - padR, y2: gy, stroke: '#eceef0', 'stroke-width': 1 }));
			svg.appendChild(svgEl('text', { x: padL - 6, y: gy + 4, 'text-anchor': 'end', fill: '#3858e9', 'font-size': 10 }, Math.round(maxPhp * (1 - g / 3)) + ' ' + unitMs));
			svg.appendChild(svgEl('text', { x: W - padR + 6, y: gy + 4, 'text-anchor': 'start', fill: '#008a80', 'font-size': 10 }, Math.round(maxRam * (1 - g / 3)) + ' ' + unitMb));
		}

		var phpCoords = [];
		var ramCoords = [];
		var step = points.length > 1 ? plotW / (points.length - 1) : plotW;
		var labelEvery = points.length > 10 ? 4 : 1;

		points.forEach(function (p, idx) {
			var cx = padL + (points.length > 1 ? idx * step : plotW / 2);
			var py = padT + plotH - ((p.avg_php_ms || 0) / maxPhp) * plotH;
			var ry = padT + plotH - ((p.peak_ram_mb || 0) / maxRam) * plotH;
			phpCoords.push(cx.toFixed(1) + ',' + py.toFixed(1));
			ramCoords.push(cx.toFixed(1) + ',' + ry.toFixed(1));

			if (idx % labelEvery === 0 || idx === points.length - 1) {
				svg.appendChild(svgEl('text', { x: cx.toFixed(1), y: H - 8, 'text-anchor': 'middle', fill: '#646970', 'font-size': 10 }, String(p.label || '')));
			}
		});

		svg.appendChild(svgEl('polyline', { points: phpCoords.join(' '), fill: 'none', stroke: '#3858e9', 'stroke-width': 2.4, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
		svg.appendChild(svgEl('polyline', { points: ramCoords.join(' '), fill: 'none', stroke: '#008a80', 'stroke-width': 2, 'stroke-dasharray': '5 4', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));

		points.forEach(function (p, idx) {
			if ((p.sample_count || 0) <= 0) {
				return;
			}
			var cx = padL + (points.length > 1 ? idx * step : plotW / 2);
			var py = padT + plotH - ((p.avg_php_ms || 0) / maxPhp) * plotH;
			var ry = padT + plotH - ((p.peak_ram_mb || 0) / maxRam) * plotH;
			var tip = p.label + ' — PHP: ' + p.avg_php_ms + ' ' + unitMs + ', RAM: ' + p.peak_ram_mb + ' ' + unitMb + ', SQL: ' + p.avg_sql_count + ' (n=' + p.sample_count + ')';

			var c1 = svgEl('circle', { cx: cx.toFixed(1), cy: py.toFixed(1), r: 4, fill: '#3858e9' });
			c1.appendChild(svgEl('title', null, tip));
			svg.appendChild(c1);

			var c2 = svgEl('circle', { cx: cx.toFixed(1), cy: ry.toFixed(1), r: 4.5, fill: '#ffffff', stroke: '#008a80', 'stroke-width': 2 });
			c2.appendChild(svgEl('title', null, tip));
			svg.appendChild(c2);
		});

		container.appendChild(svg);
	}

	function updateSummaryKpis(data) {
		var s = data.summary || {};
		var unitMs = cfg.i18n.unitMs || 'ms';
		var unitMb = cfg.i18n.unitMb || 'MB';
		var map = {
			'pulseinspector-kpi-hits': String(s.total_hits || 0),
			'pulseinspector-kpi-bots': String(s.bot_hits || 0),
			'pulseinspector-kpi-blocked': String(s.blocked_hits || 0),
			'pulseinspector-kpi-php': (s.sample_count > 0 ? s.avg_php_ms + ' ' + unitMs : '—'),
			'pulseinspector-kpi-ram': (s.sample_count > 0 ? s.peak_ram_mb + ' ' + unitMb : '—'),
			'pulseinspector-kpi-sql': (s.sample_count > 0 ? String(s.avg_sql_count) : '—')
		};
		Object.keys(map).forEach(function (id) {
			var el = document.getElementById(id);
			if (el) {
				el.textContent = map[id];
			}
		});
	}

	function loadRange(range) {
		var buttons = document.querySelectorAll('[data-pulseinspector-range]');
		buttons.forEach(function (btn) {
			var isMatch = btn.getAttribute('data-pulseinspector-range') === range;
			btn.classList.toggle('button-primary', isMatch);
			btn.classList.toggle('button-secondary', !isMatch);
		});

		fetch(cfg.restUrl + '/metrics?range=' + encodeURIComponent(range), {
			method: 'GET',
			credentials: 'same-origin',
			headers: {
				'X-WP-Nonce': cfg.nonce
			}
		})
			.then(function (r) {
				if (!r.ok) {
					throw new Error('HTTP ' + r.status);
				}
				return r.json();
			})
			.then(function (data) {
				renderTrafficChart(data);
				renderPerfChart(data);
				updateSummaryKpis(data);
			})
			.catch(function () {
				// Keep current chart state on transient network error.
			});
	}

	function renderBenchmarkList(benchmark) {
		var wrap = document.getElementById('pulseinspector-benchmark-results');
		if (!wrap || !benchmark) {
			return;
		}
		clearNode(wrap);

		var meta = document.createElement('div');
		meta.className = 'pulseinspector-meta';
		meta.textContent = cfg.i18n.benchmarkMeta
			.replace('%1$s', String(benchmark.baseline_ms || 0))
			.replace('%2$s', String(benchmark.peak_ram_mb || 0))
			.replace('%3$s', String(benchmark.sql_count || 0));
		wrap.appendChild(meta);

		var list = document.createElement('div');
		list.className = 'pulseinspector-bench-list';
		(benchmark.items || []).forEach(function (item) {
			var row = document.createElement('div');
			row.className = 'pulseinspector-bench-row';

			var top = document.createElement('div');
			top.className = 'pulseinspector-bench-top';

			var nameEl = document.createElement('strong');
			nameEl.textContent = item.name + (item.type === 'theme' ? ' (' + cfg.i18n.theme + ')' : '');

			var valEl = document.createElement('span');
			valEl.className = 'pulseinspector-meta';
			valEl.textContent = item.share_pct + '% (~' + item.est_ms + ' ' + (cfg.i18n.unitMs || 'ms') + ' | ' + item.hooks_count + ' ' + (cfg.i18n.hooks || 'hooks') + ')';

			top.appendChild(nameEl);
			top.appendChild(valEl);

			var track = document.createElement('div');
			track.className = 'pulseinspector-bar-track';

			var fill = document.createElement('div');
			fill.className = 'pulseinspector-bar-fill' + (item.share_pct >= 25 ? ' pulseinspector-bar-warn' : '');
			fill.style.width = Math.max(2, Math.min(100, item.share_pct)) + '%';

			track.appendChild(fill);
			row.appendChild(top);
			row.appendChild(track);
			list.appendChild(row);
		});
		wrap.appendChild(list);
	}

	function bindActions() {
		var rangeBtns = document.querySelectorAll('[data-pulseinspector-range]');
		rangeBtns.forEach(function (btn) {
			btn.addEventListener('click', function () {
				var r = btn.getAttribute('data-pulseinspector-range');
				if (r === '24h' || r === '7d') {
					loadRange(r);
				}
			});
		});

		var benchBtn = document.getElementById('pulseinspector-btn-benchmark');
		if (benchBtn) {
			benchBtn.addEventListener('click', function (ev) {
				ev.preventDefault();
				benchBtn.disabled = true;
				var origText = benchBtn.textContent;
				benchBtn.textContent = cfg.i18n.running;

				fetch(cfg.restUrl + '/benchmark', {
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'X-WP-Nonce': cfg.nonce
					}
				})
					.then(function (r) {
						if (!r.ok) {
							throw new Error('HTTP ' + r.status);
						}
						return r.json();
					})
					.then(function (res) {
						if (res && res.benchmark) {
							renderBenchmarkList(res.benchmark);
						}
					})
					.finally(function () {
						benchBtn.disabled = false;
						benchBtn.textContent = origText;
					});
			});
		}

		var auditBtn = document.getElementById('pulseinspector-btn-refresh-audit');
		if (auditBtn) {
			auditBtn.addEventListener('click', function (ev) {
				ev.preventDefault();
				auditBtn.disabled = true;
				var origText = auditBtn.textContent;
				auditBtn.textContent = cfg.i18n.running;

				fetch(cfg.restUrl + '/audit/refresh', {
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'X-WP-Nonce': cfg.nonce
					}
				})
					.then(function (r) {
						if (r.ok) {
							window.location.reload();
						}
					})
					.finally(function () {
						auditBtn.disabled = false;
						auditBtn.textContent = origText;
					});
			});
		}
	}

	document.addEventListener('DOMContentLoaded', function () {
		if (cfg.initialMetrics) {
			renderTrafficChart(cfg.initialMetrics);
			renderPerfChart(cfg.initialMetrics);
			updateSummaryKpis(cfg.initialMetrics);
		}
		bindActions();
	});
})();
