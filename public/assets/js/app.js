/**
 * SHADOWWATCH Command Center UI Controller
 * Live PostgreSQL analytics, date/severity/event filters, interactive Canvas 2D charts,
 * Server-Sent Events (SSE), and reduced-motion accessibility.
 */
(function () {
    'use strict';

    const appRoot = document.getElementById('sw-app');
    if (!appRoot) return;

    const csrfToken = appRoot.dataset.csrf || '';
    const canTriage = appRoot.dataset.canTriage === '1';
    const canReadUsers = appRoot.dataset.canReadUsers === '1';
    const canModerateUsers = appRoot.dataset.canModerateUsers === '1';
    const canConfigurePolicies = appRoot.dataset.canConfigurePolicies === '1';
    const canManageApps = appRoot.dataset.canManageApps === '1';
    const canWriteRules = appRoot.dataset.canWriteRules === '1';
    let activeInvestigation = null;

    const chapterFlow = document.querySelector('.sw-chapters-flow');
    if (chapterFlow) {
        ['chapter-02', 'chapter-03', 'chapter-04', 'chapter-05'].forEach((chapterId) => {
            const chapter = document.getElementById(chapterId);
            if (chapter) chapterFlow.appendChild(chapter);
        });
    }

    const state = {
        range: '24h',
        from: '',
        to: '',
        timeline: [],
        highRiskUsers: [],
        liveEventIds: new Set(),
        liveAlertIds: new Set(),
        streamEventIds: new Set(),
        streamAlertIds: new Set(),
        riskDistribution: { low: 0, moderate: 0, high: 0, critical: 0 },
    };
    let realtimeRefreshTimer = null;
    let realtimeRefreshAt = 0;
    let realtimeNeedsMetrics = false;
    let realtimeNeedsAlerts = false;
    let sseFallbackTimer = null;
    let soundEnabled = false;
    let audioContext = null;

    const motionBtn = document.getElementById('btn-motion-toggle');
    const motionStateEl = document.getElementById('motion-state');
    let isReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    function syncMotionUI() {
        document.documentElement.classList.toggle('sw-reduced-motion', isReducedMotion);
        if (motionStateEl) {
            motionStateEl.textContent = isReducedMotion ? 'Reduced' : 'Active';
        }
        window.ShadowWatch3D?.setReducedMotion?.(isReducedMotion);
        window.ShadowWatchCursor?.setReducedMotion?.(isReducedMotion);
    }
    syncMotionUI();

    motionBtn?.addEventListener('click', () => {
        isReducedMotion = !isReducedMotion;
        syncMotionUI();
    });

    async function apiFetch(url, options = {}) {
        const headers = Object.assign({
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken,
        }, options.headers || {});

        const res = await fetch(url, Object.assign({}, options, { headers }));
        const data = await res.json();
        if (!res.ok || !data.success) {
            throw new Error(data.error?.message || `HTTP ${res.status}`);
        }
        return data.data;
    }

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function setText(id, value) {
        const el = document.getElementById(id);
        if (el) el.textContent = String(value ?? 0);
    }

    function buildFilterQuery(extra = {}) {
        const params = new URLSearchParams();
        params.set('range', state.range);
        if (state.range === 'custom' && state.from) {
            params.set('from', state.from);
            if (state.to) params.set('to', state.to);
        }
        Object.entries(extra).forEach(([k, v]) => {
            if (v !== undefined && v !== null && v !== '') params.set(k, v);
        });
        return params.toString();
    }

    function appendFeedItem(text, isAlert = false) {
        const liveFeed = document.getElementById('sw-live-feed');
        if (!liveFeed) return;
        const empty = liveFeed.querySelector('.sw-feed-empty');
        if (empty) empty.remove();

        const li = document.createElement('li');
        li.className = 'sw-feed-item' + (isAlert ? ' is-alert' : '');
        li.textContent = text;
        liveFeed.prepend(li);
        while (liveFeed.children.length > 24) {
            liveFeed.removeChild(liveFeed.lastElementChild);
        }
    }

    function scheduleRealtimeRefresh({ metrics = false, alerts = false } = {}) {
        realtimeNeedsMetrics ||= metrics;
        realtimeNeedsAlerts ||= alerts;
        if (realtimeRefreshTimer !== null) return;
        const delay = Math.max(250, 2000 - (Date.now() - realtimeRefreshAt));
        realtimeRefreshTimer = window.setTimeout(() => {
            realtimeRefreshTimer = null;
            const refreshMetrics = realtimeNeedsMetrics;
            const refreshAlerts = realtimeNeedsAlerts;
            realtimeNeedsMetrics = false;
            realtimeNeedsAlerts = false;
            realtimeRefreshAt = Date.now();
            if (refreshMetrics) loadDashboardMetrics();
            if (refreshAlerts) loadAlerts();
        }, delay);
    }

    function incrementMetric(id, amount = 1) {
        const element = document.getElementById(id);
        if (element) setText(id, Math.max(0, Number(element.textContent) + amount));
    }

    function rememberLiveId(set, id, limit = 1000) {
        if (set.has(id)) return false;
        if (set.size >= limit) set.delete(set.values().next().value);
        set.add(id);
        return true;
    }

    function eventInSelectedWindow(event) {
        const timestamp = new Date(event.event_timestamp).getTime();
        if (!Number.isFinite(timestamp)) return false;
        if (state.range === 'custom') {
            const day = new Date(timestamp).toISOString().slice(0, 10);
            return (!state.from || day >= state.from) && (!state.to || day <= state.to);
        }
        if (state.range === 'all') return true;
        const rangeMatch = String(state.range).match(/^(\d+)(h|d)$/);
        const hours = rangeMatch ? Number(rangeMatch[1]) * (rangeMatch[2] === 'd' ? 24 : 1) : Number.NaN;
        return !Number.isFinite(hours) || Date.now() - timestamp <= hours * 60 * 60 * 1000;
    }

    function updateLiveEventCounters(event, isNew) {
        if (!isNew || !eventInSelectedWindow(event)) return;
        incrementMetric('kpi-events');
        incrementMetric('hero-kpi-events');
        if (event.event_type === 'login.failed') incrementMetric('kpi-suspicious-logins');
    }

    function updateLiveAlertCounters(alert, isNew) {
        if (!isNew) return;
        if (['open', 'acknowledged'].includes(alert.status)) {
            incrementMetric('kpi-alerts');
            incrementMetric('hero-kpi-alerts');
        }
        if (alert.threat_category === 'account_takeover') incrementMetric('kpi-ato-alerts');
        if (alert.threat_category === 'bot_activity') incrementMetric('kpi-bot-activity');
        if (alert.threat_category === 'content_spam') incrementMetric('kpi-content-spam');
        const severityId = { critical: 'sev-crit', high: 'sev-high', medium: 'sev-med' }[String(alert.severity).toLowerCase()];
        if (severityId) incrementMetric(severityId);
    }

    function notifyCriticalAlert(alert) {
        const notice = document.getElementById('critical-alert-notice');
        const message = `Critical threat: ${alert.rule_name} · ${alert.user_id || alert.ip_address || 'unknown identity'}`;
        if (notice) {
            notice.textContent = message;
            notice.classList.remove('hidden');
        }
        if (appRoot.dataset.role === 'admin' && 'Notification' in window && Notification.permission === 'granted') {
            new Notification('SHADOWWATCH critical threat', { body: message });
        }
        playCriticalTone();
    }

    function playCriticalTone() {
        if (!soundEnabled || !audioContext) return;
        const oscillator = audioContext.createOscillator();
        const gain = audioContext.createGain();
        const start = audioContext.currentTime;
        oscillator.type = 'sine';
        oscillator.frequency.setValueAtTime(660, start);
        oscillator.frequency.exponentialRampToValueAtTime(440, start + 0.12);
        gain.gain.setValueAtTime(0.035, start);
        gain.gain.exponentialRampToValueAtTime(0.001, start + 0.16);
        oscillator.connect(gain);
        gain.connect(audioContext.destination);
        oscillator.start(start);
        oscillator.stop(start + 0.17);
    }

    document.getElementById('btn-sound-toggle')?.addEventListener('click', async (event) => {
        const AudioContextType = window.AudioContext || window.webkitAudioContext;
        if (!AudioContextType) return;
        if (!audioContext) audioContext = new AudioContextType();
        soundEnabled = !soundEnabled;
        if (soundEnabled) await audioContext.resume();
        else await audioContext.suspend();
        const button = event.currentTarget;
        button.setAttribute('aria-pressed', soundEnabled ? 'true' : 'false');
        document.getElementById('sound-state').textContent = soundEnabled ? 'On' : 'Off';
    });

    // --- Interactive Chart 1: Timeline Graph with Hover Tooltips ---
    let timelinePoints = [];
    function drawTimelineChart() {
        const canvas = document.getElementById('sw-timeline-chart');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        const dpr = window.devicePixelRatio || 1;
        const rect = canvas.getBoundingClientRect();
        const w = Math.max(280, rect.width || 420);
        const h = 230;
        canvas.width = w * dpr;
        canvas.height = h * dpr;
        ctx.scale(dpr, dpr);
        ctx.clearRect(0, 0, w, h);

        const rows = state.timeline.length ? state.timeline : [{ bucket: new Date().toISOString(), total_events: 0, failed_logins: 0, risky_events: 0 }];
        const padX = 34;
        const padY = 26;
        const plotW = w - padX * 2;
        const plotH = h - padY * 2;
        const maxVal = Math.max(4, ...rows.map((r) => Number(r.total_events || 0)));

        // Gridlines
        ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
        ctx.lineWidth = 1;
        for (let i = 0; i <= 4; i++) {
            const y = padY + (plotH * i) / 4;
            ctx.beginPath();
            ctx.moveTo(padX, y);
            ctx.lineTo(w - padX, y);
            ctx.stroke();
        }

        const stepX = rows.length > 1 ? plotW / (rows.length - 1) : plotW / 2;
        const barW = Math.max(8, Math.min(24, plotW / Math.max(6, rows.length * 1.8)));

        timelinePoints = rows.map((row, idx) => {
            const total = Number(row.total_events || 0);
            const failed = Number(row.failed_logins || 0);
            const risky = Number(row.risky_events || 0);
            const x = rows.length > 1 ? padX + idx * stepX : padX + plotW / 2;
            const y = padY + plotH - (total / maxVal) * plotH;
            const barH = (failed / maxVal) * plotH;

            // Failed logins bar
            if (barH > 0) {
                ctx.fillStyle = 'rgba(217, 70, 62, 0.45)';
                ctx.fillRect(x - barW / 2, padY + plotH - barH, barW, barH);
            }

            return { x, y, total, failed, risky, bucket: row.bucket };
        });

        // Total events area & line
        if (timelinePoints.length > 1) {
            const areaGrad = ctx.createLinearGradient(0, padY, 0, padY + plotH);
            areaGrad.addColorStop(0, 'rgba(56, 189, 248, 0.28)');
            areaGrad.addColorStop(1, 'rgba(56, 189, 248, 0.01)');

            ctx.beginPath();
            ctx.moveTo(timelinePoints[0].x, padY + plotH);
            timelinePoints.forEach((p) => ctx.lineTo(p.x, p.y));
            ctx.lineTo(timelinePoints[timelinePoints.length - 1].x, padY + plotH);
            ctx.closePath();
            ctx.fillStyle = areaGrad;
            ctx.fill();

            ctx.beginPath();
            timelinePoints.forEach((p, idx) => (idx === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
            ctx.strokeStyle = '#38bdf8';
            ctx.lineWidth = 2;
            ctx.stroke();
        }

        timelinePoints.forEach((p) => {
            ctx.beginPath();
            ctx.arc(p.x, p.y, 3.8, 0, Math.PI * 2);
            ctx.fillStyle = p.risky > 0 ? '#ef534a' : '#f1f5f9';
            ctx.fill();
            ctx.strokeStyle = '#060911';
            ctx.lineWidth = 1.5;
            ctx.stroke();
        });
    }

    // Hover Tooltip for Timeline Chart
    (function bindTimelineHover() {
        const canvas = document.getElementById('sw-timeline-chart');
        const tip = document.getElementById('sw-timeline-tooltip');
        if (!canvas || !tip) return;

        canvas.addEventListener('mousemove', (e) => {
            if (!timelinePoints.length) return;
            const rect = canvas.getBoundingClientRect();
            const mx = e.clientX - rect.left;
            let closest = timelinePoints[0];
            let bestDist = Infinity;
            for (const p of timelinePoints) {
                const d = Math.abs(p.x - mx);
                if (d < bestDist) {
                    bestDist = d;
                    closest = p;
                }
            }
            if (bestDist < 42) {
                const label = String(closest.bucket).slice(0, 16).replace('T', ' ');
                tip.innerHTML = `<strong>${escapeHtml(label)} UTC</strong><br>Events: ${closest.total} · Failed: ${closest.failed} · Risky: ${closest.risky}`;
                tip.style.left = `${Math.min(rect.width - 150, Math.max(8, closest.x - 60))}px`;
                tip.style.top = `${Math.max(6, closest.y - 54)}px`;
                tip.classList.remove('hidden');
            } else {
                tip.classList.add('hidden');
            }
        });
        canvas.addEventListener('mouseleave', () => tip.classList.add('hidden'));
    })();

    // --- Interactive Chart 2: Risk Distribution Donut with Hover ---
    let donutSlices = [];
    function drawRiskDonut(hoveredIdx = -1) {
        const canvas = document.getElementById('sw-risk-donut');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        const dpr = window.devicePixelRatio || 1;
        const size = 180;
        canvas.width = size * dpr;
        canvas.height = size * dpr;
        ctx.scale(dpr, dpr);
        ctx.clearRect(0, 0, size, size);

        const dist = state.riskDistribution;
        const segments = [
            { label: 'Low (0–24)', value: Number(dist.low || 0), color: '#38bdf8' },
            { label: 'Moderate (25–49)', value: Number(dist.moderate || 0), color: '#f59e0b' },
            { label: 'High (50–74)', value: Number(dist.high || 0), color: '#fb7185' },
            { label: 'Critical (75–100)', value: Number(dist.critical || 0), color: '#d9463e' },
        ];

        const total = segments.reduce((acc, s) => acc + s.value, 0);
        const cx = size / 2;
        const cy = size / 2;
        const radius = 68;
        const inner = 44;

        donutSlices = [];

        if (total === 0) {
            ctx.beginPath();
            ctx.arc(cx, cy, radius, 0, Math.PI * 2);
            ctx.arc(cx, cy, inner, 0, Math.PI * 2, true);
            ctx.fillStyle = 'rgba(148, 163, 184, 0.16)';
            ctx.fill();
        } else {
            let angle = -Math.PI / 2;
            segments.forEach((seg, idx) => {
                if (seg.value <= 0) return;
                const span = (seg.value / total) * Math.PI * 2;
                const outerR = idx === hoveredIdx ? radius + 5 : radius;
                ctx.beginPath();
                ctx.arc(cx, cy, outerR, angle, angle + span);
                ctx.arc(cx, cy, inner, angle + span, angle, true);
                ctx.closePath();
                ctx.fillStyle = seg.color;
                ctx.fill();

                donutSlices.push({ start: angle, end: angle + span, label: seg.label, value: seg.value, idx });
                angle += span;
            });
        }

        // Center total readout
        ctx.fillStyle = '#ebe8e0';
        ctx.font = '600 20px Inter, sans-serif';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(String(total), cx, cy - 6);
        ctx.fillStyle = '#94a3b8';
        ctx.font = '500 10px JetBrains Mono, monospace';
        ctx.fillText('IDENTITIES', cx, cy + 12);
    }

    (function bindDonutHover() {
        const canvas = document.getElementById('sw-risk-donut');
        const tip = document.getElementById('sw-donut-tooltip');
        if (!canvas || !tip) return;

        canvas.addEventListener('mousemove', (e) => {
            const rect = canvas.getBoundingClientRect();
            const dx = (e.clientX - rect.left) - rect.width / 2;
            const dy = (e.clientY - rect.top) - rect.height / 2;
            const dist = Math.hypot(dx, dy);
            if (dist < 40 || dist > 78) {
                tip.classList.add('hidden');
                drawRiskDonut(-1);
                return;
            }
            let ang = Math.atan2(dy, dx);
            if (ang < -Math.PI / 2) ang += Math.PI * 2;
            const hit = donutSlices.find((s) => ang >= s.start && ang <= s.end);
            if (hit) {
                drawRiskDonut(hit.idx);
                tip.innerHTML = `${escapeHtml(hit.label)}: <strong>${hit.value}</strong>`;
                tip.style.left = `${Math.max(4, e.clientX - rect.left - 45)}px`;
                tip.style.top = `${Math.max(4, e.clientY - rect.top - 36)}px`;
                tip.classList.remove('hidden');
            } else {
                tip.classList.add('hidden');
                drawRiskDonut(-1);
            }
        });
        canvas.addEventListener('mouseleave', () => {
            tip.classList.add('hidden');
            drawRiskDonut(-1);
        });
    })();

    // --- Hydrate All Live Dashboard Metrics & Specialized Tables ---
    async function loadDashboardMetrics() {
        try {
            const data = await apiFetch('/api/v1/dashboard/metrics?' + buildFilterQuery());
            const c = data.counters || {};
            setText('kpi-events', c.total_events);
            setText('kpi-alerts', c.active_threats);
            setText('kpi-risk-users', c.high_risk_users);
            setText('kpi-suspicious-logins', c.suspicious_logins);
            setText('kpi-ato-alerts', c.ato_alerts);
            setText('kpi-bot-activity', c.bot_activity);
            setText('kpi-content-spam', c.content_spam);
            setText('kpi-rules', c.active_rules);

            setText('hero-kpi-events', c.total_events);
            setText('hero-kpi-alerts', c.active_threats);
            setText('hero-kpi-risk', c.high_risk_users);
            setText('active-window-label', String(state.range).toUpperCase());

            const sev = data.severity_breakdown || {};
            setText('sev-crit', sev.critical || 0);
            setText('sev-high', sev.high || 0);
            setText('sev-med', sev.medium || 0);

            const dist = data.risk_distribution || {};
            state.riskDistribution = dist;
            setText('dist-low', dist.low || 0);
            setText('dist-moderate', dist.moderate || 0);
            setText('dist-high', dist.high || 0);
            setText('dist-critical', dist.critical || 0);

            state.timeline = data.timeline || [];
            drawTimelineChart();
            drawRiskDonut();

            renderSuspiciousLogins(data.suspicious_logins || []);
            renderCategoryAlerts('tbody-ato-alerts', data.ato_alerts || [], false);
            renderCategoryAlerts('tbody-bot-alerts', data.bot_alerts || [], true);
            renderCategoryAlerts('tbody-spam-alerts', data.spam_alerts || [], true);
            state.highRiskUsers = data.high_risk_users || [];
            renderHighRiskUsers(state.highRiskUsers);
        } catch (err) {
            console.error('[SHADOWWATCH] Metrics load failed:', err);
        }
    }

    function renderSuspiciousLogins(rows) {
        const tbody = document.getElementById('tbody-suspicious-logins');
        if (!tbody) return;
        tbody.innerHTML = rows.map((r) => `
            <tr>
                <td><code>${escapeHtml(r.user_id)}</code></td>
                <td><code>${escapeHtml(r.ip_address)}</code></td>
                <td class="sw-muted">${escapeHtml(r.geo_country)}</td>
                <td class="sw-text-vermilion">+${Number(r.risk_delta || 0)}</td>
                <td class="sw-muted">${escapeHtml(String(r.event_timestamp).slice(11, 19))}</td>
            </tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No suspicious login attempts in selected window.</td></tr>';
    }

    function renderCategoryAlerts(tbodyId, rows, showRisk) {
        const tbody = document.getElementById(tbodyId);
        if (!tbody) return;
        tbody.innerHTML = rows.map((al) => `
            <tr>
                <td>${escapeHtml(al.rule_name)}</td>
                <td><span class="sw-badge sw-sev-${escapeHtml(al.severity)}">${escapeHtml(al.severity)}</span></td>
                <td><code>${escapeHtml(al.user_id || al.ip_address || '-')}</code></td>
                <td>${showRisk ? `<strong>${Number(al.risk_score || 0)}</strong>` : escapeHtml(al.status)}</td>
            </tr>
        `).join('') || '<tr><td colspan="4" class="sw-muted">No detections in selected window.</td></tr>';
    }

    function renderHighRiskUsers(users) {
        const tbody = document.getElementById('tbody-users');
        if (!tbody) return;
        tbody.innerHTML = users.map((u) => {
            const score = Number(u.current_risk_score || 0);
            return `
                <tr>
                    <td><code>${escapeHtml(u.user_id)}</code></td>
                    <td>
                        <div class="sw-score-cell">
                            <strong>${score}</strong>
                            <span class="sw-score-bar"><span style="width:${Math.min(100, score)}%"></span></span>
                        </div>
                    </td>
                    <td><span class="sw-badge sw-sev-${escapeHtml(u.risk_classification)}">${escapeHtml(u.risk_classification)}</span></td>
                    <td><span class="sw-badge">${escapeHtml(u.account_status || 'active')}</span></td>
                    <td>${Number(u.failed_login_count || 0)}</td>
                    <td class="sw-muted">${escapeHtml(u.risk_explanation)}</td>
                    <td>${canReadUsers ? `<button class="sw-btn sw-btn-ghost btn-investigate-user" type="button" data-user-id="${escapeHtml(u.user_id)}">Investigate</button>` : '<span class="sw-muted">Restricted</span>'}</td>
                </tr>
            `;
        }).join('') || '<tr><td colspan="7" class="sw-muted">No high-risk identities detected.</td></tr>';

        tbody.querySelectorAll('.btn-investigate-user').forEach((button) => {
            button.addEventListener('click', () => openUserInvestigation(button.dataset.userId));
        });
    }

    function upsertLiveUserProfile(profile) {
        const users = state.highRiskUsers || [];
        const index = users.findIndex((user) => user.user_id === profile.user_id);
        const score = Number(profile.current_risk_score || 0);
        if (score >= 25) {
            if (index >= 0) users[index] = Object.assign({}, users[index], profile);
            else users.push(profile);
        } else if (index >= 0) {
            users.splice(index, 1);
        }
        users.sort((left, right) => Number(right.current_risk_score || 0) - Number(left.current_risk_score || 0));
        state.highRiskUsers = users.slice(0, 12);
        renderHighRiskUsers(state.highRiskUsers);
    }

    function formatTimestamp(value) {
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? String(value ?? 'Unknown time') : date.toLocaleString();
    }

    function eventRows(events) {
        return events.map((event) => `
            <tr>
                <td>${escapeHtml(formatTimestamp(event.event_timestamp))}</td>
                <td><code>${escapeHtml(event.event_type)}</code></td>
                <td><code>${escapeHtml(event.ip_address || '-')}</code> <span class="sw-muted">${escapeHtml([event.geo_city, event.geo_country].filter(Boolean).join(', '))}</span></td>
                <td>${Number(event.risk_delta || 0) > 0 ? `+${Number(event.risk_delta)}` : '0'}</td>
                <td><button class="sw-btn sw-btn-ghost btn-inspect-event" type="button" data-event-id="${escapeHtml(event.event_id)}">Inspect</button></td>
            </tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No matching activity.</td></tr>';
    }

    async function openUserInvestigation(userId) {
        const dialog = document.getElementById('user-investigation-dialog');
        const body = document.getElementById('user-investigation-body');
        if (!dialog || !body || !canReadUsers) return;
        document.getElementById('user-investigation-title').textContent = `User profile · ${userId}`;
        body.innerHTML = '<p class="sw-muted">Loading user investigation…</p>';
        if (!dialog.open) dialog.showModal();
        try {
            activeInvestigation = await apiFetch(`/api/v1/users/${encodeURIComponent(userId)}/timeline`);
            renderUserInvestigation();
        } catch (err) {
            body.innerHTML = `<p class="sw-alert-error">${escapeHtml(err.message)}</p>`;
        }
    }

    function renderUserInvestigation() {
        const data = activeInvestigation;
        const body = document.getElementById('user-investigation-body');
        if (!data || !body) return;
        const profile = data.profile || {};
        const applications = (data.applications || []).map((app) => `${escapeHtml(app.name)} <code>${escapeHtml(app.app_id)}</code>`).join('<br>') || '<span class="sw-muted">No application events</span>';
        const signals = profile.contributing_signals || [];
        const signalHtml = signals.map((signal) => `
            <li><strong>${escapeHtml(signal.name || signal.rule_id || 'Risk signal')}</strong> · +${Number(signal.points || 0)}<br><code>${escapeHtml(JSON.stringify(signal.evidence || {}))}</code></li>
        `).join('') || '<li class="sw-muted">No current contributing signals.</li>';
        const ipRows = (data.ip_history || []).map((item) => `
            <tr><td><code>${escapeHtml(item.ip_address)}</code></td><td>${escapeHtml([item.geo_city, item.geo_country].filter(Boolean).join(', ') || 'Unknown')}</td><td>${escapeHtml(formatTimestamp(item.first_seen))}</td><td>${escapeHtml(formatTimestamp(item.last_seen))}</td><td>${Number(item.event_count || 0)}</td></tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No IP history.</td></tr>';
        const deviceRows = (data.device_history || []).map((item) => `
            <tr><td>${escapeHtml(item.device_type || 'Device')}</td><td>${escapeHtml([item.os, item.browser].filter(Boolean).join(' · ') || item.device_id || item.fingerprint || 'Unidentified device')}</td><td>${escapeHtml(formatTimestamp(item.first_seen))}</td><td>${escapeHtml(formatTimestamp(item.last_seen))}</td><td>${Number(item.event_count || 0)}</td></tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No device details reported.</td></tr>';
        const ruleRows = (data.triggered_rules || []).map((rule) => `
            <tr>
                <td><code>${escapeHtml(rule.rule_id)}</code></td><td>${escapeHtml(rule.rule_name)}</td>
                <td><span class="sw-badge sw-sev-${escapeHtml(rule.severity)}">${escapeHtml(rule.severity)}</span></td>
                <td>${escapeHtml(formatTimestamp(rule.created_at))}</td><td>${escapeHtml(rule.description)}</td>
                <td><details><summary>Evidence</summary><pre class="sw-code-box">${escapeHtml(JSON.stringify(rule.evidence || {}, null, 2))}</pre></details></td>
            </tr>
        `).join('') || '<tr><td colspan="6" class="sw-muted">No triggered rules recorded.</td></tr>';
        const suspiciousRows = eventRows(data.suspicious_activity || []);
        const eventTypes = [...new Set((data.timeline || []).map((item) => item.event_type))].sort();

        body.innerHTML = `
            <section class="sw-investigation-facts" aria-label="User summary">
                <div><span>User ID</span><strong>${escapeHtml(profile.user_id)}</strong></div>
                <div><span>Application(s)</span><strong>${applications}</strong></div>
                <div><span>Current risk</span><strong>${Number(profile.current_risk_score || 0)} / 100</strong></div>
                <div><span>Risk level</span><strong><span class="sw-badge sw-sev-${escapeHtml(profile.risk_classification || 'low')}">${escapeHtml(profile.risk_classification || 'low')}</span></strong></div>
                <div><span>Account status</span><strong>${escapeHtml(profile.account_status || 'unknown')}</strong></div>
                <div><span>Failed authentications</span><strong>${(data.failed_auth_attempts || []).length}</strong></div>
            </section>
            <section class="sw-investigation-section sw-investigation-explanation">
                <h3>Why this score</h3>
                <p>${escapeHtml(profile.risk_explanation || 'No score explanation is available.')}</p>
                <ul>${signalHtml}</ul>
            </section>
            <div class="sw-investigation-grid">
                <section class="sw-investigation-section">
                    <details open><summary><h3>IP address history</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>IP</th><th>Location</th><th>First seen</th><th>Last seen</th><th>Events</th></tr></thead><tbody>${ipRows}</tbody></table></div>
                    </details>
                </section>
                <section class="sw-investigation-section">
                    <details open><summary><h3>Device history</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Type</th><th>Details</th><th>First seen</th><th>Last seen</th><th>Events</th></tr></thead><tbody>${deviceRows}</tbody></table></div>
                    </details>
                </section>
                <section class="sw-investigation-section">
                    <details><summary><h3>Login history (${(data.login_history || []).length})</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Time</th><th>Type</th><th>IP / Location</th><th>Risk Δ</th><th></th></tr></thead><tbody>${eventRows(data.login_history || [])}</tbody></table></div>
                    </details>
                </section>
                <section class="sw-investigation-section">
                    <details><summary><h3>Failed authentication attempts (${(data.failed_auth_attempts || []).length})</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Time</th><th>Type</th><th>IP / Location</th><th>Risk Δ</th><th></th></tr></thead><tbody>${eventRows(data.failed_auth_attempts || [])}</tbody></table></div>
                    </details>
                </section>
                <section class="sw-investigation-section">
                    <details><summary><h3>Suspicious activity (${(data.suspicious_activity || []).length})</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Time</th><th>Type</th><th>IP / Location</th><th>Risk Δ</th><th></th></tr></thead><tbody>${suspiciousRows}</tbody></table></div>
                    </details>
                </section>
                <section class="sw-investigation-section">
                    <details><summary><h3>Triggered security rules (${(data.triggered_rules || []).length})</h3></summary>
                        <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Rule ID</th><th>Rule</th><th>Severity</th><th>Triggered</th><th>Description</th><th></th></tr></thead><tbody>${ruleRows}</tbody></table></div>
                    </details>
                </section>
            </div>
            <section class="sw-investigation-section">
                <div class="sw-card-head"><h3>Chronological activity (${(data.timeline || []).length})</h3><span class="sw-muted">Includes events, rule alerts, and risk-score changes.</span></div>
                <div class="sw-investigation-filters">
                    <label class="sw-label">Event type<select class="sw-input" id="investigation-filter-type"><option value="all">All activity</option>${eventTypes.map((type) => `<option value="${escapeHtml(type)}">${escapeHtml(type)}</option>`).join('')}</select></label>
                    <label class="sw-label">Severity<select class="sw-input" id="investigation-filter-severity"><option value="all">All levels</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
                    <label class="sw-label">From<input class="sw-input" id="investigation-filter-from" type="date"></label>
                    <label class="sw-label">To<input class="sw-input" id="investigation-filter-to" type="date"></label>
                    <button class="sw-btn sw-btn-ghost" id="btn-reset-investigation-filters" type="button">Reset</button>
                </div>
                <div class="sw-table-wrap sw-investigation-timeline-wrap"><table class="sw-table"><thead><tr><th>Time</th><th>Activity</th><th>Type</th><th>Severity</th><th>Summary</th><th>Event</th></tr></thead><tbody id="tbody-investigation-timeline"></tbody></table></div>
            </section>
        `;
        renderInvestigationTimeline();
    }

    function renderInvestigationTimeline() {
        const tbody = document.getElementById('tbody-investigation-timeline');
        if (!tbody || !activeInvestigation) return;
        const eventType = document.getElementById('investigation-filter-type')?.value || 'all';
        const severity = document.getElementById('investigation-filter-severity')?.value || 'all';
        const from = document.getElementById('investigation-filter-from')?.value || '';
        const to = document.getElementById('investigation-filter-to')?.value || '';
        const rows = (activeInvestigation.timeline || []).filter((item) => {
            const date = String(item.timestamp || '').slice(0, 10);
            return (eventType === 'all' || item.event_type === eventType)
                && (severity === 'all' || item.severity === severity)
                && (!from || date >= from)
                && (!to || date <= to);
        });
        tbody.innerHTML = rows.map((item) => `
            <tr>
                <td>${escapeHtml(formatTimestamp(item.timestamp))}</td>
                <td>${escapeHtml(item.summary)}</td>
                <td><code>${escapeHtml(item.event_type)}</code></td>
                <td><span class="sw-badge sw-sev-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
                <td>${item.event_id ? `<code>${escapeHtml(item.event_id)}</code>` : '<span class="sw-muted">—</span>'}</td>
                <td>${item.event_id && (activeInvestigation.events || []).some((event) => event.event_id === item.event_id) ? `<button class="sw-btn sw-btn-ghost btn-inspect-event" type="button" data-event-id="${escapeHtml(item.event_id)}">Inspect</button>` : '<span class="sw-muted">—</span>'}</td>
            </tr>
        `).join('') || '<tr><td colspan="6" class="sw-muted">No activity matches these filters.</td></tr>';
    }

    function openEventInspection(eventId) {
        const event = activeInvestigation?.events?.find((item) => item.event_id === eventId);
        const dialog = document.getElementById('event-inspection-dialog');
        if (!event || !dialog) return;
        document.getElementById('event-inspection-title').textContent = `Event · ${event.event_id}`;
        document.getElementById('event-inspection-summary').innerHTML = `
            <div class="sw-investigation-facts sw-event-facts">
                <div><span>Type</span><strong>${escapeHtml(event.event_type)}</strong></div>
                <div><span>Occurred</span><strong>${escapeHtml(formatTimestamp(event.event_timestamp))}</strong></div>
                <div><span>IP / Location</span><strong>${escapeHtml(event.ip_address)} · ${escapeHtml([event.geo_city, event.geo_country].filter(Boolean).join(', '))}</strong></div>
                <div><span>Risk contribution</span><strong>+${Number(event.risk_delta || 0)}</strong></div>
                <div><span>Session</span><strong>${escapeHtml(event.session_id || '—')}</strong></div>
                <div><span>Triggered rules</span><strong>${escapeHtml((event.triggered_rules || []).join(', ') || 'None recorded')}</strong></div>
            </div>
        `;
        document.getElementById('event-inspection-payload').textContent = JSON.stringify(event, null, 2);
        const eventTime = new Date(event.event_timestamp).getTime();
        const related = (activeInvestigation.events || []).filter((candidate) => {
            if (candidate.event_id === event.event_id) return false;
            const timeDistance = Math.abs(new Date(candidate.event_timestamp).getTime() - eventTime);
            if (!Number.isFinite(timeDistance) || timeDistance > 30 * 60 * 1000) return false;
            return (event.session_id && candidate.session_id === event.session_id)
                || (event.ip_address && candidate.ip_address === event.ip_address)
                || timeDistance <= 2 * 60 * 1000;
        }).slice(0, 20);
        const relatedList = document.getElementById('event-related-activity');
        relatedList.innerHTML = related.map((candidate) => {
            const relation = event.session_id && candidate.session_id === event.session_id
                ? 'Same session'
                : (candidate.ip_address === event.ip_address ? 'Same IP' : 'Nearby in time');
            return `<li>${escapeHtml(formatTimestamp(candidate.event_timestamp))} · <code>${escapeHtml(candidate.event_type)}</code> · ${escapeHtml(relation)} · <button class="sw-btn sw-btn-ghost btn-related-event" type="button" data-event-id="${escapeHtml(candidate.event_id)}">Inspect</button></li>`;
        }).join('') || '<li class="sw-muted">No nearby events share this session or IP.</li>';
        if (!dialog.open) dialog.showModal();
    }

    const userInvestigationDialog = document.getElementById('user-investigation-dialog');
    userInvestigationDialog?.addEventListener('change', (event) => {
        if (event.target.matches('#investigation-filter-type, #investigation-filter-severity, #investigation-filter-from, #investigation-filter-to')) {
            renderInvestigationTimeline();
        }
    });
    userInvestigationDialog?.addEventListener('click', (event) => {
        const inspectButton = event.target.closest('.btn-inspect-event');
        if (inspectButton) {
            openEventInspection(inspectButton.dataset.eventId);
            return;
        }
        if (event.target.closest('#btn-reset-investigation-filters')) {
            document.getElementById('investigation-filter-type').value = 'all';
            document.getElementById('investigation-filter-severity').value = 'all';
            document.getElementById('investigation-filter-from').value = '';
            document.getElementById('investigation-filter-to').value = '';
            renderInvestigationTimeline();
        }
    });
    document.getElementById('btn-close-investigation')?.addEventListener('click', () => userInvestigationDialog?.close());

    const eventInspectionDialog = document.getElementById('event-inspection-dialog');
    eventInspectionDialog?.addEventListener('click', (event) => {
        const relatedButton = event.target.closest('.btn-related-event');
        if (relatedButton) openEventInspection(relatedButton.dataset.eventId);
    });
    document.getElementById('btn-close-event-inspection')?.addEventListener('click', () => eventInspectionDialog?.close());

    async function loadEvents() {
        const tbody = document.getElementById('tbody-events');
        if (!tbody) return;
        const eventType = document.getElementById('filter-event-type')?.value || 'all';
        const search = document.getElementById('filter-event-search')?.value || '';

        try {
            const { events } = await apiFetch('/api/v1/events?' + buildFilterQuery({
                limit: 35,
                event_type: eventType,
                search,
            }));
            events.forEach((event) => rememberLiveId(state.liveEventIds, event.event_id));
            tbody.innerHTML = events.map(eventRowHtml).join('') || '<tr><td colspan="7" class="sw-muted">No matching security events found.</td></tr>';
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="sw-text-vermilion">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    function eventRowHtml(event) {
        const delta = Number(event.risk_delta || 0);
        const severity = delta >= 35 ? 'critical' : (delta >= 20 ? 'high' : (delta > 0 ? 'medium' : 'low'));
        return `
            <tr data-event-id="${escapeHtml(event.event_id)}">
                <td><code>${escapeHtml(event.event_id)}</code></td>
                <td><span class="sw-badge">${escapeHtml(event.event_type)}</span></td>
                <td><code>${escapeHtml(event.user_id)}</code></td>
                <td><code>${escapeHtml(event.ip_address)}</code> <span class="sw-muted">${escapeHtml(event.geo_country || '')}</span></td>
                <td class="sw-muted sw-ua-cell" title="${escapeHtml(event.user_agent || '')}">${escapeHtml(String(event.user_agent || '—').slice(0, 28))}</td>
                <td><span class="sw-badge sw-sev-${severity}">+${delta}</span></td>
                <td class="sw-muted">${escapeHtml(String(event.event_timestamp).slice(0, 19))}</td>
            </tr>
        `;
    }

    function upsertLiveEventRow(event) {
        const tbody = document.getElementById('tbody-events');
        if (!tbody) return;
        const existing = Array.from(tbody.querySelectorAll('tr[data-event-id]')).find((row) => row.dataset.eventId === event.event_id);
        const eventType = document.getElementById('filter-event-type')?.value || 'all';
        const search = (document.getElementById('filter-event-search')?.value || '').trim().toLowerCase();
        const haystack = `${event.event_id} ${event.user_id} ${event.ip_address} ${event.event_type}`.toLowerCase();
        const matches = (eventType === 'all' || event.event_type === eventType) && (!search || haystack.includes(search));
        if (!matches) {
            existing?.remove();
            return;
        }
        if (existing) {
            existing.outerHTML = eventRowHtml(event);
        } else {
            tbody.insertAdjacentHTML('afterbegin', eventRowHtml(event));
        }
        while (tbody.querySelectorAll('tr[data-event-id]').length > 35) {
            tbody.querySelector('tr[data-event-id]:last-of-type')?.remove();
        }
    }

    async function loadAlerts() {
        const tbody = document.getElementById('tbody-alerts');
        if (!tbody) return;
        const severity = document.getElementById('filter-alert-severity')?.value || 'all';
        const status = document.getElementById('filter-review-status')?.value || 'all';

        try {
            const queue = await apiFetch('/api/v1/review-queue?' + buildFilterQuery({
                limit: 250,
                status,
                severity,
            }));
            (queue.alerts || []).forEach((alert) => rememberLiveId(state.liveAlertIds, alert.alert_id, 2000));
            const counts = queue.counts || {};
            setText('review-count-pending', counts.pending);
            setText('review-count-critical', counts.critical);
            setText('review-count-flagged', counts.flagged_accounts);
            setText('review-count-reviewed', counts.reviewed);
            setText('review-count-false-positives', counts.false_positives);
            setText('review-count-suspended', counts.suspended_accounts);
            setText('flagged-account-count', (queue.flagged_accounts || []).length);
            setText('suspended-account-count', (queue.suspended_accounts || []).length);
            setText('reviewed-case-count', (queue.reviewed_cases || []).length);
            setText('false-positive-case-count', (queue.false_positives || []).length);

            tbody.innerHTML = (queue.alerts || []).map((al) => {
                const noteInput = canTriage
                    ? `<textarea class="sw-input sw-review-note-input" rows="2" maxlength="4000" aria-label="Investigation note for ${escapeHtml(al.alert_id)}">${escapeHtml(al.review_notes || '')}</textarea><button class="sw-btn sw-btn-ghost" type="button" data-review-action="add_note" data-alert-id="${escapeHtml(al.alert_id)}">Save note</button>`
                    : escapeHtml(al.review_notes || '—');
                const actions = [
                    canTriage ? `<button class="sw-btn sw-btn-ghost" type="button" data-review-action="mark_suspicious" data-alert-id="${escapeHtml(al.alert_id)}">Mark suspicious</button><button class="sw-btn sw-btn-ghost" type="button" data-review-action="dismiss_alert" data-alert-id="${escapeHtml(al.alert_id)}">Dismiss</button>` : '',
                    canModerateUsers && al.user_id ? `<button class="sw-btn sw-btn-ghost" type="button" data-review-action="approve_user" data-alert-id="${escapeHtml(al.alert_id)}">Approve user</button><button class="sw-btn sw-btn-ghost" type="button" data-review-action="flag_account" data-alert-id="${escapeHtml(al.alert_id)}">Flag</button><button class="sw-btn sw-btn-ghost" type="button" data-review-action="suspend_account" data-alert-id="${escapeHtml(al.alert_id)}">Suspend</button>` : '',
                ].filter(Boolean).join('');
                return `
                <tr>
                    <td><code>${escapeHtml(al.alert_id)}</code></td>
                    <td><span class="sw-badge">${escapeHtml(al.threat_category)}</span></td>
                    <td>${escapeHtml(al.rule_name)}</td>
                    <td><span class="sw-badge sw-sev-${escapeHtml(al.severity)}">${escapeHtml(al.severity)}</span></td>
                    <td>${escapeHtml(al.user_id || '-')} · <code>${escapeHtml(al.ip_address || '-')}</code></td>
                    <td><strong>${Number(al.risk_score || 0)}</strong></td>
                    <td>${escapeHtml(al.status)}<br><span class="sw-muted">${escapeHtml(al.review_outcome || 'pending')}</span></td>
                    <td>${noteInput}</td>
                    <td><div class="sw-review-actions">${actions || '<span class="sw-muted">Read only</span>'}</div></td>
                </tr>
            `;
            }).join('') || '<tr><td colspan="9" class="sw-muted">No cases match the selected queue filters.</td></tr>';

            tbody.onclick = async (event) => {
                const button = event.target.closest('[data-review-action]');
                if (!button) return;
                const alertId = button.dataset.alertId;
                const action = button.dataset.reviewAction;
                const note = action === 'add_note'
                    ? (button.closest('tr')?.querySelector('.sw-review-note-input')?.value || '').trim()
                    : '';
                try {
                    await apiFetch(`/api/v1/alerts/${encodeURIComponent(alertId)}/review`, {
                        method: 'POST',
                        body: JSON.stringify({ action, note }),
                    });
                    await Promise.all([loadAlerts(), loadDashboardMetrics()]);
                } catch (err) {
                    appendFeedItem(`[REVIEW ERROR] ${err.message}`, true);
                }
            };

            renderAccountQueue(queue.flagged_accounts || [], 'flagged');
            renderAccountQueue(queue.suspended_accounts || [], 'suspended');
            renderReviewedCases(queue.reviewed_cases || [], 'tbody-reviewed-cases');
            renderReviewedCases(queue.false_positives || [], 'tbody-false-positives');
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="9" class="sw-text-vermilion">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    function renderAccountQueue(users, status) {
        const tbody = document.getElementById(status === 'flagged' ? 'tbody-flagged-accounts' : 'tbody-suspended-accounts');
        if (!tbody) return;
        const action = status === 'suspended' ? 'restore_account' : 'approve_user';
        const label = status === 'suspended' ? 'Restore' : 'Approve';
        tbody.innerHTML = users.map((user) => `
            <tr>
                <td><code>${escapeHtml(user.user_id)}</code></td>
                <td>${Number(user.current_risk_score || 0)}</td>
                <td>${escapeHtml(user.risk_classification || 'low')}</td>
                <td>${escapeHtml(user.account_status)}</td>
                <td>${canModerateUsers ? `<button class="sw-btn sw-btn-ghost" type="button" data-user-action="${action}" data-user-id="${escapeHtml(user.user_id)}">${label}</button>` : '<span class="sw-muted">Read only</span>'}</td>
            </tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No accounts in this queue.</td></tr>';
        tbody.onclick = async (event) => {
            const button = event.target.closest('[data-user-action]');
            if (!button) return;
            try {
                await apiFetch(`/api/v1/users/${encodeURIComponent(button.dataset.userId)}/response-action`, {
                    method: 'POST',
                    body: JSON.stringify({ action: button.dataset.userAction }),
                });
                await Promise.all([loadAlerts(), loadDashboardMetrics()]);
            } catch (err) {
                appendFeedItem(`[ACCOUNT ACTION ERROR] ${err.message}`, true);
            }
        };
    }

    function renderReviewedCases(cases, tbodyId) {
        const tbody = document.getElementById(tbodyId);
        if (!tbody) return;
        tbody.innerHTML = cases.map((item) => `
            <tr>
                <td><code>${escapeHtml(item.alert_id)}</code></td>
                <td>${escapeHtml(item.user_id || item.ip_address || '-')}</td>
                <td>${escapeHtml(item.review_outcome || item.status)}</td>
                <td>${escapeHtml(item.reviewed_by || '—')}</td>
                <td>${escapeHtml(item.reviewed_at || '—')}</td>
            </tr>
        `).join('') || '<tr><td colspan="5" class="sw-muted">No cases recorded.</td></tr>';
    }

    async function loadResponsePolicies() {
        const tbody = document.getElementById('tbody-response-policies');
        if (!tbody || !canConfigurePolicies) return;
        try {
            const { policies } = await apiFetch('/api/v1/response-policies');
            tbody.innerHTML = policies.map((policy) => `
                <tr>
                    <td><strong>${escapeHtml(policy.name)}</strong><br><code>${escapeHtml(policy.policy_id)}</code></td>
                    <td>${escapeHtml(policy.scope_category)}</td>
                    <td>${Number(policy.minimum_risk_score)}</td>
                    <td>${escapeHtml(policy.response_action)}${isRuleEnabled(policy.allow_auto_suspend) ? ' · auto-suspend authorized' : ''}</td>
                    <td>${isRuleEnabled(policy.is_enabled) ? 'Enabled' : 'Disabled'}</td>
                    <td><button class="sw-btn sw-btn-ghost btn-edit-response-policy" type="button" data-policy-id="${escapeHtml(policy.policy_id)}">Edit</button></td>
                </tr>
            `).join('') || '<tr><td colspan="6" class="sw-muted">No response policies configured.</td></tr>';
            tbody.querySelectorAll('.btn-edit-response-policy').forEach((button) => {
                button.addEventListener('click', () => {
                    const policy = policies.find((item) => item.policy_id === button.dataset.policyId);
                    if (policy) openResponsePolicy(policy);
                });
            });
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="6" class="sw-text-vermilion">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    async function loadApplications() {
        const tbody = document.getElementById('tbody-applications');
        if (!tbody || !canManageApps) return;
        try {
            const { applications } = await apiFetch('/api/v1/applications');
            tbody.innerHTML = applications.map((application) => {
                const statusAction = application.status === 'active' ? 'suspended' : 'active';
                const statusLabel = application.status === 'active' ? 'Suspend' : 'Activate';
                return `
                    <tr>
                        <td><strong>${escapeHtml(application.name)}</strong><br><code>${escapeHtml(application.app_id)}</code></td>
                        <td>${escapeHtml(application.status)}</td>
                        <td>${Number(application.rate_limit_rpm || 0)} rpm</td>
                        <td>${escapeHtml(formatTimestamp(application.created_at))}</td>
                        <td><div class="sw-review-actions">
                            ${application.status !== 'revoked' ? `<button class="sw-btn sw-btn-ghost" type="button" data-app-action="rotate" data-app-id="${escapeHtml(application.app_id)}">Rotate keys</button><button class="sw-btn sw-btn-ghost" type="button" data-app-action="${statusAction}" data-app-id="${escapeHtml(application.app_id)}">${statusLabel}</button><button class="sw-btn sw-btn-ghost" type="button" data-app-action="revoked" data-app-id="${escapeHtml(application.app_id)}">Revoke</button>` : '<span class="sw-muted">Revoked</span>'}
                        </div></td>
                    </tr>
                `;
            }).join('') || '<tr><td colspan="5" class="sw-muted">No monitored applications registered.</td></tr>';
            tbody.onclick = async (event) => {
                const button = event.target.closest('[data-app-action]');
                if (!button) return;
                const appId = button.dataset.appId;
                const action = button.dataset.appAction;
                if (action === 'revoked' && !window.confirm(`Revoke all credentials for ${appId}? This cannot be undone.`)) return;
                try {
                    if (action === 'rotate') {
                        const result = await apiFetch(`/api/v1/applications/${encodeURIComponent(appId)}/rotate-keys`, { method: 'POST' });
                        showApplicationCredentials(result.application);
                    } else {
                        await apiFetch(`/api/v1/applications/${encodeURIComponent(appId)}/status`, {
                            method: 'PATCH',
                            body: JSON.stringify({ status: action }),
                        });
                    }
                    await loadApplications();
                } catch (err) {
                    appendFeedItem(`[APPLICATION ERROR] ${err.message}`, true);
                }
            };
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="5" class="sw-text-vermilion">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    function showApplicationCredentials(application) {
        const dialog = document.getElementById('application-credentials-dialog');
        if (!dialog) return;
        document.getElementById('application-credentials-title').textContent = `Credentials · ${application.app_id}`;
        document.getElementById('application-credentials-output').textContent = JSON.stringify({
            app_id: application.app_id,
            api_key: application.api_key,
            hmac_secret: application.hmac_secret,
        }, null, 2);
        dialog.showModal();
    }

    document.getElementById('btn-add-application')?.addEventListener('click', () => document.getElementById('application-dialog')?.showModal());
    document.getElementById('btn-close-application')?.addEventListener('click', () => document.getElementById('application-dialog')?.close());
    document.getElementById('btn-cancel-application')?.addEventListener('click', () => document.getElementById('application-dialog')?.close());
    document.getElementById('btn-close-credentials')?.addEventListener('click', () => document.getElementById('application-credentials-dialog')?.close());
    document.getElementById('btn-copy-credentials')?.addEventListener('click', async (event) => {
        const text = document.getElementById('application-credentials-output')?.textContent || '';
        try {
            await navigator.clipboard.writeText(text);
            event.currentTarget.textContent = 'Copied';
        } catch (err) {
            event.currentTarget.textContent = 'Clipboard unavailable';
        }
    });
    document.getElementById('application-form')?.addEventListener('submit', async (event) => {
        event.preventDefault();
        const error = document.getElementById('application-form-error');
        const payload = {
            app_id: document.getElementById('application-id').value.trim(),
            name: document.getElementById('application-name').value.trim(),
            rate_limit_rpm: Number(document.getElementById('application-rate-limit').value),
            webhook_url: document.getElementById('application-webhook').value.trim(),
        };
        try {
            const result = await apiFetch('/api/v1/applications', { method: 'POST', body: JSON.stringify(payload) });
            document.getElementById('application-dialog').close();
            document.getElementById('application-form').reset();
            document.getElementById('application-rate-limit').value = '1200';
            showApplicationCredentials(result.application);
            await loadApplications();
        } catch (err) {
            error.textContent = err.message;
            error.classList.remove('hidden');
        }
    });

    function syncSuspensionPolicyControls() {
        const action = document.getElementById('response-policy-action');
        const allow = document.getElementById('response-policy-allow-suspend');
        if (!action || !allow) return;
        allow.disabled = action.value !== 'suspend';
        if (allow.disabled) allow.checked = false;
    }

    function openResponsePolicy(policy = null) {
        const dialog = document.getElementById('response-policy-dialog');
        if (!dialog) return;
        document.getElementById('response-policy-title').textContent = policy ? `Edit ${policy.policy_id}` : 'Create response policy';
        document.getElementById('response-policy-id').value = policy?.policy_id || '';
        document.getElementById('response-policy-name').value = policy?.name || '';
        document.getElementById('response-policy-description').value = policy?.description || '';
        document.getElementById('response-policy-threshold').value = policy?.minimum_risk_score ?? 75;
        document.getElementById('response-policy-scope').value = policy?.scope_category || '*';
        document.getElementById('response-policy-action').value = policy?.response_action || 'flag';
        document.getElementById('response-policy-allow-suspend').checked = isRuleEnabled(policy?.allow_auto_suspend);
        document.getElementById('response-policy-enabled').checked = isRuleEnabled(policy?.is_enabled);
        document.getElementById('response-policy-error').classList.add('hidden');
        syncSuspensionPolicyControls();
        dialog.showModal();
    }

    document.getElementById('btn-add-response-policy')?.addEventListener('click', () => openResponsePolicy());
    document.getElementById('btn-close-response-policy')?.addEventListener('click', () => document.getElementById('response-policy-dialog')?.close());
    document.getElementById('btn-cancel-response-policy')?.addEventListener('click', () => document.getElementById('response-policy-dialog')?.close());
    document.getElementById('response-policy-action')?.addEventListener('change', syncSuspensionPolicyControls);
    document.getElementById('response-policy-form')?.addEventListener('submit', async (event) => {
        event.preventDefault();
        const error = document.getElementById('response-policy-error');
        const policyId = document.getElementById('response-policy-id').value;
        const payload = {
            name: document.getElementById('response-policy-name').value.trim(),
            description: document.getElementById('response-policy-description').value.trim(),
            minimum_risk_score: Number(document.getElementById('response-policy-threshold').value),
            scope_category: document.getElementById('response-policy-scope').value,
            response_action: document.getElementById('response-policy-action').value,
            allow_auto_suspend: document.getElementById('response-policy-allow-suspend').checked,
            is_enabled: document.getElementById('response-policy-enabled').checked,
        };
        if (payload.response_action === 'suspend' && payload.is_enabled && !window.confirm('This enabled policy can automatically suspend accounts at the configured risk threshold. You can restore suspended accounts from the review queue. Continue?')) return;
        try {
            await apiFetch(policyId ? `/api/v1/response-policies/${encodeURIComponent(policyId)}` : '/api/v1/response-policies', {
                method: policyId ? 'PATCH' : 'POST',
                body: JSON.stringify(payload),
            });
            document.getElementById('response-policy-dialog').close();
            await Promise.all([loadResponsePolicies(), loadAlerts()]);
        } catch (err) {
            error.textContent = err.message;
            error.classList.remove('hidden');
        }
    });

    document.getElementById('btn-enable-critical-notifications')?.addEventListener('click', async () => {
        const button = document.getElementById('btn-enable-critical-notifications');
        if (!('Notification' in window)) {
            button.textContent = 'Notifications unavailable';
            return;
        }
        const permission = await Notification.requestPermission();
        button.textContent = permission === 'granted' ? 'Critical notifications enabled' : 'Notifications not enabled';
    });

    document.getElementById('filter-review-status')?.addEventListener('change', loadAlerts);
    document.getElementById('filter-alert-severity')?.addEventListener('change', loadAlerts);
    document.querySelectorAll('[data-review-preset]').forEach((button) => {
        button.addEventListener('click', () => {
            const preset = button.dataset.reviewPreset;
            if (preset === 'pending') {
                document.getElementById('filter-review-status').value = 'open';
            } else if (preset === 'critical') {
                document.getElementById('filter-alert-severity').value = 'critical';
            } else if (preset === 'flagged') {
                document.querySelector('#tbody-flagged-accounts')?.closest('details')?.setAttribute('open', '');
            } else if (preset === 'reviewed') {
                document.querySelector('#tbody-reviewed-cases')?.closest('details')?.setAttribute('open', '');
            } else if (preset === 'false-positives') {
                document.querySelector('#tbody-false-positives')?.closest('details')?.setAttribute('open', '');
            } else if (preset === 'suspended') {
                document.querySelector('#tbody-suspended-accounts')?.closest('details')?.setAttribute('open', '');
            }
            if (preset === 'pending' || preset === 'critical') loadAlerts();
        });
    });

    async function loadRules() {
        const tbody = document.getElementById('tbody-rules');
        if (!tbody) return;
        try {
            const { rules } = await apiFetch('/api/v1/rules');
            tbody.innerHTML = rules.map((r) => `
                <tr>
                    <td><code>${escapeHtml(r.rule_id)}</code></td>
                    <td><strong>${escapeHtml(r.name)}</strong><br><span class="sw-muted">${escapeHtml(r.description || '')}</span><br><code>${escapeHtml(r.condition_type)} · ${escapeHtml(r.event_type)} · threshold ${Number(r.threshold || 0)} / ${Number(r.time_window_seconds || 0)}s</code><br><code>${escapeHtml(JSON.stringify(r.conditions_config || {}))}</code></td>
                    <td><span class="sw-badge sw-sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
                    <td>+${Number(r.risk_score || 0)}</td>
                    <td>${isRuleEnabled(r.is_enabled) ? '<span class="sw-text-ice">Enabled</span>' : '<span class="sw-muted">Paused</span>'}</td>
                    <td><details class="sw-rule-history"><summary>${Number(r.trigger_count || 0)} trigger(s)</summary><ul>${(r.trigger_history || []).map((trigger) => `<li>${escapeHtml(trigger.created_at)} · ${escapeHtml(trigger.severity)} · score ${Number(trigger.risk_score || 0)}${trigger.event_id ? ` · ${escapeHtml(trigger.event_id)}` : ''}<br><code>${escapeHtml(JSON.stringify(trigger.evidence || {}))}</code></li>`).join('') || '<li>No triggers recorded.</li>'}</ul></details></td>
                    <td>
                        ${canWriteRules
                    ? `<button class="sw-btn sw-btn-ghost btn-edit-rule" data-id="${escapeHtml(r.rule_id)}">Edit</button> <button class="sw-btn sw-btn-ghost btn-toggle-rule" data-id="${escapeHtml(r.rule_id)}">${isRuleEnabled(r.is_enabled) ? 'Disable' : 'Enable'}</button>`
                    : '<span class="sw-muted">Read-only</span>'}
                    </td>
                </tr>
            `).join('') || '<tr><td colspan="7" class="sw-muted">No detection rules configured.</td></tr>';

            tbody.querySelectorAll('.btn-toggle-rule').forEach((btn) => {
                btn.addEventListener('click', async () => {
                    await apiFetch(`/api/v1/rules/${encodeURIComponent(btn.dataset.id)}/toggle`, { method: 'POST' });
                    await Promise.all([loadRules(), loadDashboardMetrics()]);
                });
            });
            tbody.querySelectorAll('.btn-edit-rule').forEach((btn) => {
                btn.addEventListener('click', () => {
                    const rule = rules.find((item) => item.rule_id === btn.dataset.id);
                    if (rule) openRuleEditor(rule);
                });
            });
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="sw-text-vermilion">${escapeHtml(err.message)}</td></tr>`;
        }
    }

    function isRuleEnabled(value) {
        return value === true || value === 1 || value === '1' || value === 't' || value === 'true';
    }

    function openRuleEditor(rule = null) {
        const dialog = document.getElementById('rule-dialog');
        if (!dialog) return;
        document.getElementById('rule-dialog-title').textContent = rule ? `Edit ${rule.rule_id}` : 'Add detection rule';
        document.getElementById('rule-id').value = rule?.rule_id || '';
        document.getElementById('rule-name').value = rule?.name || '';
        document.getElementById('rule-description').value = rule?.description || '';
        document.getElementById('rule-event-type').value = rule?.event_type || '*';
        document.getElementById('rule-condition-type').value = rule?.condition_type || 'event_count';
        document.getElementById('rule-threshold').value = rule?.threshold ?? 5;
        document.getElementById('rule-window').value = rule?.time_window_seconds ?? 300;
        document.getElementById('rule-severity').value = rule?.severity || 'medium';
        document.getElementById('rule-risk-score').value = rule?.risk_score ?? 20;
        document.getElementById('rule-action').value = rule?.recommended_action || 'flag_review';
        document.getElementById('rule-config').value = JSON.stringify(rule?.conditions_config || {}, null, 2);
        document.getElementById('rule-enabled').checked = rule ? isRuleEnabled(rule.is_enabled) : true;
        const error = document.getElementById('rule-form-error');
        error.classList.add('hidden');
        error.textContent = '';
        dialog.showModal();
    }

    document.getElementById('btn-add-rule')?.addEventListener('click', () => openRuleEditor());
    document.getElementById('btn-close-rule')?.addEventListener('click', () => document.getElementById('rule-dialog')?.close());
    document.getElementById('btn-cancel-rule')?.addEventListener('click', () => document.getElementById('rule-dialog')?.close());
    document.getElementById('rule-form')?.addEventListener('submit', async (event) => {
        event.preventDefault();
        const error = document.getElementById('rule-form-error');
        const ruleId = document.getElementById('rule-id').value;
        let conditionsConfig;
        try {
            conditionsConfig = JSON.parse(document.getElementById('rule-config').value || '{}');
            if (!conditionsConfig || Array.isArray(conditionsConfig) || typeof conditionsConfig !== 'object') {
                throw new Error('Condition settings must be a JSON object.');
            }
        } catch (err) {
            error.textContent = err.message;
            error.classList.remove('hidden');
            return;
        }
        const payload = {
            name: document.getElementById('rule-name').value.trim(),
            description: document.getElementById('rule-description').value.trim(),
            event_type: document.getElementById('rule-event-type').value.trim(),
            condition_type: document.getElementById('rule-condition-type').value,
            conditions_config: conditionsConfig,
            threshold: Number(document.getElementById('rule-threshold').value),
            time_window_seconds: Number(document.getElementById('rule-window').value),
            severity: document.getElementById('rule-severity').value,
            risk_score: Number(document.getElementById('rule-risk-score').value),
            recommended_action: document.getElementById('rule-action').value.trim() || 'flag_review',
            is_enabled: document.getElementById('rule-enabled').checked,
        };
        try {
            await apiFetch(ruleId ? `/api/v1/rules/${encodeURIComponent(ruleId)}` : '/api/v1/rules', {
                method: ruleId ? 'PATCH' : 'POST',
                body: JSON.stringify(payload),
            });
            document.getElementById('rule-dialog').close();
            await Promise.all([loadRules(), loadDashboardMetrics()]);
        } catch (err) {
            error.textContent = err.message;
            error.classList.remove('hidden');
        }
    });

    function refreshAll() {
        loadDashboardMetrics();
        loadEvents();
        loadAlerts();
        loadRules();
        loadResponsePolicies();
        loadApplications();
    }

    // Date & Filter Event Bindings
    document.querySelectorAll('.sw-range-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.sw-range-btn').forEach((b) => b.classList.remove('is-active'));
            btn.classList.add('is-active');
            state.range = btn.dataset.range || '24h';
            state.from = '';
            state.to = '';
            refreshAll();
        });
    });

    document.getElementById('btn-apply-dates')?.addEventListener('click', () => {
        const fromVal = document.getElementById('filter-date-from')?.value || '';
        const toVal = document.getElementById('filter-date-to')?.value || '';
        if (!fromVal) return;
        document.querySelectorAll('.sw-range-btn').forEach((b) => b.classList.remove('is-active'));
        state.range = 'custom';
        state.from = fromVal;
        state.to = toVal;
        refreshAll();
    });

    document.getElementById('filter-alert-severity')?.addEventListener('change', loadAlerts);
    document.getElementById('filter-event-type')?.addEventListener('change', loadEvents);
    document.getElementById('filter-event-search')?.addEventListener('input', loadEvents);
    document.getElementById('btn-refresh-events')?.addEventListener('click', loadEvents);
    document.getElementById('btn-refresh-alerts')?.addEventListener('click', loadAlerts);
    document.getElementById('btn-refresh-users')?.addEventListener('click', loadDashboardMetrics);
    document.getElementById('btn-open-user-investigation')?.addEventListener('click', () => {
        const userId = document.getElementById('investigation-user-id')?.value.trim();
        if (userId) openUserInvestigation(userId);
    });
    document.getElementById('investigation-user-id')?.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            event.preventDefault();
            document.getElementById('btn-open-user-investigation')?.click();
        }
    });

    document.getElementById('btn-simulate-rule')?.addEventListener('click', async () => {
        const out = document.getElementById('simulation-output');
        if (!out) return;
        out.classList.remove('hidden');
        out.textContent = 'Running rule simulation...';
        try {
            const data = await apiFetch('/api/v1/rules/simulate', {
                method: 'POST',
                body: JSON.stringify({
                    user_id: 'user_elena',
                    event_type: 'login.success',
                    ip_address: '198.51.100.44',
                }),
            });
            out.textContent = JSON.stringify(data.simulation, null, 2);
        } catch (err) {
            out.textContent = `Simulation error: ${err.message}`;
        }
    });

    // Scroll reveal & chapter index highlighting
    const revealEls = document.querySelectorAll('.reveal-on-scroll');
    const chapterLinks = document.querySelectorAll('[data-chapter]');
    if ('IntersectionObserver' in window) {
        const revealObserver = new IntersectionObserver((entries) => {
            entries.forEach((entry) => {
                if (entry.isIntersecting) {
                    entry.target.classList.add('is-visible');
                    const depth = entry.target.getAttribute('data-scene-depth');
                    if (depth) {
                        chapterLinks.forEach((el) => {
                            el.classList.toggle('is-active', el.getAttribute('data-chapter') === depth);
                        });
                    }
                }
            });
        }, { threshold: 0.14 });
        revealEls.forEach((el) => revealObserver.observe(el));
    } else {
        revealEls.forEach((el) => el.classList.add('is-visible'));
    }

    window.addEventListener('resize', () => {
        drawTimelineChart();
        drawRiskDonut();
    });

    // Initial live database load
    refreshAll();

    // Real-time Server-Sent Events (SSE)
    const sseLabel = document.getElementById('sw-sse-label');
    const sseDot = document.getElementById('sw-sse-dot');

    if (window.ShadowWatchStream) {
        const stream = new window.ShadowWatchStream('/api/v1/stream');
        stream
            .on('status', ({ connected, fallback, state: connectionState }) => {
                if (connected) {
                    if (sseFallbackTimer !== null) {
                        window.clearInterval(sseFallbackTimer);
                        sseFallbackTimer = null;
                    }
                    if (sseLabel) sseLabel.textContent = 'SSE: Live';
                    if (sseDot) sseDot.style.background = '#10b981';
                    return;
                }
                if (fallback) {
                    if (sseLabel) sseLabel.textContent = 'SSE: Fallback';
                    if (sseDot) sseDot.style.background = '#f59e0b';
                    if (sseFallbackTimer === null) {
                        sseFallbackTimer = window.setInterval(() => {
                            loadDashboardMetrics();
                            loadEvents();
                            loadAlerts();
                        }, 30000);
                    }
                    return;
                }
                if (sseLabel) sseLabel.textContent = connectionState === 'connecting' ? 'SSE: Connecting' : 'SSE: Reconnecting';
                if (sseDot) sseDot.style.background = '#f59e0b';
            })
            .on('snapshot', (snap) => {
                setText('hero-kpi-events', snap.total_events);
                setText('hero-kpi-alerts', snap.open_alerts);
                setText('hero-kpi-risk', snap.high_risk_users);
                if (state.range === 'all') {
                    setText('kpi-events', snap.total_events);
                    setText('kpi-alerts', snap.open_alerts);
                    setText('kpi-risk-users', snap.high_risk_users);
                    setText('kpi-suspicious-logins', snap.suspicious_logins);
                    setText('kpi-ato-alerts', snap.ato_alerts);
                    setText('kpi-bot-activity', snap.bot_activity);
                    setText('kpi-content-spam', snap.content_spam);
                    setText('kpi-rules', snap.active_rules);
                }
            })
            .on('security_event', (ev) => {
                const isNewRecord = rememberLiveId(state.liveEventIds, ev.event_id);
                const firstStreamDelivery = rememberLiveId(state.streamEventIds, ev.event_id);
                updateLiveEventCounters(ev, isNewRecord);
                upsertLiveEventRow(ev);
                if (firstStreamDelivery) {
                    appendFeedItem(`[EVENT] ${ev.event_type} · ${ev.user_id} · ${ev.ip_address}`);
                    window.ShadowWatch3D?.pulse('info');
                }
                scheduleRealtimeRefresh({ metrics: true });
            })
            .on('user_profile', (profile) => {
                upsertLiveUserProfile(profile);
                scheduleRealtimeRefresh({ metrics: true });
            })
            .on('threat_alert', (al) => {
                const isNewRecord = rememberLiveId(state.liveAlertIds, al.alert_id, 2000);
                const firstStreamDelivery = rememberLiveId(state.streamAlertIds, al.alert_id, 2000);
                updateLiveAlertCounters(al, isNewRecord);
                if (firstStreamDelivery) {
                    appendFeedItem(`[ALERT · ${String(al.severity).toUpperCase()}] ${al.rule_name} (score=${al.risk_score})`, true);
                }
                if (firstStreamDelivery && String(al.severity).toLowerCase() === 'critical') {
                    notifyCriticalAlert(al);
                }
                window.ShadowWatch3D?.pulse(al.severity);
                scheduleRealtimeRefresh({ metrics: true, alerts: true });
            });
        stream.connect();
    }
})();
