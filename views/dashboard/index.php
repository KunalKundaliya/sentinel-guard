<?php
use ShadowWatch\Core\View;

$role = (string)($user['role'] ?? 'viewer');
$username = (string)($user['username'] ?? 'operator');
$canReadUsers = in_array('users.read', $permissions ?? [], true);
$canModerateUsers = in_array('users.moderate', $permissions ?? [], true);
$canConfigurePolicies = in_array('system.configure', $permissions ?? [], true);
$canManageApps = in_array('apps.manage', $permissions ?? [], true);
$canWriteRules = in_array('rules.write', $permissions ?? [], true);
$canSimulate = in_array('rules.simulate', $permissions ?? [], true);
$canTriage = in_array('alerts.triage', $permissions ?? [], true);

$counters = $metrics['counters'] ?? [];
$sevCounts = $metrics['severity_breakdown'] ?? ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
?>
<div id="sw-app"
     class="sw-shell"
     data-csrf="<?= View::e($csrfToken ?? '') ?>"
     data-role="<?= View::e($role) ?>"
     data-can-triage="<?= $canTriage ? '1' : '0' ?>"
    data-can-read-users="<?= $canReadUsers ? '1' : '0' ?>"
    data-can-moderate-users="<?= $canModerateUsers ? '1' : '0' ?>"
    data-can-configure-policies="<?= $canConfigurePolicies ? '1' : '0' ?>"
    data-can-manage-apps="<?= $canManageApps ? '1' : '0' ?>"
     data-can-write-rules="<?= $canWriteRules ? '1' : '0' ?>">

    <!-- Floating Top Navigation Bar -->
    <header class="sw-topbar">
        <a href="#chapter-00" class="sw-brand" data-cursor="interactive">
            <span class="sw-emblem" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6">
                    <path d="M4 6h16M7 6v14M17 6v14M2 10h20M9 10v10M15 10v10"/>
                </svg>
            </span>
            <span class="sw-brand-stack">
                <span class="sw-brand-name">SHADOWWATCH</span>
                <span class="sw-brand-sub">COMMAND CENTER</span>
            </span>
        </a>

        <nav class="sw-nav" aria-label="Primary Chapters">
            <a class="sw-nav-link is-active" href="#chapter-00" data-chapter="1" data-cursor="interactive">01 · Watchtower</a>
            <a class="sw-nav-link" href="#chapter-02" data-chapter="2" data-cursor="interactive">02 · Signal</a>
            <a class="sw-nav-link" href="#chapter-03" data-chapter="3" data-cursor="interactive">03 · Hunt</a>
            <a class="sw-nav-link" href="#chapter-04" data-chapter="4" data-cursor="interactive">04 · Investigation</a>
            <a class="sw-nav-link" href="#chapter-05" data-chapter="5" data-cursor="interactive">05 · Response</a>
        </nav>

        <div class="sw-operator">
            <button type="button" id="btn-motion-toggle" class="sw-pill-btn" data-cursor="interactive" title="Toggle Reduced Motion">
                Motion: <span id="motion-state">Auto</span>
            </button>
            <button type="button" id="btn-sound-toggle" class="sw-pill-btn" data-cursor="interactive" aria-pressed="false" title="Enable subtle critical-threat sounds">
                Sound: <span id="sound-state">Off</span>
            </button>
            <div class="sw-sse-pill">
                <span class="sw-pulse-dot" id="sw-sse-dot"></span>
                <span id="sw-sse-label">SSE: Syncing</span>
            </div>
            <span class="sw-badge sw-badge-role"><?= View::e(strtoupper($role)) ?></span>
            <span class="sw-username"><?= View::e($username) ?></span>
            <form method="POST" action="/logout" class="sw-inline-form">
                <input type="hidden" name="_csrf" value="<?= View::e($csrfToken ?? '') ?>">
                <button type="submit" class="sw-btn sw-btn-ghost" data-cursor="interactive">Exit</button>
            </form>
        </div>
    </header>

    <!-- Chapter 00: Atmospheric Hero -->
    <section id="chapter-00" class="sw-chapter sw-hero-chapter" data-scene-depth="1">
        <div class="sw-hero-overlay">
            <div class="sw-hero-top">
                <div class="sw-hero-copy reveal-on-scroll is-visible">
                    <div class="sw-kicker">
                        <span class="sw-vermilion-dot"></span>
                        <span>CHAPTER 01 — THE WATCHTOWER</span>
                    </div>
                    <h1 class="sw-editorial-title">
                        THE<br>
                        WATCHTOWER
                    </h1>
                    <p class="sw-hero-desc">
                        A live security overview grounded in PostgreSQL events, explainable risk scores,
                        and transaction-aware event streaming.
                    </p>
                </div>

                <div class="sw-vertical-kanji" aria-hidden="true">影の監視</div>
            </div>

            <div class="sw-monument-stage" aria-hidden="true">
                <div class="sw-monument-wordmark">SHADOW</div>
            </div>

            <div class="sw-hero-footer">
                <div class="sw-scroll-prompt">
                        <span class="sw-scroll-label">ENTER THE SECURITY ENVIRONMENT</span>
                    <span class="sw-scroll-line"></span>
                    <nav class="sw-chapter-indices" aria-label="Chapter Scrubber">
                        <a href="#chapter-00" class="sw-idx is-active" data-chapter="1" data-cursor="interactive">01</a>
                        <a href="#chapter-02" class="sw-idx" data-chapter="2" data-cursor="interactive">02</a>
                        <a href="#chapter-03" class="sw-idx" data-chapter="3" data-cursor="interactive">03</a>
                        <a href="#chapter-04" class="sw-idx" data-chapter="4" data-cursor="interactive">04</a>
                        <a href="#chapter-05" class="sw-idx" data-chapter="5" data-cursor="interactive">05</a>
                    </nav>
                </div>

                <aside class="sw-glass-panel sw-hero-mini-card" data-cursor="interactive">
                    <div class="sw-mini-head">
                        <span class="sw-vermilion-dot"></span>
                        <span>LIVE POSTURE</span>
                    </div>
                    <div class="sw-mini-metrics">
                        <div>
                            <span class="sw-mini-label">EVENTS</span>
                            <strong id="hero-kpi-events"><?= (int)($snapshot['total_events'] ?? 0) ?></strong>
                        </div>
                        <div>
                            <span class="sw-mini-label">THREATS</span>
                            <strong class="sw-text-vermilion" id="hero-kpi-alerts"><?= (int)($snapshot['open_alerts'] ?? 0) ?></strong>
                        </div>
                        <div>
                            <span class="sw-mini-label">AT RISK</span>
                            <strong id="hero-kpi-risk"><?= (int)($snapshot['high_risk_users'] ?? 0) ?></strong>
                        </div>
                    </div>
                    <a href="#chapter-01-overview" class="sw-mini-cta">Open system overview →</a>
                </aside>
            </div>
        </div>
    </section>

    <!-- Main Scrollable Command Center -->
    <main class="sw-chapters-flow">

        <!-- 1. Security Overview + Date Filters + 2,3,4,5,6,7,8 Real-time Counters + 10. Risk Distribution Charts -->
        <section id="chapter-01-overview" class="sw-chapter sw-section reveal-on-scroll" data-scene-depth="1">
            <div class="sw-section-header">
                <div>
                    <div class="sw-kicker"><span class="sw-vermilion-dot"></span><span>01 — WATCHTOWER · SYSTEM POSTURE</span></div>
                    <h2 class="sw-section-title">Security overview &amp; system health</h2>
                </div>

                <!-- Date Filters Toolbar -->
                <div class="sw-filter-bar sw-glass-panel">
                    <div class="sw-range-pills" role="group" aria-label="Time Window Filter">
                        <button type="button" class="sw-range-btn" data-range="1h" data-cursor="interactive">1H</button>
                        <button type="button" class="sw-range-btn is-active" data-range="24h" data-cursor="interactive">24H</button>
                        <button type="button" class="sw-range-btn" data-range="7d" data-cursor="interactive">7D</button>
                        <button type="button" class="sw-range-btn" data-range="30d" data-cursor="interactive">30D</button>
                        <button type="button" class="sw-range-btn" data-range="all" data-cursor="interactive">ALL</button>
                    </div>
                    <div class="sw-date-custom">
                        <input type="date" id="filter-date-from" class="sw-input sw-input-sm" aria-label="Start Date">
                        <span class="sw-muted">→</span>
                        <input type="date" id="filter-date-to" class="sw-input sw-input-sm" aria-label="End Date">
                        <button type="button" id="btn-apply-dates" class="sw-btn sw-btn-vermilion" data-cursor="interactive">Apply</button>
                    </div>
                </div>
            </div>

            <!-- Real-Time KPI Counters Grid (Sections 2-8) -->
            <div class="sw-kpi-grid">
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">02 · Total Events Received</span>
                    <strong class="sw-kpi-val" id="kpi-events"><?= (int)($counters['total_events'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Window: <span id="active-window-label">24H</span></span>
                </article>
                <article class="sw-glass-panel sw-kpi sw-kpi-danger">
                    <span class="sw-kpi-label">03 · Active Threats</span>
                    <strong class="sw-kpi-val sw-text-vermilion" id="kpi-alerts"><?= (int)($counters['active_threats'] ?? 0) ?></strong>
                    <div class="sw-sev-strip">
                        <span class="sw-sev-pill sw-sev-critical">CRIT <b id="sev-crit"><?= (int)$sevCounts['critical'] ?></b></span>
                        <span class="sw-sev-pill sw-sev-high">HIGH <b id="sev-high"><?= (int)$sevCounts['high'] ?></b></span>
                        <span class="sw-sev-pill sw-sev-medium">MED <b id="sev-med"><?= (int)$sevCounts['medium'] ?></b></span>
                    </div>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">04 · High-Risk Users</span>
                    <strong class="sw-kpi-val sw-text-amber" id="kpi-risk-users"><?= (int)($counters['high_risk_users'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Score ≥ 50 / 100</span>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">05 · Suspicious Logins</span>
                    <strong class="sw-kpi-val" id="kpi-suspicious-logins"><?= (int)($counters['suspicious_logins'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Failed auth &amp; anomalies</span>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">06 · Account Takeover Alerts</span>
                    <strong class="sw-kpi-val sw-text-vermilion" id="kpi-ato-alerts"><?= (int)($counters['ato_alerts'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Credential / session hijack</span>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">07 · Bot Activity</span>
                    <strong class="sw-kpi-val sw-text-ice" id="kpi-bot-activity"><?= (int)($counters['bot_activity'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Automated &amp; burst agents</span>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">08 · Content Spam Detection</span>
                    <strong class="sw-kpi-val sw-text-amber" id="kpi-content-spam"><?= (int)($counters['content_spam'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">Hyperlink &amp; posting floods</span>
                </article>
                <article class="sw-glass-panel sw-kpi">
                    <span class="sw-kpi-label">Active Detection Rules</span>
                    <strong class="sw-kpi-val sw-text-ice" id="kpi-rules"><?= (int)($counters['active_rules'] ?? 0) ?></strong>
                    <span class="sw-kpi-sub">PostgreSQL evaluators</span>
                </article>
            </div>

            <!-- 10. Interactive Graphs & Live SSE Feed -->
            <div class="sw-grid-charts">
                <article class="sw-glass-panel sw-chart-card">
                    <div class="sw-card-head">
                        <h3>Event &amp; Threat Timeline</h3>
                        <span class="sw-mono-tag">HOVER FOR BUCKET DETAILS</span>
                    </div>
                    <div class="sw-chart-wrap">
                        <canvas id="sw-timeline-chart"></canvas>
                        <div id="sw-timeline-tooltip" class="sw-chart-tooltip hidden"></div>
                    </div>
                </article>

                <article class="sw-glass-panel sw-chart-card">
                    <div class="sw-card-head">
                        <h3>10 · Risk Distribution</h3>
                        <span class="sw-mono-tag">IDENTITY SPECTRUM</span>
                    </div>
                    <div class="sw-donut-layout">
                        <div class="sw-donut-wrap">
                            <canvas id="sw-risk-donut"></canvas>
                            <div id="sw-donut-tooltip" class="sw-chart-tooltip hidden"></div>
                        </div>
                        <ul class="sw-legend-list" id="sw-risk-legend">
                            <li><span class="sw-dot sw-dot-low"></span>Low (0–24): <strong id="dist-low">0</strong></li>
                            <li><span class="sw-dot sw-dot-mod"></span>Moderate (25–49): <strong id="dist-moderate">0</strong></li>
                            <li><span class="sw-dot sw-dot-high"></span>High (50–74): <strong id="dist-high">0</strong></li>
                            <li><span class="sw-dot sw-dot-crit"></span>Critical (75–100): <strong id="dist-critical">0</strong></li>
                        </ul>
                    </div>
                </article>

                <article class="sw-glass-panel sw-chart-card">
                    <div class="sw-card-head">
                        <h3>Live SSE Threat Stream</h3>
                        <span class="sw-mono-tag">REAL-TIME PULSE</span>
                    </div>
                    <ul id="sw-live-feed" class="sw-feed-list">
                        <li class="sw-feed-empty">Listening for real-time events on <code>/api/v1/stream</code>...</li>
                    </ul>
                </article>
            </div>
        </section>

        <!-- Chapter 02: Specialized Threat Vector Panels (Sections 5, 6, 7, 8 + Active Threats Triage) -->
        <section id="chapter-05" class="sw-chapter sw-section reveal-on-scroll" data-scene-depth="5">
            <div class="sw-section-header">
                <div>
                    <div class="sw-kicker"><span class="sw-vermilion-dot"></span><span>05 — THE RESPONSE</span></div>
                    <h2 class="sw-section-title">Threat review &amp; response</h2>
                </div>
                <div class="sw-actions-row">
                    <select id="filter-review-status" class="sw-input sw-input-sm" aria-label="Filter review status">
                        <option value="all">All Case States</option>
                        <option value="open">Pending</option>
                        <option value="acknowledged">Reviewed</option>
                        <option value="resolved">Approved / Resolved</option>
                        <option value="dismissed">False Positive</option>
                    </select>
                    <select id="filter-alert-severity" class="sw-input sw-input-sm" aria-label="Filter Alerts by Severity">
                        <option value="all">All Severities</option>
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                    </select>
                    <?php if ($canConfigurePolicies): ?>
                        <button class="sw-btn sw-btn-ghost" id="btn-enable-critical-notifications" type="button">Enable critical notifications</button>
                    <?php endif; ?>
                    <button class="sw-btn sw-btn-ghost" id="btn-refresh-alerts" data-cursor="interactive">Refresh Threats</button>
                </div>
            </div>

            <div class="sw-review-summary" aria-label="Review queue summary">
                <button class="sw-review-stat" type="button" data-review-preset="pending"><span>Pending investigations</span><strong id="review-count-pending">0</strong></button>
                <button class="sw-review-stat" type="button" data-review-preset="critical"><span>Critical threats</span><strong id="review-count-critical">0</strong></button>
                <button class="sw-review-stat" type="button" data-review-preset="flagged"><span>Flagged accounts</span><strong id="review-count-flagged">0</strong></button>
                <button class="sw-review-stat" type="button" data-review-preset="reviewed"><span>Reviewed cases</span><strong id="review-count-reviewed">0</strong></button>
                <button class="sw-review-stat" type="button" data-review-preset="false-positives"><span>False positives</span><strong id="review-count-false-positives">0</strong></button>
                <button class="sw-review-stat" type="button" data-review-preset="suspended"><span>Suspended accounts</span><strong id="review-count-suspended">0</strong></button>
            </div>
            <p id="critical-alert-notice" class="sw-critical-notice hidden" role="alert" aria-live="assertive"></p>

            <article class="sw-glass-panel">
                <div class="sw-card-head">
                    <h3>Case investigations</h3>
                    <span class="sw-mono-tag">AUDITED REVIEW ACTIONS</span>
                </div>
                <div class="sw-table-wrap">
                    <table class="sw-table">
                        <thead>
                            <tr>
                                <th>Alert ID</th>
                                <th>Category</th>
                                <th>Signal / Rule</th>
                                <th>Severity</th>
                                <th>Identity / IP</th>
                                <th>Score</th>
                                <th>Case</th>
                                <th>Investigation Notes</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-alerts"></tbody>
                    </table>
                </div>
            </article>

            <div class="sw-review-ledger-grid">
                <details class="sw-review-ledger">
                    <summary>Flagged accounts <span id="flagged-account-count">0</span></summary>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>User</th><th>Risk</th><th>Level</th><th>Status</th><th></th></tr></thead><tbody id="tbody-flagged-accounts"></tbody></table></div>
                </details>
                <details class="sw-review-ledger">
                    <summary>Suspended accounts <span id="suspended-account-count">0</span></summary>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>User</th><th>Risk</th><th>Level</th><th>Status</th><th></th></tr></thead><tbody id="tbody-suspended-accounts"></tbody></table></div>
                </details>
                <details class="sw-review-ledger">
                    <summary>Reviewed cases <span id="reviewed-case-count">0</span></summary>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Alert</th><th>Identity</th><th>Outcome</th><th>Reviewer</th><th>Reviewed</th></tr></thead><tbody id="tbody-reviewed-cases"></tbody></table></div>
                </details>
                <details class="sw-review-ledger">
                    <summary>False positives <span id="false-positive-case-count">0</span></summary>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Alert</th><th>Identity</th><th>Rule</th><th>Reviewer</th><th>Reviewed</th></tr></thead><tbody id="tbody-false-positives"></tbody></table></div>
                </details>
            </div>

            <?php if ($canConfigurePolicies): ?>
                <article class="sw-glass-panel sw-response-policy-panel">
                    <div class="sw-card-head">
                        <h3>Automated response policies</h3>
                        <button class="sw-btn sw-btn-ghost" id="btn-add-response-policy" type="button">Add policy</button>
                    </div>
                    <p class="sw-muted">Policies are disabled until explicitly enabled. Suspension additionally requires the auto-suspension approval checkbox and can be reversed from the suspended-account queue.</p>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Policy</th><th>Scope</th><th>Minimum risk</th><th>Response</th><th>Enabled</th><th></th></tr></thead><tbody id="tbody-response-policies"></tbody></table></div>
                </article>
                <dialog class="sw-rule-dialog" id="response-policy-dialog" aria-labelledby="response-policy-title">
                    <form id="response-policy-form" class="sw-form">
                        <div class="sw-card-head">
                            <h3 id="response-policy-title">Create response policy</h3>
                            <button class="sw-btn sw-btn-ghost" id="btn-close-response-policy" type="button">Close</button>
                        </div>
                        <input type="hidden" id="response-policy-id">
                        <label class="sw-label">Policy name<input class="sw-input" id="response-policy-name" maxlength="128" required></label>
                        <label class="sw-label">Description<textarea class="sw-input" id="response-policy-description" maxlength="2000" rows="2"></textarea></label>
                        <div class="sw-rule-form-grid">
                            <label class="sw-label">Risk threshold (1–100)<input class="sw-input" id="response-policy-threshold" type="number" min="1" max="100" required></label>
                            <label class="sw-label">Detection category
                                <select class="sw-input" id="response-policy-scope">
                                    <option value="*">Any category</option><option value="account_takeover">Account takeover</option><option value="credential_stuffing">Credential stuffing</option><option value="bot_activity">Bot activity</option><option value="content_spam">Content spam</option><option value="fraud_signals">Fraud signals</option><option value="security_anomaly">Security anomaly</option>
                                </select>
                            </label>
                            <label class="sw-label">Response
                                <select class="sw-input" id="response-policy-action"><option value="flag">Flag account</option><option value="suspend">Suspend account</option></select>
                            </label>
                        </div>
                        <label class="sw-rule-enabled"><input id="response-policy-allow-suspend" type="checkbox"> I explicitly authorize automatic suspension when this policy matches</label>
                        <label class="sw-rule-enabled"><input id="response-policy-enabled" type="checkbox"> Enable policy</label>
                        <p id="response-policy-error" class="sw-alert-error hidden" role="alert"></p>
                        <div class="sw-actions-row"><button class="sw-btn sw-btn-vermilion" type="submit">Save policy</button><button class="sw-btn sw-btn-ghost" id="btn-cancel-response-policy" type="button">Cancel</button></div>
                    </form>
                </dialog>
            <?php endif; ?>

            <?php if ($canManageApps): ?>
                <article class="sw-glass-panel sw-response-policy-panel" id="application-management">
                    <div class="sw-card-head">
                        <h3>Applications &amp; API credentials</h3>
                        <button class="sw-btn sw-btn-ghost" id="btn-add-application" type="button">Register application</button>
                    </div>
                    <p class="sw-muted">API keys and HMAC secrets are never shown in this list. Creation and rotation display each credential once.</p>
                    <div class="sw-table-wrap"><table class="sw-table"><thead><tr><th>Application</th><th>Status</th><th>Rate limit</th><th>Created</th><th>Actions</th></tr></thead><tbody id="tbody-applications"></tbody></table></div>
                </article>
                <dialog class="sw-rule-dialog" id="application-dialog" aria-labelledby="application-dialog-title">
                    <form id="application-form" class="sw-form">
                        <div class="sw-card-head"><h3 id="application-dialog-title">Register application</h3><button class="sw-btn sw-btn-ghost" id="btn-close-application" type="button">Close</button></div>
                        <label class="sw-label">Application ID<input class="sw-input" id="application-id" maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9_-]{2,63}" required></label>
                        <label class="sw-label">Name<input class="sw-input" id="application-name" maxlength="128" required></label>
                        <label class="sw-label">Rate limit per minute<input class="sw-input" id="application-rate-limit" type="number" min="1" max="100000" value="1200" required></label>
                        <label class="sw-label">Webhook URL (optional)<input class="sw-input" id="application-webhook" type="url" maxlength="2048"></label>
                        <p id="application-form-error" class="sw-alert-error hidden" role="alert"></p>
                        <div class="sw-actions-row"><button class="sw-btn sw-btn-vermilion" type="submit">Create credentials</button><button class="sw-btn sw-btn-ghost" id="btn-cancel-application" type="button">Cancel</button></div>
                    </form>
                </dialog>
                <dialog class="sw-rule-dialog" id="application-credentials-dialog" aria-labelledby="application-credentials-title">
                    <div class="sw-form">
                        <div class="sw-card-head"><h3 id="application-credentials-title">Application credentials</h3><button class="sw-btn sw-btn-ghost" id="btn-close-credentials" type="button">Close</button></div>
                        <p class="sw-alert-error">Copy these credentials now. The secret will not be available again after closing this dialog.</p>
                        <pre class="sw-code-box" id="application-credentials-output"></pre>
                        <button class="sw-btn sw-btn-ghost" id="btn-copy-credentials" type="button">Copy credentials</button>
                    </div>
                </dialog>
            <?php endif; ?>

            <!-- 2x2 Specialized Threat Vector Panels -->
            <div class="sw-grid-2">
                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>05 · Suspicious Login Attempts</h3>
                        <span class="sw-mono-tag">AUTH FAILURES</span>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>Identity</th>
                                    <th>Source IP</th>
                                    <th>Geo</th>
                                    <th>Risk Δ</th>
                                    <th>Time</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-suspicious-logins"></tbody>
                        </table>
                    </div>
                </article>

                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>06 · Account Takeover Alerts</h3>
                        <span class="sw-mono-tag">ATO SIGNALS</span>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>Rule</th>
                                    <th>Severity</th>
                                    <th>Identity</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-ato-alerts"></tbody>
                        </table>
                    </div>
                </article>

                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>07 · Bot Activity Detection</h3>
                        <span class="sw-mono-tag">VELOCITY &amp; AGENTS</span>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>Rule</th>
                                    <th>Severity</th>
                                    <th>Identity / IP</th>
                                    <th>Risk</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-bot-alerts"></tbody>
                        </table>
                    </div>
                </article>

                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>08 · Content Spam Detection</h3>
                        <span class="sw-mono-tag">ABUSE &amp; LINKS</span>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>Rule</th>
                                    <th>Severity</th>
                                    <th>Identity</th>
                                    <th>Risk</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-spam-alerts"></tbody>
                        </table>
                    </div>
                </article>
            </div>
        </section>

        <!-- Chapter 03: 09. Recent Security Events Table with Filters -->
        <section id="chapter-02" class="sw-chapter sw-section reveal-on-scroll" data-scene-depth="2">
            <div class="sw-section-header">
                <div>
                    <div class="sw-kicker"><span class="sw-vermilion-dot"></span><span>02 — THE SIGNAL</span></div>
                    <h2 class="sw-section-title">Incoming events &amp; live activity</h2>
                </div>
                <div class="sw-actions-row">
                    <input type="text" id="filter-event-search" class="sw-input sw-input-sm" placeholder="Search user, IP, event ID..." aria-label="Search events">
                    <select id="filter-event-type" class="sw-input sw-input-sm" aria-label="Filter by Event Type">
                        <option value="all">All Event Types</option>
                        <option value="login.failed">login.failed</option>
                        <option value="login.success">login.success</option>
                        <option value="comment.submit">comment.submit</option>
                        <option value="page.scrape">page.scrape</option>
                        <option value="payment.failed">payment.failed</option>
                    </select>
                    <button class="sw-btn sw-btn-ghost" id="btn-refresh-events" data-cursor="interactive">Refresh</button>
                </div>
            </div>

            <article class="sw-glass-panel">
                <div class="sw-table-wrap">
                    <table class="sw-table">
                        <thead>
                            <tr>
                                <th>Event ID</th>
                                <th>Type</th>
                                <th>Identity</th>
                                <th>IP / Geo</th>
                                <th>User-Agent</th>
                                <th>Severity / Risk Δ</th>
                                <th>Timestamp (UTC)</th>
                            </tr>
                        </thead>
                        <tbody id="tbody-events"></tbody>
                    </table>
                </div>
            </article>
        </section>

        <!-- Chapter 04: 04. High-Risk Users & Rules Engine -->
        <section id="chapter-03" class="sw-chapter sw-section reveal-on-scroll" data-scene-depth="3">
            <div class="sw-section-header">
                <div>
                    <div class="sw-kicker"><span class="sw-vermilion-dot"></span><span>03 — THE HUNT</span></div>
                    <h2 class="sw-section-title">Threat detection &amp; risk scoring</h2>
                </div>
                <div class="sw-actions-row">
                    <?php if ($canSimulate): ?>
                        <button class="sw-btn sw-btn-vermilion" id="btn-simulate-rule" data-cursor="interactive">Run Rule Simulation</button>
                    <?php endif; ?>
                    <button class="sw-btn sw-btn-ghost" id="btn-refresh-users" data-cursor="interactive">Refresh Profiles</button>
                </div>
            </div>

            <pre id="simulation-output" class="sw-glass-panel sw-code-box hidden"></pre>

            <div class="sw-grid-2">
                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>04 · High-Risk Users Watchlist</h3>
                        <span class="sw-mono-tag">SCORE 0–100 EXPLAINABILITY</span>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>User ID</th>
                                    <th>Risk Score</th>
                                    <th>Level</th>
                                    <th>Account Status</th>
                                    <th>Failed Logins</th>
                                    <th>Explanation</th>
                                    <th>Profile</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-users"></tbody>
                        </table>
                    </div>
                </article>

                <article class="sw-glass-panel">
                    <div class="sw-card-head">
                        <h3>Configurable Detection Rules</h3>
                        <div class="sw-actions-row">
                            <span class="sw-muted">Heuristic signals, not proof of malicious activity.</span>
                            <span class="sw-mono-tag"><?= $canWriteRules ? 'ADMIN WRITE' : 'READ ACCESS' ?></span>
                            <?php if ($canWriteRules): ?>
                                <button class="sw-btn sw-btn-ghost" id="btn-add-rule" type="button">Add rule</button>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div class="sw-table-wrap">
                        <table class="sw-table">
                            <thead>
                                <tr>
                                    <th>Rule ID</th>
                                    <th>Rule / Condition</th>
                                    <th>Severity</th>
                                    <th>Contribution</th>
                                    <th>State</th>
                                    <th>Trigger History</th>
                                    <th>Manage</th>
                                </tr>
                            </thead>
                            <tbody id="tbody-rules"></tbody>
                        </table>
                    </div>
                </article>
            </div>

            <?php if ($canWriteRules): ?>
                <dialog class="sw-rule-dialog" id="rule-dialog">
                    <form id="rule-form" class="sw-form">
                        <div class="sw-card-head">
                            <h3 id="rule-dialog-title">Add detection rule</h3>
                            <button class="sw-btn sw-btn-ghost" type="button" id="btn-close-rule" aria-label="Close rule editor">Close</button>
                        </div>
                        <input type="hidden" id="rule-id">
                        <label class="sw-label">Rule name
                            <input class="sw-input" id="rule-name" maxlength="128" required>
                        </label>
                        <label class="sw-label">Description
                            <textarea class="sw-input" id="rule-description" maxlength="2000" rows="2"></textarea>
                        </label>
                        <div class="sw-rule-form-grid">
                            <label class="sw-label">Event type
                                <input class="sw-input" id="rule-event-type" maxlength="64" placeholder="login.success or *" required>
                            </label>
                            <label class="sw-label">Condition
                                <select class="sw-input" id="rule-condition-type" required>
                                    <option value="failed_login_count">Failed login count</option>
                                    <option value="failed_then_success">Failures then success</option>
                                    <option value="unique_user_count">Accounts per IP</option>
                                    <option value="unique_device_count">Known device comparison</option>
                                    <option value="location_change">Login location change</option>
                                    <option value="device_change">Device change</option>
                                    <option value="session_velocity">Distinct session velocity</option>
                                    <option value="frequency">Request frequency</option>
                                    <option value="repetitive_behavior">Repeated behavior pattern</option>
                                    <option value="event_count">Event count</option>
                                    <option value="ip_reputation">Automation user-agent hint</option>
                                    <option value="custom_metadata">Metadata threshold</option>
                                    <option value="duplicate_content">Repeated content</option>
                                    <option value="event_sequence">Prior event sequence</option>
                                </select>
                            </label>
                            <label class="sw-label">Threshold
                                <input class="sw-input" id="rule-threshold" type="number" min="1" max="10000" required>
                            </label>
                            <label class="sw-label">Window (seconds)
                                <input class="sw-input" id="rule-window" type="number" min="1" max="604800" required>
                            </label>
                            <label class="sw-label">Severity
                                <select class="sw-input" id="rule-severity">
                                    <option>low</option><option>medium</option><option>high</option><option>critical</option>
                                </select>
                            </label>
                            <label class="sw-label">Risk contribution (0-100)
                                <input class="sw-input" id="rule-risk-score" type="number" min="0" max="100" required>
                            </label>
                            <label class="sw-label">Recommended action
                                <input class="sw-input" id="rule-action" maxlength="64">
                            </label>
                            <label class="sw-label sw-rule-config">Condition settings (JSON)
                                <textarea class="sw-input" id="rule-config" rows="3" spellcheck="false">{}</textarea>
                            </label>
                        </div>
                        <label class="sw-rule-enabled"><input id="rule-enabled" type="checkbox"> Rule enabled</label>
                        <p id="rule-form-error" class="sw-alert-error hidden" role="alert"></p>
                        <div class="sw-actions-row">
                            <button class="sw-btn sw-btn-vermilion" type="submit">Save rule</button>
                            <button class="sw-btn sw-btn-ghost" type="button" id="btn-cancel-rule">Cancel</button>
                        </div>
                    </form>
                </dialog>
            <?php endif; ?>
        </section>

        <section id="chapter-04" class="sw-chapter sw-section reveal-on-scroll" data-scene-depth="4">
            <div class="sw-section-header">
                <div>
                    <div class="sw-kicker"><span class="sw-vermilion-dot"></span><span>04 — THE INVESTIGATION</span></div>
                    <h2 class="sw-section-title">User activity &amp; threat analysis</h2>
                </div>
            </div>
            <?php if ($canReadUsers): ?>
                <article class="sw-investigation-launcher">
                    <label class="sw-label" for="investigation-user-id">User ID</label>
                    <div class="sw-actions-row">
                        <input class="sw-input" id="investigation-user-id" maxlength="128" placeholder="Enter a monitored user ID" required>
                        <button class="sw-btn sw-btn-vermilion" id="btn-open-user-investigation" type="button">Open investigation</button>
                    </div>
                    <p class="sw-muted">The profile includes full event, login, IP, device, risk-score and triggered-rule history.</p>
                </article>
            <?php else: ?>
                <p class="sw-muted">Your role does not have permission to investigate user profiles.</p>
            <?php endif; ?>
        </section>

        <?php if ($canReadUsers): ?>
            <dialog class="sw-investigation-dialog" id="user-investigation-dialog" aria-labelledby="user-investigation-title">
                <div class="sw-investigation-shell">
                    <div class="sw-card-head">
                        <div>
                            <span class="sw-kicker">USER INVESTIGATION</span>
                            <h2 class="sw-section-title" id="user-investigation-title">User profile</h2>
                        </div>
                        <button class="sw-btn sw-btn-ghost" type="button" id="btn-close-investigation" aria-label="Close user investigation">Close</button>
                    </div>
                    <div id="user-investigation-body"><p class="sw-muted">Select a user to load activity.</p></div>
                </div>
            </dialog>

            <dialog class="sw-investigation-dialog sw-event-inspection-dialog" id="event-inspection-dialog" aria-labelledby="event-inspection-title">
                <div class="sw-investigation-shell">
                    <div class="sw-card-head">
                        <div>
                            <span class="sw-kicker">EVENT DETAIL</span>
                            <h2 class="sw-section-title" id="event-inspection-title">Event investigation</h2>
                        </div>
                        <button class="sw-btn sw-btn-ghost" type="button" id="btn-close-event-inspection" aria-label="Close event investigation">Close</button>
                    </div>
                    <div id="event-inspection-summary"></div>
                    <h3>Event payload and detection evidence</h3>
                    <pre class="sw-code-box" id="event-inspection-payload"></pre>
                    <h3>Related activity</h3>
                    <ul id="event-related-activity" class="sw-investigation-related"></ul>
                </div>
            </dialog>
        <?php endif; ?>
    </main>
</div>
