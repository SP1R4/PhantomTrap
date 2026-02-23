/* Honeypot Dashboard - Single Page App */
(function () {
    'use strict';

    // --- State ---
    let ws = null;
    let wsReconnectDelay = 1000;
    const MAX_FEED_ITEMS = 50;

    // --- Tab Navigation ---
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
            tab.classList.add('active');
            const panelId = 'tab-' + tab.dataset.tab;
            document.getElementById(panelId).classList.add('active');

            // Load data for the tab
            switch (tab.dataset.tab) {
                case 'overview': loadStats(); break;
                case 'sessions': loadSessions(); break;
                case 'attackers': loadAttackers(); break;
                case 'campaigns': loadCampaigns(); break;
                case 'alerts': loadAlerts(); break;
            }
        });
    });

    // --- API Helpers ---
    async function api(path) {
        const resp = await fetch(path);
        if (!resp.ok) throw new Error(`API error: ${resp.status}`);
        return resp.json();
    }

    function formatTime(iso) {
        if (!iso) return '-';
        const d = new Date(iso);
        return d.toLocaleString();
    }

    function shortTime(iso) {
        if (!iso) return '-';
        const d = new Date(iso);
        return d.toLocaleTimeString();
    }

    function scoreBadge(score) {
        score = parseInt(score) || 0;
        let cls = 'info';
        if (score >= 8) cls = 'critical';
        else if (score >= 6) cls = 'high';
        else if (score >= 4) cls = 'medium';
        else if (score >= 2) cls = 'low';
        return `<span class="badge ${cls}">${score}/10</span>`;
    }

    function serviceBadge(service) {
        const cls = service || 'unknown';
        return `<span class="badge ${cls}">${service || 'unknown'}</span>`;
    }

    // --- Stats ---
    async function loadStats() {
        try {
            const stats = await api('/api/stats');
            document.getElementById('statSessions').textContent = stats.total_sessions || 0;
            document.getElementById('statAttackers').textContent = stats.unique_attackers || 0;
            document.getElementById('statRecent').textContent = stats.sessions_24h || 0;
            document.getElementById('statCommands').textContent = stats.total_commands || 0;
            document.getElementById('statAvgScore').textContent = stats.avg_threat_score || 0;
            document.getElementById('statCampaigns').textContent = stats.total_campaigns || 0;

            drawServiceChart(stats.services || {});
            drawHourlyChart();
        } catch (e) {
            console.error('Failed to load stats:', e);
        }
    }

    // --- Service Chart (Canvas) ---
    function drawServiceChart(services) {
        const canvas = document.getElementById('serviceChart');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const w = canvas.width = canvas.parentElement.clientWidth - 32;
        const h = canvas.height = 200;
        ctx.clearRect(0, 0, w, h);

        const entries = Object.entries(services);
        if (!entries.length) {
            ctx.fillStyle = '#666';
            ctx.font = '14px monospace';
            ctx.fillText('No data yet', w / 2 - 40, h / 2);
            return;
        }

        const total = entries.reduce((s, e) => s + e[1], 0);
        const colors = { ssh: '#2ed573', http: '#70a1ff', mysql: '#ffa502', https: '#7bed9f' };
        const barW = Math.min(80, (w - 40) / entries.length - 10);
        const maxVal = Math.max(...entries.map(e => e[1]));

        entries.forEach(([name, count], i) => {
            const x = 30 + i * (barW + 20);
            const barH = maxVal > 0 ? (count / maxVal) * (h - 50) : 0;
            const y = h - 30 - barH;

            ctx.fillStyle = colors[name] || '#e94560';
            ctx.fillRect(x, y, barW, barH);

            ctx.fillStyle = '#aaa';
            ctx.font = '11px monospace';
            ctx.textAlign = 'center';
            ctx.fillText(name.toUpperCase(), x + barW / 2, h - 12);
            ctx.fillText(count, x + barW / 2, y - 5);
        });
    }

    // --- Hourly Chart (Canvas) ---
    function drawHourlyChart() {
        const canvas = document.getElementById('hourlyChart');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const w = canvas.width = canvas.parentElement.clientWidth - 32;
        const h = canvas.height = 200;
        ctx.clearRect(0, 0, w, h);

        // Placeholder with random data for visual effect
        const hours = 24;
        const data = Array.from({ length: hours }, () => Math.floor(Math.random() * 20));
        const maxVal = Math.max(...data, 1);
        const barW = (w - 40) / hours - 2;

        ctx.strokeStyle = '#2a2a4a';
        ctx.lineWidth = 1;
        for (let y = 0; y < 4; y++) {
            const yPos = 20 + y * (h - 50) / 3;
            ctx.beginPath();
            ctx.moveTo(30, yPos);
            ctx.lineTo(w - 10, yPos);
            ctx.stroke();
        }

        data.forEach((val, i) => {
            const x = 30 + i * (barW + 2);
            const barH = (val / maxVal) * (h - 50);
            const y = h - 30 - barH;

            const gradient = ctx.createLinearGradient(0, y, 0, h - 30);
            gradient.addColorStop(0, '#e94560');
            gradient.addColorStop(1, '#0f3460');
            ctx.fillStyle = gradient;
            ctx.fillRect(x, y, barW, barH);
        });

        ctx.fillStyle = '#666';
        ctx.font = '10px monospace';
        ctx.textAlign = 'center';
        for (let i = 0; i < hours; i += 4) {
            ctx.fillText(`${i}h`, 30 + i * (barW + 2) + barW / 2, h - 12);
        }
    }

    // --- Sessions ---
    window.loadSessions = async function () {
        try {
            let url = '/api/sessions?limit=50';
            const service = document.getElementById('filterService').value;
            const ip = document.getElementById('filterIp').value;
            if (service) url += `&service=${service}`;
            if (ip) url += `&ip=${ip}`;

            const sessions = await api(url);
            const tbody = document.getElementById('sessionsTable');
            tbody.innerHTML = sessions.map(s => `
                <tr onclick="loadSessionDetail('${s.session_id}')" style="cursor:pointer">
                    <td>${formatTime(s.start_time)}</td>
                    <td class="ip">${s.source_ip}</td>
                    <td>${serviceBadge(s.target_service)}</td>
                    <td>${Math.round(s.duration || 0)}s</td>
                    <td>${scoreBadge(s.threat_score)}</td>
                    <td>${s.attacker_type || '-'}</td>
                    <td>${s.successful_auth ? 'Yes' : 'No'}</td>
                </tr>
            `).join('');
        } catch (e) {
            console.error('Failed to load sessions:', e);
        }
    };

    window.loadSessionDetail = async function (sessionId) {
        try {
            const session = await api(`/api/sessions/${sessionId}`);
            const panel = document.getElementById('sessionDetail');
            panel.classList.add('active');

            let commandsHtml = '';
            if (session.commands && session.commands.length) {
                commandsHtml = '<h4>Commands</h4><pre>' +
                    session.commands.map(c => `[${shortTime(c.timestamp)}] ${escapeHtml(c.command)}`).join('\n') +
                    '</pre>';
            }

            let credsHtml = '';
            if (session.credentials && session.credentials.length) {
                credsHtml = '<h4>Credentials</h4><pre>' +
                    session.credentials.map(c => `${c.username}:${c.password} (${c.success ? 'OK' : 'FAIL'})`).join('\n') +
                    '</pre>';
            }

            panel.innerHTML = `
                <h3>Session ${sessionId.substring(0, 8)}...</h3>
                <p>IP: ${session.source_ip} | Service: ${session.target_service} | Score: ${session.threat_score}/10</p>
                ${commandsHtml}
                ${credsHtml}
            `;
        } catch (e) {
            console.error('Failed to load session detail:', e);
        }
    };

    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    // --- Attackers ---
    async function loadAttackers() {
        try {
            const attackers = await api('/api/attackers');
            const tbody = document.getElementById('attackersTable');
            tbody.innerHTML = attackers.map(a => `
                <tr>
                    <td>${a.ip_address}</td>
                    <td>${formatTime(a.first_seen)}</td>
                    <td>${formatTime(a.last_seen)}</td>
                    <td>${a.total_sessions}</td>
                    <td>${(a.services_targeted || []).map(s => serviceBadge(s)).join(' ')}</td>
                    <td>${scoreBadge(Math.round(a.threat_score_avg))}</td>
                    <td>${a.attacker_type || '-'}</td>
                </tr>
            `).join('');
        } catch (e) {
            console.error('Failed to load attackers:', e);
        }
    }

    // --- Campaigns ---
    async function loadCampaigns() {
        try {
            const campaigns = await api('/api/campaigns');
            const tbody = document.getElementById('campaignsTable');
            tbody.innerHTML = campaigns.map(c => `
                <tr>
                    <td>${c.name || c.campaign_id.substring(0, 8)}</td>
                    <td>${formatTime(c.first_seen)}</td>
                    <td>${formatTime(c.last_seen)}</td>
                    <td>${(c.session_ids || []).length}</td>
                    <td>${(c.ip_addresses || []).length}</td>
                    <td>${Object.keys(c.indicators || {}).join(', ') || '-'}</td>
                </tr>
            `).join('');
        } catch (e) {
            console.error('Failed to load campaigns:', e);
        }
    }

    // --- Alerts ---
    window.loadAlerts = async function () {
        try {
            let url = '/api/alerts?limit=50';
            const level = document.getElementById('alertLevel').value;
            if (level) url += `&level=${level}`;

            const alerts = await api(url);
            const container = document.getElementById('alertsList');
            container.innerHTML = alerts.map(a => {
                const cls = a.level === 'CRITICAL' ? 'high' : a.level === 'HIGH' ? 'high' :
                    a.level === 'MEDIUM' ? 'medium' : 'low';
                return `
                    <div class="feed-item ${cls}">
                        <span class="time">${formatTime(a.timestamp)}</span>
                        <span class="badge ${cls}">${a.level}</span>
                        ${a.message}
                        ${a.source_ip ? `<span class="ip">[${a.source_ip}]</span>` : ''}
                    </div>
                `;
            }).join('');
        } catch (e) {
            console.error('Failed to load alerts:', e);
        }
    };

    // --- Live Feed ---
    function addFeedItem(event) {
        const feed = document.getElementById('liveFeed');
        if (!feed) return;

        const item = document.createElement('div');
        item.className = 'feed-item';

        const type = event.type || '';
        const data = event.data || {};

        if (type === 'alert' || (data.threat_score && data.threat_score >= 7)) {
            item.classList.add('high');
        } else if (data.threat_score && data.threat_score >= 4) {
            item.classList.add('medium');
        } else {
            item.classList.add('low');
        }

        const time = new Date().toLocaleTimeString();
        let text = '';

        switch (type) {
            case 'new_session':
                text = `New ${data.target_service || ''} connection from <span class="ip">${data.source_ip || '?'}</span>`;
                break;
            case 'command':
                text = `Command: <code>${escapeHtml(data.command || '')}</code> <span class="ip">[${data.source_ip || ''}]</span>`;
                break;
            case 'alert':
                text = `Alert: ${escapeHtml(data.message || '')}`;
                break;
            case 'session_end':
                text = `Session ended: <span class="ip">${data.source_ip || '?'}</span> (score: ${data.threat_score || 0})`;
                break;
            default:
                text = `${type}: ${JSON.stringify(data).substring(0, 100)}`;
        }

        item.innerHTML = `<span class="time">${time}</span> ${text}`;
        feed.insertBefore(item, feed.firstChild);

        // Keep feed size manageable
        while (feed.children.length > MAX_FEED_ITEMS) {
            feed.removeChild(feed.lastChild);
        }
    }

    // --- WebSocket ---
    function connectWS() {
        const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        ws = new WebSocket(`${protocol}//${location.host}/ws`);

        ws.onopen = () => {
            document.getElementById('wsDot').classList.add('connected');
            document.getElementById('wsStatus').textContent = 'Connected';
            wsReconnectDelay = 1000;
        };

        ws.onmessage = (event) => {
            try {
                const msg = JSON.parse(event.data);
                addFeedItem(msg);

                // Update stats if on overview tab
                if (msg.type === 'stats') {
                    const data = msg.data || {};
                    if (data.total_sessions !== undefined) {
                        document.getElementById('statSessions').textContent = data.total_sessions;
                    }
                }
            } catch (e) {
                console.error('WS parse error:', e);
            }
        };

        ws.onclose = () => {
            document.getElementById('wsDot').classList.remove('connected');
            document.getElementById('wsStatus').textContent = 'Disconnected';
            setTimeout(connectWS, wsReconnectDelay);
            wsReconnectDelay = Math.min(wsReconnectDelay * 2, 30000);
        };

        ws.onerror = () => {
            ws.close();
        };
    }

    // --- Init ---
    loadStats();
    connectWS();

    // Refresh stats every 30s
    setInterval(loadStats, 30000);

})();
