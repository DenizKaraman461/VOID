"use strict";

const $ = id => document.getElementById(id);
const names = {
    BRUTE_FORCE: "Brute force",
    POSSIBLE_ACCOUNT_COMPROMISE: "Possible account compromise",
    POSSIBLE_PASSWORD_SPRAYING: "Possible password spraying",
    POSSIBLE_DISTRIBUTED_BRUTE_FORCE: "Possible distributed brute force",
    POSSIBLE_UNUSUAL_LOGIN: "Possible unusual login"
};
const severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const fmt = new Intl.NumberFormat("en-US");
const limit = 50;
let isOnline = false;
let loading = false;
let refreshQueued = false;
let simRunning = false;
let alertParams = new URLSearchParams({limit: String(limit)});
let eventParams = new URLSearchParams({limit: String(limit)});

function node(tag, value, className) {
    const el = document.createElement(tag);
    if (value !== undefined && value !== null) el.textContent = String(value);
    if (className) el.className = className;
    return el;
}

function display(value) {
    return value === null || value === undefined || value === "" ? "—" : String(value);
}

function time(value) {
    // The backend returns LocalDateTime (server local), without a timezone offset.
    return value ? String(value).replace("T", " ").replace(/\.\d+$/, "") : "—";
}

function count(value) {
    const n = Number(value);
    return Number.isFinite(n) && n >= 0 ? n : 0;
}

function updateConnection(online, label) {
    isOnline = online;
    const status = $("connection");
    status.className = "status " + (online ? "online" : "offline");
    status.replaceChildren(node("span", null, "status-dot"), document.createTextNode(label));
    $("run-scenario").disabled = !online || simRunning;
}

async function api(path, options = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
        const response = await fetch(path, { ...options, signal: controller.signal, cache: "no-store" });
        if (!response.ok) {
            throw new Error("HTTP " + response.status + " from " + path.split("?")[0]);
        }
        return await response.json();
    } finally {
        clearTimeout(timeout);
    }
}

function errorText(error) {
    return error.name === "AbortError" ? "Request timed out." : error.message;
}

function makeChart(container, keys, values, colorBySeverity = false) {
    const total = keys.reduce((sum, key) => sum + count(values?.[key]), 0);
    container.replaceChildren();
    for (const key of keys) {
        const amount = count(values?.[key]);
        const percent = total > 0 ? amount / total * 100 : 0;
        const row = node("div", null, "chart-row");
        row.append(node("span", names[key] || key, "chart-name"),
            node("span", fmt.format(amount), "chart-value"));
        const track = node("div", null, "track");
        track.setAttribute("aria-hidden", "true");
        const bar = node("div", null, "bar" + (colorBySeverity ? " " + key.toLowerCase() : ""));
        bar.style.width = percent + "%";
        track.append(bar);
        row.append(track);
        container.append(row);
    }
}

function renderStats(stats) {
    $("total-events").textContent = fmt.format(count(stats.totalEvents));
    $("successful-logins").textContent = fmt.format(count(stats.successfulLogins));
    $("failed-logins").textContent = fmt.format(count(stats.failedLogins));
    $("total-alerts").textContent = fmt.format(count(stats.totalAlerts));
    const total = count(stats.totalEvents);
    $("failure-rate").textContent = "Failure rate " + (total ? (count(stats.failedLogins) / total * 100).toFixed(1) : "0.0") + "%";
    $("high-count").textContent = "High / critical " + fmt.format(count(stats.alertsBySeverity?.HIGH) + count(stats.alertsBySeverity?.CRITICAL));
    $("behavior-alert-count").textContent = fmt.format(count(stats.alertsByType?.POSSIBLE_UNUSUAL_LOGIN));
    makeChart($("threat-chart"), Object.keys(names), stats.alertsByType);
    makeChart($("severity-chart"), severities, stats.alertsBySeverity, true);
}

function badge(label, color) {
    return node("span", label, "badge " + color);
}

function emptyRow(body, cols, message) {
    const row = node("tr");
    const cell = node("td", message, "empty");
    cell.colSpan = cols;
    row.append(cell);
    body.replaceChildren(row);
}

function detail(alert) {
    const body = $("detail-body");
    const dl = node("dl");
    const fields = [
        ["Alert ID", alert.id],
        ["Threat", names[alert.threatType] || alert.threatType],
        ["Severity", alert.severity],
        ["Source IP", alert.ipAddress],
        ["Target account", alert.targetUser],
        ["Failed attempts", alert.failedAttempts],
        ["Start (server)", time(alert.startTime)],
        ["End (server)", time(alert.endTime)]
    ];
    for (const [key, value] of fields) dl.append(node("dt", key), node("dd", display(value)));
    body.replaceChildren(dl);
    // The score is stored in the existing evidence text; no schema change required.
    if (alert.threatType === "POSSIBLE_UNUSUAL_LOGIN") {
        const match = /^Risk score: (\d+)\/100/.exec(alert.details || "");
        const score = match ? Number(match[1]) : NaN;
        if (Number.isInteger(score) && score >= 0 && score <= 100) {
            const risk = node("div", null, "risk-panel");
            risk.append(node("span", "Heuristic risk score (not a probability)", "muted"),
                node("strong", score + " / 100", "risk-number"));
            const meter = node("progress", null, "risk-meter");
            meter.max = 100;
            meter.value = score;
            meter.setAttribute("aria-label", "Heuristic risk score");
            risk.append(meter);
            body.append(risk);
        }
    }
    body.append(node("h3", "Correlation details"),
        node("pre", alert.details || "No additional details recorded."));
    $("alert-dialog").showModal();
}

function renderAlerts(alerts) {
    const body = $("alert-rows");
    body.replaceChildren();
    if (alerts.length === 0) emptyRow(body, 6, "No matching threat alerts.");
    for (const alert of alerts) {
        const tr = node("tr");
        const risk = node("td");
        risk.append(badge(display(alert.severity), severities.includes(alert.severity) ? alert.severity.toLowerCase() : ""));
        const source = node("td", display(alert.ipAddress));
        if (alert.targetUser) source.append(node("span", "Account: " + alert.targetUser, "secondary"));
        const evidence = node("td");
        const button = node("button", "View", "button subtle");
        button.type = "button";
        button.setAttribute("aria-label", "View alert " + alert.id);
        button.addEventListener("click", () => detail(alert));
        evidence.append(button);
        tr.append(risk, node("td", names[alert.threatType] || display(alert.threatType)),
            source, node("td", display(alert.failedAttempts), "num"),
            node("td", time(alert.endTime), "time"), evidence);
        body.append(tr);
    }
    $("alert-count").textContent = "Showing " + alerts.length + " matching alerts (latest " + limit + " maximum)";
}

function renderEvents(events) {
    const body = $("event-rows");
    body.replaceChildren();
    if (events.length === 0) emptyRow(body, 5, "No matching authentication events.");
    for (const event of events) {
        const tr = node("tr");
        const status = node("td");
        const success = event.type === "LOGIN_SUCCESS";
        status.append(badge(event.type === "LOGIN_FAILED" ? "FAILED" : success ? "SUCCESS" : display(event.type),
            event.type === "LOGIN_FAILED" ? "failed" : success ? "success" : ""));
        tr.append(node("td", time(event.timestamp), "time"), status, node("td", display(event.userName)),
            node("td", display(event.ipAddress)), node("td", display(event.id), "num"));
        body.append(tr);
    }
    $("event-count").textContent = "Showing " + events.length + " matching events (latest " + limit + " maximum)";
}

async function refresh() {
    if (loading) { refreshQueued = true; return; }
    loading = true;
    $("refresh").disabled = true;
    const currentAlerts = alertParams.toString();
    const currentEvents = eventParams.toString();
    try {
        const [health, stats, alerts, events] = await Promise.all([
            api("/api/health"), api("/api/dashboard/stats"),
            api("/api/alerts?" + currentAlerts), api("/api/events?" + currentEvents)
        ]);
        if (health.status !== "RUNNING" || !Array.isArray(alerts) || !Array.isArray(events)) {
            throw new Error("Unexpected API response.");
        }
        renderStats(stats);
        if (currentAlerts === alertParams.toString()) renderAlerts(alerts);
        if (currentEvents === eventParams.toString()) renderEvents(events);
        $("backend-version").textContent = display(health.version);
        $("last-sync").textContent = new Date().toLocaleTimeString();
        $("notice").hidden = true;
        updateConnection(true, "Connected");
        if (!simRunning && $("scenario-status").textContent === "Waiting for backend connection.") {
            $("scenario-status").textContent = "Ready to simulate.";
        }
    } catch (error) {
        updateConnection(false, "Sync failed");
        $("notice").textContent = "Unable to refresh: " + errorText(error) + " Previously loaded data, if any, may be stale. Check the local backend and filters, then retry.";
        $("notice").hidden = false;
        if ($("last-sync").textContent === "—") {
            emptyRow($("alert-rows"), 6, "No data loaded. Check the backend and retry.");
            emptyRow($("event-rows"), 5, "No data loaded. Check the backend and retry.");
        }
    } finally {
        loading = false;
        $("refresh").disabled = false;
        if (refreshQueued) { refreshQueued = false; void refresh(); }
    }
}

function setupFilters(id, setParams) {
    const form = $(id);
    form.addEventListener("submit", event => {
        event.preventDefault();
        const params = new URLSearchParams({limit: String(limit)});
        for (const [key, value] of new FormData(form)) {
            if (String(value).trim()) params.set(key, String(value).trim());
        }
        setParams(params);
        void refresh();
    });
    form.addEventListener("reset", () => {
        setParams(new URLSearchParams({limit: String(limit)}));
        void refresh();
    });
}

const demoPrefixes = ["192.0.2.", "198.51.100.", "203.0.113."];
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

async function unusedDemoIp(used) {
    // Documentation-only IPv4 ranges. Query only the local synthetic event API.
    for (let i = 0; i < 20; i++) {
        const random = crypto.getRandomValues(new Uint32Array(2));
        const ip = demoPrefixes[random[0] % demoPrefixes.length] + (random[1] % 254 + 1);
        if (used.has(ip)) continue;
        const previous = await api("/api/events?" + new URLSearchParams({ipAddress: ip, limit: "1"}));
        if (Array.isArray(previous) && previous.length === 0) {
            used.add(ip);
            return ip;
        }
    }
    throw new Error("Could not allocate an unused synthetic IP.");
}

async function runScenario() {
    if (simRunning || !isOnline) return;
    simRunning = true;
    $("run-scenario").disabled = true;
    $("scenario").disabled = true;
    let sent = 0;
    $("scenario-status").textContent = "Preparing fictional events…";
    try {
        const scenario = $("scenario").value;
        const unique = "demo_" + Date.now().toString(36) + "_" + crypto.getRandomValues(new Uint32Array(1))[0].toString(36);
        const used = new Set();
        const firstIp = await unusedDemoIp(used);
        const payloads = [];
        if (["known", "unusual", "risky"].includes(scenario)) {
            // Build a new synthetic account profile first. Then vary only the source
            // and, for the high-risk case, the preceding fictional failure records.
            for (let i = 0; i < 3; i++) {
                payloads.push({type: "LOGIN_SUCCESS", userName: unique, ipAddress: firstIp});
            }
            const finalIp = scenario === "known" ? firstIp : await unusedDemoIp(used);
            if (scenario === "risky") {
                for (let i = 0; i < 3; i++) {
                    payloads.push({type: "LOGIN_FAILED", userName: unique, ipAddress: finalIp});
                }
            }
            payloads.push({type: "LOGIN_SUCCESS", userName: unique, ipAddress: finalIp});
        } else {
            const amount = scenario === "normal" ? 3 : 5;
            for (let i = 0; i < amount; i++) {
                payloads.push({
                    type: scenario === "normal" ? "LOGIN_SUCCESS" : "LOGIN_FAILED",
                    userName: scenario === "spray" ? unique + "_" + (i + 1) : unique,
                    ipAddress: scenario === "distributed" && i > 0 ? await unusedDemoIp(used) : firstIp
                });
            }
            if (scenario === "compromise") {
                payloads.push({type: "LOGIN_SUCCESS", userName: unique, ipAddress: firstIp});
            }
        }
        const expected = {brute: "brute force", compromise: "brute force and possible account compromise",
            spray: "brute force and possible password spraying", distributed: "possible distributed brute force",
            normal: "no new threat alert", known: "no new threat alert",
            unusual: "possible unusual login (MEDIUM, risk 50)",
            risky: "possible unusual login (HIGH, risk 80)"};
        for (const payload of payloads) {
            await api("/api/events", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
            sent++;
            $("scenario-status").textContent = "Submitted " + sent + " / " + payloads.length + " synthetic events…";
            if (sent < payloads.length) await pause(150);
        }
        $("scenario-status").textContent = "Submitted " + sent + " synthetic events. Expected: " + expected[scenario] + ". Check alerts; active filters may hide results.";
    } catch (error) {
        $("scenario-status").textContent = "Scenario stopped after " + sent + " confirmed requests: " + errorText(error) + " Some records may already be stored; inspect events before retrying.";
    } finally {
        simRunning = false;
        $("scenario").disabled = false;
        $("run-scenario").disabled = !isOnline;
        void refresh();
    }
}

setupFilters("alert-filters", params => { alertParams = params; });
setupFilters("event-filters", params => { eventParams = params; });
$("refresh").addEventListener("click", () => void refresh());
$("run-scenario").addEventListener("click", () => void runScenario());
for (const link of document.querySelectorAll(".nav-link")) {
    link.addEventListener("click", () => {
        for (const item of document.querySelectorAll(".nav-link")) item.classList.toggle("active", item === link);
    });
}
setInterval(() => {
    if ($("auto-refresh").checked && !simRunning && !loading && !document.hidden) void refresh();
}, 5000);
void refresh();
