/**
 * script.js — Frontend logic for the Healthcare IDS Dashboard.
 *
 * Connects to the Flask backend to:
 *   1. Generate simulated healthcare logs    (GET /simulate)
 *   2. Send each log for hybrid analysis     (POST /analyze)
 *   3. Update the dashboard UI in real-time
 */

const API = "";  // empty string = same origin; change if backend is elsewhere

// ── DOM refs ─────────────────────────────────────────────────────────
const btnSimulate = document.getElementById("btn-simulate");
const btnAuto     = document.getElementById("btn-auto");
const btnClear    = document.getElementById("btn-clear");
const autoBadge   = document.getElementById("auto-badge");
const statusPill  = document.getElementById("status-pill");
const alertList   = document.getElementById("alert-list");
const logBody     = document.getElementById("log-body");

// Stats
const statTotal   = document.getElementById("stat-total-val");
const statAttacks = document.getElementById("stat-attacks-val");
const statSig     = document.getElementById("stat-sig-val");
const statAnom    = document.getElementById("stat-anom-val");
const statNormal  = document.getElementById("stat-normal-val");

// ── State ────────────────────────────────────────────────────────────
let rowCounter  = 0;
let autoTimer   = null;
let counts      = { total: 0, attacks: 0, sig: 0, anom: 0, normal: 0 };

// ── Helpers ──────────────────────────────────────────────────────────

/** Set the header status pill text and colour class. */
function setStatus(text, cls) {
    statusPill.className = "status-pill " + (cls || "");
    statusPill.querySelector(".status-text").textContent = text;
}

/** Animate a stat counter from its current value to `target`. */
function animateCount(el, target) {
    const start   = parseInt(el.textContent, 10) || 0;
    const diff    = target - start;
    if (diff === 0) return;
    const steps   = 12;
    let   step    = 0;
    const timer   = setInterval(() => {
        step++;
        el.textContent = Math.round(start + diff * (step / steps));
        if (step >= steps) clearInterval(timer);
    }, 25);
}

/** Update all stat counters. */
function refreshStats() {
    animateCount(statTotal,   counts.total);
    animateCount(statAttacks, counts.attacks);
    animateCount(statSig,     counts.sig);
    animateCount(statAnom,    counts.anom);
    animateCount(statNormal,  counts.normal);
}

// ── Core workflow ────────────────────────────────────────────────────

/**
 * 1. Fetch simulated logs from /simulate
 * 2. Send each log to /analyze
 * 3. Update UI
 */
async function runSimulation() {
    setStatus("Analyzing…", "analyzing");
    btnSimulate.disabled = true;

    try {
        // Step 1 — Get simulated logs
        const simRes  = await fetch(API + "/simulate");
        const logs    = await simRes.json();

        // Step 2 — Analyze each log
        for (const log of logs) {
            const anaRes  = await fetch(API + "/analyze", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(log),
            });
            const result = await anaRes.json();
            addLogRow(result);

            if (result.status === "Attack") {
                addAlert(result);
            }
        }

        refreshStats();
    } catch (err) {
        console.error("Simulation error:", err);
        setStatus("Error", "analyzing");
    } finally {
        btnSimulate.disabled = false;
        setStatus("System Ready", "");
    }
}

// ── UI builders ──────────────────────────────────────────────────────

/** Insert a row at the TOP of the log table. */
function addLogRow(result) {
    rowCounter++;
    counts.total++;

    const inp = result.input || {};
    const statusCls = result.status === "Attack" ? "badge-attack" : "badge-normal";

    let typeCls = "badge-none";
    if (result.type === "Signature") typeCls = "badge-sig";
    if (result.type === "Anomaly")  typeCls = "badge-anomaly";

    const sevCls = "badge-" + (result.severity || "low").toLowerCase();

    if (result.status === "Attack") {
        counts.attacks++;
        if (result.type === "Signature") counts.sig++;
        if (result.type === "Anomaly")   counts.anom++;
    } else {
        counts.normal++;
    }

    const tr = document.createElement("tr");
    tr.className = "flash";
    tr.innerHTML = `
        <td>${rowCounter}</td>
        <td>${inp.user_id  || "—"}</td>
        <td>${inp.role     || "—"}</td>
        <td>${inp.login_attempts ?? "—"}</td>
        <td>${inp.session_duration ?? "—"}s</td>
        <td>${inp.data_access_frequency ?? "—"}</td>
        <td>${inp.resource_accessed || "—"}</td>
        <td><span class="badge ${statusCls}">${result.status}</span></td>
        <td><span class="badge ${typeCls}">${result.type || "None"}</span></td>
        <td><span class="badge ${sevCls}">${result.severity}</span></td>
    `;

    logBody.prepend(tr);

    // Remove flash class after animation
    setTimeout(() => tr.classList.remove("flash"), 800);
}

/** Add an attack card to the alert panel. */
function addAlert(result) {
    // Remove empty-state placeholder if present
    const empty = alertList.querySelector(".empty-state");
    if (empty) empty.remove();

    const inp  = result.input || {};
    const cls  = result.type === "Signature" ? "sig" : "";
    const sevCls = "severity-" + (result.severity || "low").toLowerCase();

    const div = document.createElement("div");
    div.className = "alert-item " + cls;
    div.innerHTML = `
        <div class="alert-header">
            <span class="alert-title">${result.type} Attack — ${inp.user_id || "Unknown"} (${inp.role || "?"})</span>
            <span class="alert-severity ${sevCls}">${result.severity}</span>
        </div>
        <p class="alert-reason">${result.reason}</p>
    `;

    alertList.prepend(div);
}

// ── Clear ────────────────────────────────────────────────────────────

async function clearAll() {
    try {
        await fetch(API + "/alerts/clear", { method: "POST" });
    } catch (_) { /* ignore */ }

    logBody.innerHTML = "";
    alertList.innerHTML = '<p class="empty-state">No alerts yet. Click <strong>Simulate Activity</strong> to begin.</p>';
    rowCounter = 0;
    counts = { total: 0, attacks: 0, sig: 0, anom: 0, normal: 0 };
    refreshStats();
}

// ── Auto-simulate toggle ────────────────────────────────────────────

function toggleAuto() {
    if (autoTimer) {
        clearInterval(autoTimer);
        autoTimer = null;
        btnAuto.classList.remove("active");
        autoBadge.classList.add("hidden");
    } else {
        autoTimer = setInterval(runSimulation, 4000);
        btnAuto.classList.add("active");
        autoBadge.classList.remove("hidden");
        runSimulation();   // run immediately on first click
    }
}

// ── Event listeners ──────────────────────────────────────────────────
btnSimulate.addEventListener("click", runSimulation);
btnAuto.addEventListener("click", toggleAuto);
btnClear.addEventListener("click", clearAll);
