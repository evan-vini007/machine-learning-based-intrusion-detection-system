/* ML-IDS shared front-end utilities (no framework, no inline scripts). */
"use strict";

const MLIDS = (() => {
    const DEFAULT_TIMEOUT = 20000;

    async function api(path, { method = "GET", body, headers = {}, timeout = DEFAULT_TIMEOUT, form } = {}) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeout);
        const opts = {
            method,
            signal: ctrl.signal,
            cache: "no-store",
            headers: { "Accept": "application/json", "X-Requested-With": "fetch", ...headers },
        };
        if (form) {
            opts.body = form;
        } else if (body !== undefined) {
            opts.body = JSON.stringify(body);
            opts.headers["Content-Type"] = "application/json";
        }
        let resp;
        try {
            resp = await fetch(path, opts);
        } catch (err) {
            clearTimeout(timer);
            if (err.name === "AbortError") throw new ApiError("The server did not respond in time.", 0);
            throw new ApiError("Cannot reach the ML-IDS server. Is it running?", 0);
        }
        clearTimeout(timer);
        let data = null;
        const type = resp.headers.get("Content-Type") || "";
        if (type.includes("application/json")) {
            try { data = await resp.json(); } catch (_) { data = null; }
        }
        if (!resp.ok) {
            const msg = (data && (data.error || data.message)) || `Request failed (HTTP ${resp.status})`;
            throw new ApiError(msg, resp.status, data);
        }
        return data;
    }

    class ApiError extends Error {
        constructor(message, status, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
    function esc(value) {
        if (value === null || value === undefined) return "";
        return String(value).replace(/[&<>"']/g, (c) => ESC[c]);
    }

    function parseTs(ts) {
        if (!ts) return null;
        // database timestamps are UTC with a trailing Z; naive ISO strings (training
        // reports) are local wall-clock time, which is how Date() parses them
        const d = new Date(ts);
        return isNaN(d) ? null : d;
    }

    function fmtTime(ts, withSeconds = true) {
        const d = parseTs(ts);
        if (!d) return "—";
        return d.toLocaleString(undefined, {
            year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
            ...(withSeconds ? { second: "2-digit" } : {}),
        });
    }

    function fmtShort(ts) {
        const d = parseTs(ts);
        if (!d) return "—";
        return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
    }

    function fmtNum(n) {
        if (n === null || n === undefined || Number.isNaN(Number(n))) return "—";
        return Number(n).toLocaleString();
    }

    function fmtPct(x, digits = 2) {
        if (x === null || x === undefined || Number.isNaN(Number(x))) return "—";
        return (Number(x) * 100).toFixed(digits) + "%";
    }

    function fmtScore(x) {
        if (x === null || x === undefined) return "—";
        return Number(x).toFixed(3);
    }

    const REVIEW_BELOW = 0.6; // matches low_confidence_threshold in config/severity_rules.json

    function predictionBadge(pred, attackScore) {
        const p = String(pred || "").toUpperCase();
        if (p === "ATTACK" && attackScore != null && attackScore < REVIEW_BELOW) {
            return '<span class="badge review" title="Attack score below 0.6: analyst review required">SUSPICIOUS</span>';
        }
        if (p === "ATTACK") return '<span class="badge attack">ATTACK</span>';
        if (p === "BENIGN") return '<span class="badge benign">BENIGN</span>';
        return '<span class="badge unknown">UNKNOWN</span>';
    }

    function severityBadge(sev) {
        const s = String(sev || "info").toLowerCase();
        return `<span class="badge sev ${esc(s)}">${esc(s)}</span>`;
    }

    function statusBadge(status) {
        const s = String(status || "").toLowerCase();
        return `<span class="badge status ${esc(s)}">${esc(s)}</span>`;
    }

    const SOURCE_LABELS = {
        dataset_replay: "Dataset replay",
        csv_upload: "CSV upload",
        api: "API",
        legacy_import: "Legacy import",
    };
    function sourceLabel(src) { return SOURCE_LABELS[src] || src || "—"; }

    function incidentId(id) { return "INC-" + String(id).padStart(5, "0"); }

    function toast(title, message = "", kind = "info", ms = 5000) {
        const box = document.getElementById("toasts");
        if (!box) return;
        const el = document.createElement("div");
        el.className = `toast ${kind}`;
        el.innerHTML = `<strong>${esc(title)}</strong>${message ? esc(message) : ""}`;
        box.appendChild(el);
        setTimeout(() => el.remove(), ms);
    }

    function debounce(fn, ms = 300) {
        let t;
        return (...args) => {
            clearTimeout(t);
            t = setTimeout(() => fn(...args), ms);
        };
    }

    /* Run fn now and every `ms` while the tab is visible; never overlapping. */
    function poll(fn, ms) {
        let timer = null;
        let running = false;
        async function tick() {
            if (running || document.hidden) return;
            running = true;
            try { await fn(); } finally { running = false; }
        }
        function start() { stop(); timer = setInterval(tick, ms); }
        function stop() { if (timer) clearInterval(timer); timer = null; }
        document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
        tick();
        start();
        return { tick, stop };
    }

    /* Mark a button busy; returns a restore function. Prevents double submission. */
    function busy(button, text) {
        if (!button) return () => {};
        const original = button.innerHTML;
        button.disabled = true;
        button.classList.add("loading");
        button.setAttribute("aria-busy", "true");
        if (text) button.innerHTML = `<span class="spinner"></span>${esc(text)}`;
        return () => {
            button.disabled = false;
            button.classList.remove("loading");
            button.removeAttribute("aria-busy");
            button.innerHTML = original;
        };
    }

    function emptyRow(colspan, title, hint = "") {
        return `<tr><td colspan="${colspan}"><div class="empty-state"><strong>${esc(title)}</strong>${esc(hint)}</div></td></tr>`;
    }

    function errorRow(colspan, message) {
        return `<tr><td colspan="${colspan}"><div class="error-state">${esc(message)}</div></td></tr>`;
    }

    function renderPager(el, page, onChange) {
        if (!el) return;
        const { total, pages, page_size } = page;
        const current = page.page;
        const from = total ? (current - 1) * page_size + 1 : 0;
        const to = Math.min(total, current * page_size);
        el.innerHTML = `
            <span>${fmtNum(from)}–${fmtNum(to)} of ${fmtNum(total)}</span>
            <div class="btns">
                <button class="btn sm" data-p="prev" ${current <= 1 ? "disabled" : ""}>Previous</button>
                <span class="muted">Page ${current} / ${pages}</span>
                <button class="btn sm" data-p="next" ${current >= pages ? "disabled" : ""}>Next</button>
            </div>`;
        el.querySelector('[data-p="prev"]').addEventListener("click", () => onChange(current - 1));
        el.querySelector('[data-p="next"]').addEventListener("click", () => onChange(current + 1));
    }

    /* Horizontal bar list built with DOM APIs (CSP forbids inline style attributes). */
    function renderBars(container, items, { valueFmt = fmtNum, max, tone } = {}) {
        container.innerHTML = "";
        if (!items.length) {
            container.innerHTML = '<div class="empty-state"><strong>No data yet</strong></div>';
            return;
        }
        const top = max ?? Math.max(...items.map((i) => Math.abs(i.value)), 1e-12);
        const list = document.createElement("div");
        list.className = "bar-list";
        for (const item of items) {
            const row = document.createElement("div");
            row.className = "bar-row";
            row.innerHTML = `<span class="name" title="${esc(item.label)}">${esc(item.label)}</span>
                <span class="track"><span class="fill ${esc(item.tone || tone || "")}"></span></span>
                <span class="val">${esc(valueFmt(item.value))}</span>`;
            row.querySelector(".fill").style.width = `${Math.min(100, (Math.abs(item.value) / top) * 100)}%`;
            list.appendChild(row);
        }
        container.appendChild(list);
    }

    function analystName() {
        try { return localStorage.getItem("mlids.analyst") || ""; } catch (_) { return ""; }
    }
    function setAnalystName(name) {
        try { localStorage.setItem("mlids.analyst", name); } catch (_) { /* storage unavailable */ }
    }

    async function refreshNavCounts() {
        try {
            const data = await api("/api/incidents?status=open&page_size=1");
            const el = document.getElementById("navOpenIncidents");
            if (el) {
                el.textContent = data.total ? String(data.total) : "";
                el.dataset.zero = data.total ? "false" : "true";
                el.title = `${data.total} open incident(s)`;
            }
        } catch (_) { /* non-critical */ }
    }

    function uuid() {
        if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
        return "k" + Date.now().toString(36) + Math.random().toString(36).slice(2);
    }

    /* Local date (yyyy-mm-dd) -> UTC ISO string at start/end of that local day. */
    function localDayToUtc(value, endOfDay = false) {
        if (!value) return "";
        const [y, m, d] = value.split("-").map(Number);
        const dt = endOfDay ? new Date(y, m - 1, d, 23, 59, 59) : new Date(y, m - 1, d, 0, 0, 0);
        return dt.toISOString().replace(/\.\d{3}Z$/, "Z");
    }

    document.addEventListener("DOMContentLoaded", refreshNavCounts);

    return {
        api, ApiError, esc, fmtTime, fmtShort, fmtNum, fmtPct, fmtScore, predictionBadge, severityBadge,
        statusBadge, sourceLabel, incidentId, toast, debounce, poll, busy, emptyRow, errorRow,
        renderPager, renderBars, analystName, setAnalystName, refreshNavCounts, uuid, parseTs,
        localDayToUtc,
    };
})();
