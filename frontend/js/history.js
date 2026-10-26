/* Detection log: server-side search, filters, sorting and pagination. */
"use strict";

(() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);
    const state = { page: 1, page_size: 25, sort: "time", order: "desc" };
    let requestSeq = 0;

    function filterParams() {
        const form = $("filters");
        const fd = new FormData(form);
        const p = new URLSearchParams();
        for (const key of ["q", "prediction", "attack_type", "severity", "source"]) {
            const v = (fd.get(key) || "").trim();
            if (v) p.set(key, v);
        }
        if (fd.get("from")) p.set("date_from", M.localDayToUtc(fd.get("from")));
        if (fd.get("to")) p.set("date_to", M.localDayToUtc(fd.get("to"), true));
        return p;
    }

    async function load() {
        const seq = ++requestSeq;
        const p = filterParams();
        p.set("page", state.page);
        p.set("page_size", state.page_size);
        p.set("sort", state.sort);
        p.set("order", state.order);
        const body = $("logBody");
        body.setAttribute("aria-busy", "true");
        try {
            const data = await M.api(`/api/detections?${p}`);
            if (seq !== requestSeq) return; // a newer request superseded this one
            if (!data.items.length) {
                body.innerHTML = M.emptyRow(9, "No detections match these filters");
            } else {
                body.innerHTML = data.items.map(row).join("");
            }
            M.renderPager($("pager"), data, (page) => { state.page = page; load(); });
        } catch (err) {
            if (seq === requestSeq) body.innerHTML = M.errorRow(9, `Could not load detections: ${err.message}`);
        } finally {
            body.removeAttribute("aria-busy");
        }
    }

    function row(r) {
        const truth = r.ground_truth
            ? `${M.esc(r.ground_truth)} ${r.ground_truth === (r.attack_type || "BENIGN") ? "✓" : '<span class="badge attack">✗</span>'}`
            : '<span class="muted">—</span>';
        const inc = r.incident_id
            ? `<a href="/incidents?open=${r.incident_id}" data-stop>${M.incidentId(r.incident_id)}</a> ${M.statusBadge(r.incident_status)}`
            : '<span class="muted">—</span>';
        return `<tr class="clickable" data-id="${r.id}" tabindex="0">
            <td class="mono">#${r.id}</td>
            <td class="nowrap">${M.esc(M.fmtTime(r.created_at))}</td>
            <td>${M.esc(M.sourceLabel(r.source))}</td>
            <td>${M.predictionBadge(r.prediction, r.attack_score)}</td>
            <td>${M.esc(r.attack_type || "—")}</td>
            <td class="num">${M.fmtScore(r.confidence)}</td>
            <td>${M.severityBadge(r.severity)}</td>
            <td>${truth}</td>
            <td class="nowrap">${inc}</td></tr>`;
    }

    async function loadFacets() {
        try {
            const f = await M.api("/api/detections/facets");
            const fill = (sel, values, label = (v) => v) => {
                for (const v of values) {
                    const o = document.createElement("option");
                    o.value = v;
                    o.textContent = label(v);
                    sel.appendChild(o);
                }
            };
            fill($("attackTypeFilter"), f.attack_types);
            fill($("sourceFilter"), f.sources, M.sourceLabel);
            applyQueryString();
        } catch (_) { /* filters still usable */ }
    }

    function applyQueryString() {
        const qs = new URLSearchParams(location.search);
        const form = $("filters");
        let changed = false;
        for (const key of ["q", "prediction", "attack_type", "severity", "source"]) {
            if (qs.get(key) && form.elements[key]) { form.elements[key].value = qs.get(key); changed = true; }
        }
        if (changed) { state.page = 1; load(); }
    }

    /* ---------------------------------------------------------- drawer */
    function closeDrawer() {
        $("drawer").hidden = true;
        $("drawerBackdrop").hidden = true;
    }

    async function openDrawer(id) {
        $("drawer").hidden = false;
        $("drawerBackdrop").hidden = false;
        $("drawerTitle").textContent = `Detection #${id}`;
        const body = $("drawerBody");
        body.innerHTML = '<div class="empty-state">Loading…</div>';
        $("drawerClose").focus();
        try {
            const d = await M.api(`/api/detections/${id}`);
            body.innerHTML = `
                <div class="panel-actions">${M.predictionBadge(d.prediction, d.attack_score)} ${M.severityBadge(d.severity)}
                    ${d.incident ? `<a href="/incidents?open=${d.incident.id}">${M.incidentId(d.incident.id)}</a> ${M.statusBadge(d.incident.status)}` : ""}</div>
                <dl class="kv mt">
                    <dt>Time</dt><dd>${M.esc(M.fmtTime(d.created_at))}</dd>
                    <dt>Attack type</dt><dd>${M.esc(d.attack_type || "—")}</dd>
                    <dt>Score</dt><dd>${M.fmtScore(d.confidence)} ${d.attack_score != null ? `(P(attack) ${M.fmtScore(d.attack_score)})` : ""}</dd>
                    <dt>Ground truth</dt><dd>${M.esc(d.ground_truth || "Not available")}</dd>
                    <dt>Severity rule</dt><dd class="subtle">${M.esc(d.severity_reason || "—")}</dd>
                    <dt>Source</dt><dd>${M.esc(M.sourceLabel(d.source))} · ${M.esc(d.source_ref || "")}</dd>
                    <dt>Model</dt><dd class="mono">${M.esc(d.model_version || "—")}</dd>
                </dl>
                ${d.top_classes.length ? '<h3 class="subtle mt-lg">Top class scores</h3><div id="dTop" class="mt"></div>' : ""}
                <div class="mt-lg">${Explain.featureTable(d.features)}</div>
                ${d.features ? '<div class="panel-actions mt"><button class="btn sm" id="dExplain">Explain prediction</button></div><div id="dExplainBox" class="mt"></div>' : ""}`;
            if (d.top_classes.length) Explain.renderTopClasses($("dTop"), d.top_classes);
            const btn = $("dExplain");
            if (btn) btn.addEventListener("click", () => { btn.remove(); Explain.load(id, $("dExplainBox")); });
        } catch (err) {
            body.innerHTML = `<div class="error-state">${M.esc(err.message)}</div>`;
        }
    }

    /* ---------------------------------------------------------- export */
    function exportAs(fmt) {
        const url = `/api/export/detections.${fmt}?${filterParams()}`;
        window.location.href = url;
    }

    document.addEventListener("DOMContentLoaded", () => {
        const form = $("filters");
        const reload = () => { state.page = 1; load(); };
        form.addEventListener("input", M.debounce((ev) => { if (ev.target.name === "q") reload(); }, 350));
        form.addEventListener("change", (ev) => { if (ev.target.name !== "q") reload(); });
        form.addEventListener("submit", (ev) => { ev.preventDefault(); reload(); });
        form.addEventListener("reset", () => setTimeout(reload, 0));

        document.querySelectorAll("button.sort").forEach((btn) => btn.addEventListener("click", () => {
            const key = btn.dataset.sort;
            state.order = state.sort === key && state.order === "desc" ? "asc" : "desc";
            state.sort = key;
            document.querySelectorAll("button.sort").forEach((b) => {
                b.dataset.active = String(b === btn);
                b.textContent = b.textContent.replace(/ [▲▼]$/, "") + (b === btn ? (state.order === "desc" ? " ▼" : " ▲") : "");
            });
            load();
        }));

        // one delegated listener for all rows (no per-row listeners to leak)
        $("logBody").addEventListener("click", (ev) => {
            if (ev.target.closest("[data-stop]")) return;
            const tr = ev.target.closest("tr[data-id]");
            if (tr) openDrawer(Number(tr.dataset.id));
        });
        $("logBody").addEventListener("keydown", (ev) => {
            const tr = ev.target.closest("tr[data-id]");
            if (tr && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); openDrawer(Number(tr.dataset.id)); }
        });
        $("drawerClose").addEventListener("click", closeDrawer);
        $("drawerBackdrop").addEventListener("click", closeDrawer);
        document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeDrawer(); });
        $("exportCsv").addEventListener("click", () => exportAs("csv"));
        $("exportJson").addEventListener("click", () => exportAs("json"));

        loadFacets();
        load();
    });
})();
