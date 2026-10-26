/* Incident management: queue, detail, status workflow, notes, audit trail. */
"use strict";

(() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);
    const state = { status: "open", severity: "", q: "", page: 1, selected: null };
    let seq = 0;

    function analyst() { return ($("analystName").value || "").trim() || "analyst"; }

    async function loadCounts() {
        try {
            const o = await M.api("/api/overview");
            const i = o.incidents;
            $("c-open").textContent = i.open;
            $("c-new").textContent = i.new;
            $("c-investigating").textContent = i.investigating;
            $("c-resolved").textContent = i.resolved;
        } catch (_) { /* counts are optional */ }
    }

    async function loadList() {
        const my = ++seq;
        const p = new URLSearchParams({ page: state.page, page_size: 15 });
        if (state.status) p.set("status", state.status);
        if (state.severity) p.set("severity", state.severity);
        if (state.q) p.set("q", state.q);
        const body = $("incBody");
        try {
            const data = await M.api(`/api/incidents?${p}`);
            if (my !== seq) return;
            body.innerHTML = data.items.length ? data.items.map((i) => `
                <tr class="clickable ${state.selected === i.id ? "selected" : ""}" data-id="${i.id}" tabindex="0">
                    <td class="mono nowrap">${M.incidentId(i.id)}</td>
                    <td>${M.esc(i.attack_type || "—")}</td>
                    <td>${M.severityBadge(i.severity)}</td>
                    <td>${M.statusBadge(i.status)}</td>
                    <td class="nowrap">${M.esc(M.fmtShort(i.created_at))}</td>
                </tr>`).join("") : M.emptyRow(5, "No incidents in this view",
                state.status === "open" ? " Attacks at or above the incident threshold appear here." : "");
            M.renderPager($("incPager"), data, (page) => { state.page = page; loadList(); });
        } catch (err) {
            if (my === seq) body.innerHTML = M.errorRow(5, err.message);
        }
    }

    function actionButtons(inc) {
        const b = [];
        if (inc.status === "new") b.push('<button class="btn sm" data-action="investigating">Acknowledge &amp; investigate</button>');
        if (inc.status !== "resolved") b.push('<button class="btn sm success" data-action="resolved">Resolve</button>');
        if (inc.status === "resolved") b.push('<button class="btn sm" data-action="investigating">Re-open</button>');
        return b.join("");
    }

    function eventText(e) {
        if (e.action === "created") return "Incident created";
        if (e.action === "status_change") return `Status ${M.esc(e.from_status)} → <strong>${M.esc(e.to_status)}</strong>`;
        if (e.action === "note") return "Note added";
        return M.esc(e.action);
    }

    async function openIncident(id) {
        state.selected = id;
        document.querySelectorAll("#incBody tr").forEach((tr) => tr.classList.toggle("selected", Number(tr.dataset.id) === id));
        const box = $("incDetail");
        box.innerHTML = '<div class="empty-state">Loading…</div>';
        try {
            const inc = await M.api(`/api/incidents/${id}`);
            renderDetail(inc);
        } catch (err) {
            box.innerHTML = `<div class="error-state">${M.esc(err.message)}</div>`;
        }
    }

    function renderDetail(inc) {
        const d = inc.detection;
        const box = $("incDetail");
        box.innerHTML = `
            <div class="panel-head">
                <div><h2>${M.incidentId(inc.id)} · ${M.esc(inc.title)}</h2>
                    <p>Opened ${M.esc(M.fmtTime(inc.created_at))} · updated ${M.esc(M.fmtTime(inc.updated_at))}</p></div>
                <div class="panel-actions">${M.severityBadge(inc.severity)} ${M.statusBadge(inc.status)}</div>
            </div>
            <div class="panel-actions">${actionButtons(inc)}</div>
            <div class="grid cols-2 mt">
                <div>
                    <h3 class="subtle">Detection evidence</h3>
                    <dl class="kv mt">
                        <dt>Detection</dt><dd><a href="/history?q=${d.id}">#${d.id}</a> · ${M.esc(M.fmtTime(d.created_at))}</dd>
                        <dt>Predicted class</dt><dd>${M.esc(d.attack_type || "—")}</dd>
                        <dt>P(attack)</dt><dd>${M.fmtScore(d.attack_score ?? d.confidence)}</dd>
                        <dt>Ground truth</dt><dd>${M.esc(d.ground_truth || "Not available (real input)")}</dd>
                        <dt>Source</dt><dd>${M.esc(M.sourceLabel(d.source))} · ${M.esc(d.source_ref || "")}</dd>
                        <dt>Model</dt><dd class="mono">${M.esc(d.model_version || "—")}</dd>
                        <dt>Severity rule</dt><dd class="subtle">${M.esc(d.severity_reason || "—")}</dd>
                    </dl>
                    <div class="panel-actions mt"><button class="btn sm" id="incExplain">Explain detection</button></div>
                </div>
                <div>
                    <h3 class="subtle">Audit trail</h3>
                    <ul class="timeline mt">${inc.events.map((e) => `<li>
                        <div>${eventText(e)} <span class="muted">by ${M.esc(e.analyst)}</span></div>
                        <div class="when">${M.esc(M.fmtTime(e.created_at))}</div>
                        ${e.note ? `<div class="note">${M.esc(e.note)}</div>` : ""}</li>`).join("")}</ul>
                </div>
            </div>
            <div class="mt-lg">
                <label class="field">Analyst note
                    <textarea id="noteText" rows="3" maxlength="2000" placeholder="Findings, actions taken, false-positive reasoning…"></textarea>
                </label>
                <div class="panel-actions mt"><button class="btn sm primary" id="addNote">Add note</button></div>
            </div>
            <div id="incExplainBox" class="mt"></div>`;

        box.querySelectorAll("[data-action]").forEach((btn) => btn.addEventListener("click", () => changeStatus(inc.id, btn.dataset.action, btn)));
        $("addNote").addEventListener("click", (ev) => addNote(inc.id, ev.currentTarget));
        $("incExplain").addEventListener("click", (ev) => {
            ev.currentTarget.remove();
            Explain.load(d.id, $("incExplainBox"));
        });
    }

    async function changeStatus(id, status, btn) {
        const note = ($("noteText").value || "").trim();
        if (status === "resolved" && !note &&
            !window.confirm("Resolve without a note? A short resolution note is recommended for the audit trail.")) return;
        const restore = M.busy(btn, "Saving…");
        try {
            const r = await M.api(`/api/incidents/${id}/status`, { method: "POST",
                body: { status, note: note || null, analyst: analyst() } });
            M.toast(`${M.incidentId(id)} updated`, `Status: ${r.incident.status}`, "success");
            renderDetail(r.incident);
            loadList();
            loadCounts();
            M.refreshNavCounts();
        } catch (err) {
            M.toast("Update failed", err.message, "error");
            restore();
        }
    }

    async function addNote(id, btn) {
        const note = ($("noteText").value || "").trim();
        if (!note) { M.toast("Note is empty", "", "warn"); return; }
        const restore = M.busy(btn, "Saving…");
        try {
            const r = await M.api(`/api/incidents/${id}/notes`, { method: "POST", body: { note, analyst: analyst() } });
            renderDetail(r.incident);
        } catch (err) {
            M.toast("Could not add note", err.message, "error");
            restore();
        }
    }

    async function loadRules() {
        try {
            const m = await M.api("/api/model");
            const r = m.severity_rules;
            const rows = Object.entries(r.category_severity).map(([k, v]) =>
                `<tr><td>${M.esc(k)}</td><td>${M.severityBadge(v.severity)}</td><td class="subtle">${M.esc(v.rationale)}</td></tr>`).join("");
            $("rulesBox").innerHTML = `
                <ol>
                    <li>Benign predictions get severity <em>info</em> and never open incidents.</li>
                    <li>An attack starts at the base severity of its category (table) — based on impact, not on model confidence.</li>
                    <li>If P(attack) &lt; ${r.low_confidence_threshold}, severity is lowered one level and the alert is marked for review.</li>
                    <li>An incident is opened automatically when severity ≥ <strong>${M.esc(r.incident_min_severity)}</strong>.</li>
                </ol>
                <div class="table-wrap"><table class="data"><thead><tr><th>Category</th><th>Base severity</th><th>Rationale</th></tr></thead>
                <tbody>${rows}</tbody></table></div>`;
        } catch (err) {
            $("rulesBox").textContent = `Rules unavailable: ${err.message}`;
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        $("analystName").value = M.analystName();
        $("analystName").addEventListener("change", (ev) => M.setAnalystName(ev.target.value.trim()));

        document.querySelectorAll('.tab[data-status]').forEach((tab) => tab.addEventListener("click", () => {
            document.querySelectorAll('.tab[data-status]').forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
            state.status = tab.dataset.status;
            state.page = 1;
            loadList();
        }));
        $("incSearch").addEventListener("input", M.debounce((ev) => { state.q = ev.target.value.trim(); state.page = 1; loadList(); }, 350));
        $("incSeverity").addEventListener("change", (ev) => { state.severity = ev.target.value; state.page = 1; loadList(); });
        $("incBody").addEventListener("click", (ev) => {
            const tr = ev.target.closest("tr[data-id]");
            if (tr) openIncident(Number(tr.dataset.id));
        });
        $("incBody").addEventListener("keydown", (ev) => {
            const tr = ev.target.closest("tr[data-id]");
            if (tr && ev.key === "Enter") openIncident(Number(tr.dataset.id));
        });

        loadCounts();
        loadList();
        loadRules();
        const open = Number(new URLSearchParams(location.search).get("open"));
        if (open) openIncident(open);
    });
})();
