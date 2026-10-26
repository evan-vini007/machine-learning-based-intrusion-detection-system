/* Shared rendering for detection details and local explanations. */
"use strict";

const Explain = (() => {
    const M = MLIDS;

    function renderTopClasses(container, topClasses) {
        M.renderBars(container, (topClasses || []).map((c) => ({
            label: c.label, value: c.score, tone: c.label === "BENIGN" ? "neg" : "pos",
        })), { valueFmt: (v) => Number(v).toFixed(3), max: 1 });
    }

    function render(container, exp) {
        container.innerHTML = `
            <p class="subtle">Target: <strong>${M.esc(exp.target)}</strong> · base score ${Number(exp.base_score).toFixed(3)}
               → predicted ${Number(exp.predicted_score).toFixed(3)}. ${M.esc(exp.method)}.</p>
            <div class="bar-host mt"></div>
            <div class="table-wrap mt"><table class="data"><thead><tr><th>Feature</th><th class="num">Value in this flow</th>
                <th class="num">Contribution</th><th>Effect</th></tr></thead><tbody>
                ${exp.contributions.map((c) => `<tr><td>${M.esc(c.feature)}</td>
                    <td class="num mono">${M.esc(Number(c.value).toLocaleString(undefined, { maximumFractionDigits: 4 }))}</td>
                    <td class="num mono">${c.contribution >= 0 ? "+" : ""}${Number(c.contribution).toFixed(4)}</td>
                    <td>${c.contribution >= 0 ? "pushes towards " + M.esc(exp.target) : "pushes away"}</td></tr>`).join("")}
            </tbody></table></div>
            <p class="notice warn mt">${M.esc(exp.caveat)}${exp.note ? " " + M.esc(exp.note) : ""}</p>`;
        M.renderBars(container.querySelector(".bar-host"), exp.contributions.map((c) => ({
            label: c.feature, value: c.contribution, tone: c.contribution >= 0 ? "pos" : "neg",
        })), { valueFmt: (v) => (v >= 0 ? "+" : "") + Number(v).toFixed(3) });
    }

    async function load(detectionId, container, subtitleEl) {
        container.innerHTML = '<div class="empty-state">Computing explanation…</div>';
        try {
            const exp = await M.api(`/api/detections/${detectionId}/explanation`);
            if (subtitleEl) {
                subtitleEl.textContent = `Detection #${detectionId} · ${exp.cached ? "cached" : `computed in ${Number(exp.compute_ms).toFixed(0)} ms`}`;
            }
            render(container, exp);
        } catch (err) {
            container.innerHTML = `<div class="error-state">${M.esc(err.message)}</div>`;
        }
    }

    function featureTable(features) {
        if (!features) return '<p class="subtle">No feature values stored for this record.</p>';
        const rows = Object.entries(features).map(([k, v]) =>
            `<tr><td>${M.esc(k)}</td><td class="num mono">${M.esc(Number(v).toLocaleString(undefined, { maximumFractionDigits: 6 }))}</td></tr>`).join("");
        return `<details class="features"><summary>Flow feature values (${Object.keys(features).length})</summary>
            <div class="feature-table"><table class="data"><tbody>${rows}</tbody></table></div></details>`;
    }

    return { renderTopClasses, render, load, featureTable };
})();
