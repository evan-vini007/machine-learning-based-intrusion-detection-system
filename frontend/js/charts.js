/* Chart.js theme + helpers that update charts in place instead of rebuilding them. */
"use strict";

const Charts = (() => {
    const COLORS = {
        accent: "#9b87f5",
        success: "#39c58a",
        warning: "#f5b942",
        danger: "#f06464",
        info: "#6cb4f5",
        critical: "#ff4d6d",
        text: "#c9c3da",
        grid: "rgba(155,148,179,.14)",
    };
    // categorical palette for attack classes (distinguishable on dark backgrounds)
    const PALETTE = ["#9b87f5", "#f06464", "#f5b942", "#39c58a", "#6cb4f5", "#e58fd8",
                     "#ff9f6b", "#5fd4d4", "#c3e86b", "#b5a9f7", "#ff6b9a", "#8fa8c9"];
    const SEVERITY_COLORS = { critical: COLORS.critical, high: COLORS.danger, medium: COLORS.warning,
                              low: COLORS.info, info: "#7d7696" };

    const available = typeof window.Chart !== "undefined";
    if (available) {
        Chart.defaults.color = COLORS.text;
        Chart.defaults.font.family = '"Segoe UI", Inter, system-ui, sans-serif';
        Chart.defaults.font.size = 12;
        Chart.defaults.borderColor = COLORS.grid;
        Chart.defaults.animation.duration = 250;
        Chart.defaults.plugins.legend.labels.boxWidth = 12;
        Chart.defaults.plugins.tooltip.backgroundColor = "#1d1b2b";
        Chart.defaults.plugins.tooltip.borderColor = "#4a4466";
        Chart.defaults.plugins.tooltip.borderWidth = 1;
        Chart.defaults.maintainAspectRatio = false;
    }

    const registry = new Map();

    /* Create the chart once, afterwards only replace data and call update(). */
    function upsert(canvasId, build, applyData) {
        if (!available) {
            const c = document.getElementById(canvasId);
            if (c && c.parentElement) {
                c.parentElement.innerHTML = '<div class="empty-state">Charts unavailable (Chart.js failed to load).</div>';
            }
            return null;
        }
        let chart = registry.get(canvasId);
        if (!chart) {
            const canvas = document.getElementById(canvasId);
            if (!canvas) return null;
            chart = new Chart(canvas, build());
            registry.set(canvasId, chart);
        }
        applyData(chart);
        chart.update();
        return chart;
    }

    return { COLORS, PALETTE, SEVERITY_COLORS, upsert, available };
})();
