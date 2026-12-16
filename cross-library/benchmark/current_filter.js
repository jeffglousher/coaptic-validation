// Each comparison is against one observation, never a table header or a neighbouring cell.
function matchesTrial(row, f) {
    const placed = f.role === "client" || f.role === "server";
    if (placed && !row[f.role]) return false;
    if (f.role && !placed && row.role !== f.role) return false;
    const parties = placed ? [row[f.role]] : [row.client, row.server, row.subject];
    if (f.implementation && !parties.includes(f.implementation)) return false;
    if (f.revision && ![row.suite, row.collector, row.core, row.base, row.clientbuild, ...(row.libraries || "").split(" ")].includes(f.revision)) return false;
    for (const name of ["campaign", "profile", "case", "verdict", "stimulus"]) {
        if (f[name] && f[name] !== row[name]) return false;
    }
    return !f.search || row.search.includes(f.search.trim().toLowerCase());
}

function installExplorer() {
    const form = document.getElementById("query");
    const rows = Array.from(document.querySelectorAll("#trials tbody tr"), node =>
        ({node, row: {...node.dataset, search: node.textContent.toLowerCase()}}));
    const result = document.getElementById("count");
    function filter() {
        const fields = Object.fromEntries(new FormData(form));
        let shown = 0;
        for (const {node, row} of rows) {
            const hit = matchesTrial(row, fields);
            node.hidden = !hit;
            if (hit) shown++;
        }
        result.textContent = shown ? shown + " of " + rows.length + " observations" :
            "No matching observations. Clear filters to restore the full list.";
        document.querySelector("#trials .scroll").scrollTop = 0;
    }
    form.addEventListener("input", filter);
    form.addEventListener("submit", e => e.preventDefault());
    form.addEventListener("reset", () => queueMicrotask(filter));
    form.hidden = false;
    filter();
}
if (typeof document !== "undefined") installExplorer();
