// Each comparison is against one observation, never a table header or a neighbouring cell.
function matchesTrial(row, f) {
    const placed = f.role === "client" || f.role === "server";
    if (placed && !row[f.role]) return false;
    if (f.role && !placed && row.role !== f.role) return false;
    const parties = placed ? [row[f.role]] : [row.client, row.server, row.subject, row.fixture];
    if (f.implementation && !parties.includes(f.implementation)) return false;
    if (f.revision && ![row.suite, row.collector, row.core, row.base, row.clientbuild, ...(row.libraries || "").split(" ")].includes(f.revision)) return false;
    if (row.clientrefs && f.revision && (placed || f.implementation)) {
        const bound = ["client", "server"].some(role =>
            (!placed || f.role === role) && (!f.implementation || f.implementation === row[role]) &&
            row[role + "refs"].split(" ").includes(f.revision));
        if (!bound) return false;
    }
    // A checkout can identify a campaign even when a reused endpoint came from a different build.
    if (row.serverrevision && f.revision && (placed || f.implementation || f.revision !== row.suite)) {
        const client = (!placed || f.role === "client") && (!f.implementation || f.implementation === row.client);
        const server = (!placed || f.role === "server") && (!f.implementation || f.implementation === row.server);
        if (!(client && [row.clientbuild, row.base].includes(f.revision)) &&
            !(server && [row.serverrevision, row.serverbuild].includes(f.revision))) return false;
    }
    for (const name of ["campaign", "profile", "case", "verdict", "stimulus"]) {
        if (f[name] && f[name] !== row[name]) return false;
    }
    return !f.search || row.search.includes(f.search.trim().toLowerCase());
}

function trialCount(shown, total, untested) {
    return shown ? shown + " of " + total + " indexed rows · " + untested + " marked NOT TESTED" :
        "No matching rows. Clear filters to restore the full list.";
}

function installExplorer() {
    const form = document.getElementById("query");
    const rows = Array.from(document.querySelectorAll("#trials tbody tr"), node =>
        ({node, row: {...node.dataset, search: node.textContent.toLowerCase()}}));
    const result = document.getElementById("count");
    function filter() {
        const fields = Object.fromEntries(new FormData(form));
        let shown = 0, untested = 0;
        for (const {node, row} of rows) {
            const hit = matchesTrial(row, fields);
            node.hidden = !hit;
            if (hit) {
                shown++;
                if (row.verdict === "NOT TESTED") untested++;
            }
        }
        result.textContent = trialCount(shown, rows.length, untested);
        document.querySelector("#trials .scroll").scrollTop = 0;
    }
    form.addEventListener("input", filter);
    form.addEventListener("submit", e => e.preventDefault());
    form.addEventListener("reset", () => queueMicrotask(filter));
    form.hidden = false;
    filter();
}
if (typeof document !== "undefined") installExplorer();

function matchesHistory(row, fields) {
    for (const name of ["run","client","server","security","review","repeat"]) {
        if (fields[name] && fields[name] !== row[name]) return false;
    }
    return !fields.search || row.search.includes(fields.search.trim().toLowerCase());
}

function installHistory() {
    const form = document.getElementById("history-query");
    if (!form) return;
    const entries = Array.from(document.querySelectorAll("#process .history-entry"), element => {
        const node = element.closest("tr");
        return {node, record:{...element.dataset, search:node.textContent.toLowerCase()}};
    });
    const count = document.getElementById("history-count");
    function filter() {
        const fields = Object.fromEntries(new FormData(form));
        let shown = 0;
        for (const {node, record} of entries) {
            node.hidden = !matchesHistory(record, fields);
            if (!node.hidden) shown++;
        }
        count.textContent = shown + " of " + entries.length + " schedule entries";
        document.querySelector("#process .scroll").scrollTop = 0;
    }
    form.addEventListener("input", filter);
    form.addEventListener("submit", event => event.preventDefault());
    form.addEventListener("reset", () => queueMicrotask(filter));
    form.hidden = false;
    filter();
}
if (typeof document !== "undefined") installHistory();

// A profile result and a trial link must refer to the same execution.
function matchesLocal(test, result, fields) {
    for (const name of ["source","core","suite","owner"]) {
        if (fields[name] && fields[name] !== test[name]) return false;
    }
    for (const name of ["profile","status","linked"]) {
        if (fields[name] && fields[name] !== result[name]) return false;
    }
    return !fields.search || test.search.includes(fields.search.trim().toLowerCase());
}

function installLocal() {
    const form = document.getElementById("local-query");
    if (!form) return;
    const rows = Array.from(document.querySelectorAll("#local-roster .local-name"), element => {
        const node = element.closest("tr");
        const results = Array.from(node.querySelectorAll("li[data-profile]"), item =>
            ({item, result:{...item.dataset}}));
        return {node, test:{...element.dataset, search:element.textContent.toLowerCase()}, results};
    });
    const total = document.getElementById("local-count");
    function filter() {
        const fields = Object.fromEntries(new FormData(form));
        let names = 0, executions = 0, gaps = 0;
        for (const {node, test, results} of rows) {
            let hit = false;
            for (const {item, result} of results) {
                item.hidden = !matchesLocal(test, result, fields);
                if (!item.hidden) {
                    hit = true;
                    if (result.status === "NOT LISTED") gaps++;
                    else executions++;
                }
            }
            node.hidden = !hit;
            if (hit) names++;
        }
        total.textContent = names + " test rows · " + executions + " executions · " + gaps + " unlisted combinations";
        document.querySelector("#local-roster .scroll").scrollTop = 0;
    }
    form.addEventListener("input",filter);
    form.addEventListener("submit",event => event.preventDefault());
    form.addEventListener("reset",() => queueMicrotask(filter));
    form.hidden = false;
    filter();
}
if (typeof document !== "undefined") installLocal();
