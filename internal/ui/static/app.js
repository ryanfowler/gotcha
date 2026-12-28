// The gotcha inspection UI. It reads the rules from /api/rules, the report from
// /api/report, source lines from /api/source, and the changes of a suggested fix from
// /api/fix. All text from the report goes into the page as text nodes, never as HTML.
"use strict";

// The cell statuses, worst first. A cell with several accesses shows
// the worst one.
const STATUSES = [
  { id: "unlocked", mark: "U", label: "Unlocked outlier" },
  { id: "rlock-write", mark: "W", label: "Write under RLock" },
  { id: "rlock", mark: "R", label: "RLock (shared read)" },
  { id: "lock", mark: "L", label: "Lock (exclusive)" },
  { id: "exempt", mark: "–", label: "Exempt (constructor, atomic, immutable)" },
  { id: "none", mark: "·", label: "No inferred guard" },
];

const state = {
  rules: new Map(), // the rules by identifier, in the order of the catalog; see indexRules
  report: { findings: [], lockMatrices: [], root: "" },
  struct: null, // the selected lock matrix, or OTHER_LOCK_FINDINGS
};

// The tab for the findings of rules that this version of gotcha does not know. A
// report from a file can come from another version. The other tabs have the names of
// the modules.
const OTHER = "other";

const OTHER_LOCK_FINDINGS = Symbol("other-lock-findings");

const $ = (id) => document.getElementById(id);

// el makes an element. props are DOM properties, except "class", an
// object "attrs" of attributes, and "on<event>" handlers.
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else if (key === "attrs") for (const [k, v] of Object.entries(value)) node.setAttribute(k, v);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node[key] = value;
  }
  for (const child of children) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}

// relPath shows a file of the report relative to the module root.
function relPath(file) {
  const root = state.report.root;
  if (root && file.startsWith(root)) {
    const rest = file.slice(root.length);
    if (rest.startsWith("/") || rest.startsWith("\\")) return rest.slice(1);
  }
  return file;
}

// indexRules makes the map of the rules from the answer of /api/rules, which has a
// list of rules for each module.
function indexRules(modules) {
  const rules = new Map();
  for (const [module, list] of Object.entries(modules)) {
    for (const rule of list) rules.set(rule.id, { ...rule, module });
  }
  return rules;
}

// tabOf returns the tab of a finding. Every finding has one.
const tabOf = (finding) => state.rules.get(finding.rule)?.module ?? OTHER;

const findingsOf = (tab) => state.report.findings.filter((f) => tabOf(f) === tab);

const position = (p) => `${relPath(p.file)}:${p.line}`;
const samePosition = (a, b) => a.file === b.file && a.line === b.line && a.column === b.column;
const count = (n, noun) => `${n} ${noun}${n === 1 ? "" : "s"}`;
const shortPackage = (path) => path.split("/").slice(-2).join("/");

// ---- Source snippets.

const sourceRequests = new Map();

// loadSource gets a URL that reads source files. It asks the server once for each
// URL. The message of an error is a text for the user.
function loadSource(url) {
  if (!sourceRequests.has(url)) {
    const request = fetch(url).then((res) => {
      if (res.status === 403) {
        throw new Error("gotcha does not show this source: it is not a Go file inside the analyzed module.");
      }
      if (res.status === 409) {
        throw new Error("The file changed after the analysis. Run gotcha again to see the changes of this fix.");
      }
      if (!res.ok) throw new Error(`The source is not available (${res.status}).`);
      return res.json();
    });
    sourceRequests.set(url, request);
    // Do not keep a failure: the next request can succeed.
    request.catch(() => sourceRequests.delete(url));
  }
  return sourceRequests.get(url);
}

const noteRow = (text) => el("span", { class: "row message-row" }, text);

// snippetView returns an element that shows the source at a position as
// soon as it arrives.
function snippetView(file, line) {
  const pre = el("pre", { class: "snippet" }, noteRow("Loading…"));
  loadSource(`/api/source?${new URLSearchParams({ file, line: String(line), context: "6" })}`).then(
    (snippet) => {
      pre.replaceChildren(
        ...snippet.lines.map((text, i) => {
          const no = snippet.start + i;
          return el(
            "span",
            { class: no === snippet.line ? "row target" : "row" },
            el("span", { class: "no" }, String(no)),
            el("span", { class: "text" }, text),
          );
        }),
      );
    },
    (err) => pre.replaceChildren(noteRow(err.message)),
  );
  return pre;
}

// stepCard returns a card for an evidence step. It reads the source lines when it is
// open for the first time.
function stepCard(step, open) {
  const details = el(
    "details",
    null,
    el(
      "summary",
      null,
      el("span", { class: "label" }, step.label),
      el("span", { class: "pos" }, `${position(step)}:${step.column}`),
    ),
  );
  const showSource = () => {
    if (details.open && !details.querySelector("pre")) details.append(snippetView(step.file, step.line));
  };
  details.addEventListener("toggle", showSource);
  details.open = open;
  showSource();
  return details;
}

// callsCard returns one closed card for the calls that lead to the next step.
function callsCard(calls) {
  return el(
    "details",
    null,
    el(
      "summary",
      null,
      el("span", { class: "label" }, `through ${count(calls.length, "call")}`),
      el("span", { class: "pos" }, calls.map((c) => c.label).join(" → ")),
    ),
    el("ol", { class: "calls" }, ...calls.map((c) => el("li", null, stepCard(c, false)))),
  );
}

// chainView returns the evidence chain of a finding as step cards. The steps that are
// part of the defect are marked and open; the others give context. Consecutive calls
// become one card without a number. The place of the finding is always a step.
function chainView(finding) {
  const steps = [...finding.evidence];
  if (!steps.some((s) => s.kind !== "call" && samePosition(s, finding))) {
    steps.push({ file: finding.file, line: finding.line, column: finding.column, label: "reported here" });
  }
  const list = el("ol", { class: "chain" });
  let calls = [];
  let number = 0;
  const flushCalls = () => {
    if (calls.length > 0) list.append(el("li", { class: "through" }, el("span", { class: "num" }, "↳"), callsCard(calls)));
    calls = [];
  };
  for (const step of steps) {
    if (step.kind === "call") {
      calls.push(step);
      continue;
    }
    flushCalls();
    number++;
    const conflict = step.kind === "conflict" || samePosition(step, finding);
    list.append(el("li", { class: conflict ? "conflict" : "" }, el("span", { class: "num" }, String(number)), stepCard(step, conflict)));
  }
  flushCalls();
  return list;
}

function findingHeader(finding) {
  return el(
    "div",
    null,
    el("span", { class: `pill ${finding.severity}` }, finding.severity),
    " ",
    el("code", null, finding.rule),
    el("p", { class: "message" }, finding.message),
    impactView(finding),
    guidanceView(finding),
  );
}

// guidanceView tells why the code of a finding is wrong and how to correct it. An
// unknown rule has no texts, but its findings can have suggested fixes.
function guidanceView(finding) {
  const rule = state.rules.get(finding.rule);
  if (!rule && finding.fixes.length === 0) return null;
  return el(
    "section",
    { class: "guidance" },
    rule && el("h3", null, rule.summary),
    rule && rule.cause && el("p", null, rule.cause),
    rule && el("p", null, el("strong", null, "How to fix: "), rule.fix),
    ...finding.fixes.map((fix, i) => fixView(finding, fix, i)),
  );
}

// fixView shows the changes of a suggested fix as a diff.
function fixView(finding, fix, index) {
  const pre = el("pre", { class: "snippet diff" }, noteRow("Loading…"));
  const row = (sign, kind) => (text, no) =>
    el(
      "span",
      { class: `row ${kind}` },
      el("span", { class: "no" }, String(no)),
      el("span", { class: "sign" }, sign),
      el("span", { class: "text" }, text),
    );
  const removed = row("-", "removed");
  const added = row("+", "added");
  loadSource(`/api/fix?${new URLSearchParams({ finding: String(finding.index), fix: String(index) })}`).then(
    (hunks) =>
      pre.replaceChildren(
        ...(hunks.length === 0 ? [noteRow("The fix does not change the source.")] : []),
        ...hunks.flatMap((h) => [
          el("span", { class: "row hunk" }, h.file),
          ...h.before.map((text, i) => removed(text, h.oldLine + i)),
          ...h.after.map((text, i) => added(text, h.newLine + i)),
        ]),
      ),
    (err) => pre.replaceChildren(noteRow(err.message)),
  );
  return el(
    "div",
    { class: "fix" },
    el("p", null, el("strong", null, "Suggested fix: "), fix.message),
    pre,
    // The command applies only the first fix of a finding.
    index === 0 && el("p", { class: "note" }, "Run ", el("code", null, "gotcha --fix"), " to apply the suggested fixes."),
  );
}

// impactView shows what a finding means. A report of an older version has no
// impact.
function impactView(finding) {
  if (!finding.confidence) return "";
  const rows = [
    ["Consequence", finding.consequence],
    ["Exposure", finding.exposure],
    ["Confidence", finding.confidence],
    ["Trigger", finding.trigger],
    ["Assumes", (finding.assumptions || []).join(" ")],
    ["Not proven because", finding.gap?.detail],
  ];
  return el("dl", { class: "impact" }, ...rows.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", null, k), el("dd", null, v)]));
}

// ---- Tab 1: the lock-access matrix.

// The buttons of the struct list, by their item. A selection changes
// aria-current on the buttons that exist: a new list would take the
// keyboard focus away.
const structButtons = new Map();

function markCurrent(buttons, current) {
  for (const [item, button] of buttons) button.setAttribute("aria-current", String(item === current));
}

const structFindings = (m) => findingsOf("locks").filter((f) => f.struct === m.struct && f.package === m.package);

const otherLockFindings = () =>
  findingsOf("locks").filter(
    (f) => !state.report.lockMatrices.some((m) => m.struct === f.struct && m.package === f.package),
  );

function renderStructList() {
  const filter = $("struct-search").value.trim().toLowerCase();
  const other = otherLockFindings();
  const matrices = state.report.lockMatrices
    .filter((m) => `${m.package}.${m.struct}`.toLowerCase().includes(filter))
    .sort((a, b) => b.outliers - a.outliers || a.struct.localeCompare(b.struct) || a.package.localeCompare(b.package));
  structButtons.clear();
  const items = [];
  if (
    other.length > 0 &&
    (!filter ||
      "other lock findings".includes(filter) ||
      other.some((f) => `${f.rule} ${f.symbol} ${f.package}.${f.struct || ""}`.toLowerCase().includes(filter)))
  ) {
    const button = el(
      "button",
      { type: "button", onclick: () => selectStruct(OTHER_LOCK_FINDINGS) },
      el("span", { class: "grow" }, el("span", { class: "name" }, "Other lock findings"), el("span", { class: "sub" }, "Locks without a matrix")),
      el("span", { class: "badge hot", title: "Findings" }, String(other.length)),
    );
    structButtons.set(OTHER_LOCK_FINDINGS, button);
    items.push(el("li", null, button));
  }
  for (const m of matrices) {
    const button = el(
      "button",
      { type: "button", onclick: () => selectStruct(m) },
      el("span", { class: "grow" }, el("span", { class: "name" }, m.struct), el("span", { class: "sub" }, shortPackage(m.package))),
      el("span", { class: m.outliers > 0 ? "badge hot" : "badge", title: "Outliers" }, String(m.outliers)),
    );
    structButtons.set(m, button);
    items.push(el("li", null, button));
  }
  if (items.length === 0) {
    const text = state.report.lockMatrices.length === 0 && other.length === 0 ? "No structs with locks." : "No struct matches the filter.";
    items.push(el("li", { class: "empty" }, text));
  }
  $("struct-list").replaceChildren(...items);
  markCurrent(structButtons, state.struct);
}

function selectStruct(matrix) {
  state.struct = matrix;
  closeDrawer(false);
  markCurrent(structButtons, matrix);
  renderMatrix();
}

// worst returns the status of a cell with several accesses.
function worst(cells) {
  return STATUSES.find((s) => cells.some((c) => c.status === s.id)) || STATUSES[STATUSES.length - 1];
}

function renderMatrix() {
  const panel = $("matrix-panel");
  const m = state.struct;
  if (!m) {
    panel.replaceChildren(el("p", { class: "note" }, "Select a struct to see which lock each access holds."));
    return;
  }
  if (m === OTHER_LOCK_FINDINGS) {
    const findings = otherLockFindings();
    if (findings.length === 0) {
      panel.replaceChildren(el("p", { class: "note" }, "No lock findings without a matrix."));
      return;
    }
    panel.replaceChildren(
      el("h2", null, "Other lock findings"),
      el("p", { class: "where" }, `${count(findings.length, "finding")} without a lock matrix`),
      el(
        "section",
        { class: "unplaced" },
        ...findings.map((f) =>
          el(
            "article",
            null,
            f.symbol ? el("h3", null, f.symbol) : null,
            el("p", { class: "where" }, `${f.package} · ${position(f)}:${f.column}`),
            findingHeader(f),
            chainView(f),
          ),
        ),
      ),
    );
    return;
  }
  const head = [
    el("h2", null, m.struct),
    el("p", { class: "where" }, `${m.package} · ${position(m)}`),
  ];
  if (m.skipped) head.push(el("p", { class: "note" }, `No guard inference: ${m.skipped}.`));
  const legend = el(
    "ul",
    { class: "legend" },
    ...STATUSES.map((s) => el("li", null, el("span", { class: `swatch s-${s.id}` }), `${s.mark} ${s.label}`)),
  );

  const table = el("table", { class: "matrix" });
  table.append(
    el(
      "thead",
      null,
      el(
        "tr",
        null,
        el("th", { class: "field", scope: "col" }, "Field"),
        el("th", { scope: "col" }, "Guard"),
        ...m.methods.map((name) => el("th", { scope: "col" }, name)),
      ),
    ),
  );
  const body = el("tbody");
  for (const field of m.fields) {
    const row = el(
      "tr",
      null,
      el("th", { class: "field", scope: "row" }, field.name, " ", el("span", { class: "type", title: field.type }, field.type)),
      field.guard
        ? el("td", { class: "guard" }, `${field.guard} (${field.protected}/${field.total})`)
        : el("td", { class: "guard none" }, "none"),
    );
    for (const method of m.methods) {
      const cells = field.cells.filter((c) => c.method === method);
      const td = el("td", { class: "cell" });
      if (cells.length > 0) {
        const status = worst(cells);
        const text = cells.length > 1 ? `${status.mark}×${cells.length}` : status.mark;
        td.append(
          el(
            "button",
            {
              type: "button",
              class: `s-${status.id}`,
              title: `${method}: ${status.label}`,
              attrs: { "aria-label": `${field.name} in ${method}: ${status.label}, ${cells.length === 1 ? "1 access" : `${cells.length} accesses`}` },
              onclick: () => openDrawer(m, field, method, cells),
            },
            text,
          ),
        );
      }
      row.append(td);
    }
    body.append(row);
  }
  table.append(body);

  // A finding at a call of a helper has no field access, and so no
  // cell. Show these findings above the grid.
  const atCell = (f) => m.fields.some((field) => field.cells.some((c) => samePosition(c, f)));
  const unplaced = structFindings(m).filter((f) => !atCell(f));
  if (unplaced.length > 0) {
    head.push(
      el(
        "section",
        { class: "unplaced" },
        el("h3", null, "Findings at calls"),
        ...unplaced.map((f) => el("article", null, findingHeader(f), chainView(f))),
      ),
    );
  }
  panel.replaceChildren(...head, legend, table);
}

// lockFinding returns the finding of the locks module at an access, if any. A finding
// of an unknown rule can also be about the lock.
function lockFinding(cell) {
  const at = (f) => samePosition(f, cell);
  return findingsOf("locks").find(at) || findingsOf(OTHER).find(at);
}

function openDrawer(matrix, field, method, cells) {
  $("drawer-title").textContent = `${matrix.struct}.${field.name} in ${method}`;
  const body = $("drawer-body");
  body.replaceChildren(
    ...cells.map((cell) => {
      const status = STATUSES.find((s) => s.id === cell.status) || STATUSES[STATUSES.length - 1];
      const facts = el(
        "dl",
        { class: "facts" },
        el("dt", null, "Access"),
        el("dd", null, `${cell.kind} at ${position(cell)}:${cell.column}`),
        el("dt", null, "Status"),
        el("dd", null, status.label + (cell.reason ? ` (${cell.reason})` : "")),
        el("dt", null, "Locks held"),
        el("dd", { class: "mono" }, cell.held || "none"),
      );
      const section = el("section", { class: "access" }, el("h3", { class: `s-${status.id} pill` }, status.label), facts);
      const finding = lockFinding(cell);
      if (finding) {
        section.append(findingHeader(finding), chainView(finding));
        return section;
      }
      if (cell.status === "unlocked" || cell.status === "rlock-write") {
        section.append(el("p", { class: "note" }, "No finding is reported here: the rule is off, or a baseline accepts the finding."));
      }
      section.append(snippetView(cell.file, cell.line));
      return section;
    }),
  );
  if ($("drawer").hidden) drawerOpener = document.activeElement;
  $("drawer").hidden = false;
  $("drawer-close").focus();
}

// The element that had the focus when the drawer opened.
let drawerOpener = null;

// closeDrawer hides the drawer. With restoreFocus, the focus goes back
// to the cell that opened it.
function closeDrawer(restoreFocus) {
  const wasOpen = !$("drawer").hidden;
  $("drawer").hidden = true;
  if (wasOpen && restoreFocus && drawerOpener && drawerOpener.isConnected) drawerOpener.focus();
  drawerOpener = null;
}

// ---- The other tabs: the findings of a module and their evidence chains.

// The properties of a finding that have a filter, with their usual values in the order
// of the menu. The menu shows only the values that the findings have.
const FACETS = [
  { key: "confidence", label: "Confidence", values: ["proven", "likely", "unsupported"] },
  { key: "severity", label: "Severity", values: ["error", "warning"] },
  {
    key: "consequence",
    label: "Consequence",
    values: ["crash", "deadlock", "corruption", "vulnerability", "wrong-result", "leak"],
  },
  { key: "exposure", label: "Exposure", values: ["request-handler", "background", "startup", "command", "library", "test"] },
];

// valuesOf returns the different values that findings have for a property. The values
// in known are first, in that order.
function valuesOf(findings, key, known) {
  const present = new Set(findings.map((f) => f[key]).filter(Boolean));
  return [...known.filter((v) => present.has(v)), ...[...present].filter((v) => !known.includes(v)).sort()];
}

// searchText is the text of a finding that the search examines.
const searchText = (f) =>
  [f.symbol, `${f.file}:${f.line}:${f.column}`, f.message, f.title, f.rule, f.package].filter(Boolean).join("\n").toLowerCase();

// findingView makes the view of a tab that lists findings. The elements of the tab
// have the name of the tab in their id. render shows the findings of the current
// report.
function findingView(tab) {
  const hiddenRules = new Set();
  const wanted = new Map(); // the selected value of each facet, by key
  const buttons = new Map(); // the buttons of the list, by finding
  let selected; // undefined until the first selection, null for no finding

  const all = () => findingsOf(tab);

  // A module can have a hundred rules, so only the rules with findings have a button.
  function renderRules() {
    const findings = all();
    $(`${tab}-filters`).replaceChildren(
      ...valuesOf(findings, "rule", [...state.rules.keys()]).map((rule) => {
        const button = el(
          "button",
          {
            type: "button",
            attrs: { "aria-pressed": String(!hiddenRules.has(rule)) },
            onclick: () => {
              if (hiddenRules.has(rule)) hiddenRules.delete(rule);
              else hiddenRules.add(rule);
              button.setAttribute("aria-pressed", String(!hiddenRules.has(rule)));
              renderList();
            },
          },
          `${rule} ${findings.filter((f) => f.rule === rule).length}`,
        );
        return button;
      }),
    );
  }

  // A menu is useful only if it can remove a finding from the list.
  function renderFacets() {
    const findings = all();
    const menus = [];
    for (const { key, label, values } of FACETS) {
      const options = valuesOf(findings, key, values);
      if (!options.some((v) => findings.some((f) => f[key] !== v))) continue;
      const menu = el(
        "select",
        {
          attrs: { "aria-label": label },
          onchange: () => {
            wanted.set(key, menu.value);
            renderList();
          },
        },
        el("option", { value: "" }, `${label}: all`),
        ...options.map((v) => el("option", { value: v }, `${v} (${findings.filter((f) => f[key] === v).length})`)),
      );
      menus.push(menu);
    }
    $(`${tab}-facets`).replaceChildren(...menus);
  }

  function matches(finding, text) {
    if (hiddenRules.has(finding.rule)) return false;
    for (const [key, value] of wanted) if (value && finding[key] !== value) return false;
    return searchText(finding).includes(text);
  }

  function renderList() {
    const findings = all();
    const text = $(`${tab}-search`).value.trim().toLowerCase();
    const shown = findings.filter((f) => matches(f, text));
    buttons.clear();
    const items = shown.map((f) => {
      const button = el(
        "button",
        { type: "button", onclick: () => select(f) },
        el("span", { class: "grow" }, el("span", { class: "name" }, f.rule), el("span", { class: "sub" }, `${f.symbol} · ${position(f)}`)),
        el("span", { class: `pill ${f.severity}` }, f.severity),
      );
      buttons.set(f, button);
      return el("li", null, button);
    });
    if (items.length === 0) {
      items.push(el("li", { class: "empty" }, findings.length === 0 ? "No findings." : "No finding matches the filters."));
    }
    $(`${tab}-list`).replaceChildren(...items);
    select(shown.includes(selected) ? selected : shown[0] || null);
  }

  function select(finding) {
    markCurrent(buttons, finding);
    // Keep the open cards of the panel if only the list changed.
    if (finding === selected) return;
    selected = finding;
    const panel = $(`${tab}-panel`);
    if (!finding) {
      panel.replaceChildren(el("p", { class: "note" }, "No finding is selected."));
      return;
    }
    panel.replaceChildren(
      el("h2", null, finding.symbol),
      el("p", { class: "where" }, `${finding.package} · ${position(finding)}:${finding.column}`),
      findingHeader(finding),
      chainView(finding),
    );
    panel.scrollTop = 0;
  }

  $(`${tab}-search`).addEventListener("input", renderList);

  return {
    render() {
      $(`count-${tab}`).textContent = String(all().length);
      renderRules();
      renderFacets();
      renderList();
    },
  };
}

// ---- Tabs and start.

const TABS = ["locks", "races", "leaks", "security", "unsafe", OTHER];

const findingViews = TABS.filter((tab) => tab !== "locks").map(findingView);

function selectTab(name) {
  for (const tab of TABS) {
    const selected = tab === name;
    $(`tab-${tab}`).setAttribute("aria-selected", String(selected));
    // Only the selected tab is a tab stop; the arrow keys move
    // between the tabs.
    $(`tab-${tab}`).tabIndex = selected ? 0 : -1;
    $(`view-${tab}`).hidden = !selected;
  }
  closeDrawer(false);
}

// normalize gives every list of the report a value. Go writes an empty
// list as null.
function normalize(report) {
  const matrices = (report.lockMatrices || []).map((m) => ({
    ...m,
    methods: m.methods || [],
    fields: (m.fields || []).map((f) => ({ ...f, cells: f.cells || [] })),
  }));
  // The server knows a finding by its index in the report.
  const findings = (report.findings || []).map((f, index) => ({ ...f, index, evidence: f.evidence || [], fixes: f.fixes || [] }));
  return { findings, lockMatrices: matrices, root: report.root || "" };
}

function render() {
  $("root").textContent = state.report.root;
  $("count-locks").textContent = String(findingsOf("locks").length);

  renderStructList();
  const first = [...state.report.lockMatrices].sort(
    (a, b) => b.outliers - a.outliers || a.struct.localeCompare(b.struct) || a.package.localeCompare(b.package),
  )[0];
  const hasOther = otherLockFindings().length > 0;
  if (first && (first.outliers > 0 || !hasOther)) selectStruct(first);
  else if (hasOther) selectStruct(OTHER_LOCK_FINDINGS);
  else renderMatrix();
  for (const view of findingViews) view.render();
  $(`tab-${OTHER}`).hidden = findingsOf(OTHER).length === 0;
  selectTab(TABS.find((tab) => findingsOf(tab).length > 0) || TABS[0]);
}

async function loadJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`the server answered ${res.status}`);
  return res.json();
}

async function start() {
  for (const tab of TABS) {
    $(`tab-${tab}`).addEventListener("click", () => selectTab(tab));
    $(`tab-${tab}`).addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const shown = TABS.filter((name) => !$(`tab-${name}`).hidden);
      const step = event.key === "ArrowRight" ? 1 : shown.length - 1;
      const other = shown[(shown.indexOf(tab) + step) % shown.length];
      selectTab(other);
      $(`tab-${other}`).focus();
    });
  }
  selectTab(TABS[0]);
  $("struct-search").addEventListener("input", renderStructList);
  $("drawer-close").addEventListener("click", () => closeDrawer(true));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDrawer(true);
  });

  try {
    const [rules, report] = await Promise.all(["/api/rules", "/api/report"].map(loadJSON));
    state.rules = indexRules(rules);
    state.report = normalize(report);
    render();
  } catch (err) {
    $("status").textContent = `The report did not load: ${err.message}`;
    $("status").className = "status error";
    $("status").hidden = false;
    return;
  }
  $("status").hidden = true;
}

start();
