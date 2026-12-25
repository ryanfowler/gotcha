// The gotcha inspection UI. It reads the report from /api/report and
// source lines from /api/source. All text from the report goes into the
// page as text nodes, never as HTML.
"use strict";

const LOCK_RULES = [
  "unlocked-field-access",
  "unlocked-access-outlier",
  "write-under-rlock",
  "protected-data",
  "self-deadlock",
  "lock-order-inversion",
  "wait-with-lock",
  "lost-map-entry",
  "unlocked-conn-write",
  "mismatched-unlock",
  "double-unlock",
  "missing-unlock",
  "cond-wait-unlocked",
  "map-use-after-unlock",
];
const LEAK_RULES = [
  "wildcard-credentials",
  "goroutine-leak",
  "missing-signal",
  "shutdown-without-wait",
  "request-use-after-return",
  "http-body-leak",
  "resource-leak",
  "use-before-error-check",
  "use-after-error",
  "use-after-cancel",
  "ended-context",
  "reply-after-error",
  "header-after-reply",
  "unchecked-iteration-error",
  "unchecked-commit-error",
  "stale-error-check",
  "nil-error-return",
  "nil-error-use",
  "shadowed-error",
  "lost-once-error",
  "unflushed-writer",
  "missing-truncate",
  "transport-per-call",
  "short-read",
  "wait-before-read",
  "spin-after-done",
  "busy-wait",
  "unclosed-pipe",
  "drained-reader",
  "wait-before-receive",
  "count-after-offset",
  "ignored-zero-field",
  "wrong-token-key",
  "early-env-read",
  "middleware-without-abort",
  "reply-after-bind",
  "target-without-pointer",
  "empty-json",
  "fatal-in-handler",
  "wrong-address",
  "mixed-time-units",
  "no-content-body",
  "ignored-tag-option",
  "error-as-json",
  "recursive-glob",
  "untrimmed-line",
  "wrong-letter-case",
  "write-to-read-only-file",
  "refused-command",
  "local-time-as-utc",
  "useless-count",
  "joined-url",
  "shell-syntax",
  "sql-count",
  "impossible-not-found",
  "lost-buffer",
  "endless-marshal",
  "unparsed-flag",
  "useless-recover",
  "unhashed-data",
  "chained-context",
  "swapped-arguments",
  "range-variable-change",
  "fresh-error-compare",
  "closed-result",
  "stuck-flag",
  "unreleased-slot",
  "nil-map-write",
  "unchecked-walk-error",
  "failed-retry",
  "nil-result-use",
  "wrapped-error-test",
  "duration-product",
  "unchecked-search",
  "index-past-check",
  "inverted-guard",
  "always-true-check",
  "command-with-arguments",
  "swapped-error-target",
  "random-misses-last",
  "lost-fraction",
  "other-slice-sort",
  "copy-to-empty",
  "append-after-zeros",
  "decimal-file-mode",
  "time-layout",
  "trim-cutset",
  "unitless-duration",
  "deferred-nil-error",
  "lost-result",
  "lost-field-write",
  "atomic-check-then-set",
  "overwritten-element",
  "removal-in-loop",
  "typed-nil-error",
  "lost-deferred-error",
  "outside-transaction",
  "defer-in-loop",
];

const SECURITY_RULES = [
  "constant-iv",
  "wrong-token-time",
  "insecure-none-cookie",
  "reflected-origin",
  "predictable-secret",
  "weak-password-hash",
  "plain-password",
  "request-in-html",
  "archive-path-escape",
  "timing-mac-compare",
  "constant-token-key",
  "request-in-redirect",
  "request-in-command",
  "request-in-path",
  "request-in-sql",
];

const UNSAFE_RULES = [
  "uintptr-safepoint",
  "unsafe-align",
  "readonly-mutation",
  "legacy-header",
  "atomic-align-32",
  "cgo-nested-ptr",
];
const RACE_RULES = [
  "goroutine-race",
  "request-race",
  "lazy-init-race",
  "close-send-race",
  "double-close",
  "send-after-close",
  "pool-use-after-put",
  "pool-put-after-failed-request",
  "write-through-shallow-copy",
  "append-to-package-slice",
  "mixed-atomic-access",
  "test-use-after-end",
  "test-fatal-in-goroutine",
  "wg-add-in-goroutine",
  "wg-add-after-go",
];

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
  report: { findings: [], lockMatrices: [], root: "" },
  struct: null, // the selected lock matrix, or OTHER_LOCK_FINDINGS
};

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

const position = (p) => `${relPath(p.file)}:${p.line}`;
const shortPackage = (path) => path.split("/").slice(-2).join("/");

// ---- Source snippets.

const snippets = new Map();

// loadSnippet returns the lines around a position. It asks the server
// once for each position.
function loadSnippet(file, line) {
  const key = `${file}:${line}`;
  if (!snippets.has(key)) {
    const query = new URLSearchParams({ file, line: String(line), context: "6" });
    const request = fetch(`/api/source?${query}`).then((res) => {
      if (!res.ok) throw new Error(`the source is not available (${res.status})`);
      return res.json();
    });
    snippets.set(key, request);
    // Do not keep a failure: the next request can succeed.
    request.catch(() => snippets.delete(key));
  }
  return snippets.get(key);
}

// snippetView returns an element that shows the source at a position as
// soon as it arrives.
function snippetView(file, line) {
  const note = (text) => el("span", { class: "row" }, el("span", { class: "no" }), el("span", { class: "text" }, text));
  const pre = el("pre", { class: "snippet" }, note("Loading…"));
  loadSnippet(file, line).then(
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
    (err) => pre.replaceChildren(note(err.message)),
  );
  return pre;
}

// chainView returns the evidence chain of a finding as numbered step
// cards. A card shows its source lines when the user opens it. The last
// card is the place of the finding itself.
function chainView(finding) {
  const steps = (finding.evidence || []).map((e) => ({ ...e }));
  const atFinding = (s) => s.file === finding.file && s.line === finding.line;
  if (!steps.some(atFinding)) {
    steps.push({ file: finding.file, line: finding.line, column: finding.column, label: "reported here" });
  }
  const list = el("ol", { class: "chain" });
  steps.forEach((step, i) => {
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
    // Read the source only when the card opens.
    details.addEventListener("toggle", () => {
      if (details.open && !details.querySelector("pre")) details.append(snippetView(step.file, step.line));
    });
    const last = i === steps.length - 1;
    if (last) details.open = true;
    list.append(el("li", { class: last ? "final" : "" }, el("span", { class: "num" }, String(i + 1)), details));
    if (last) details.append(snippetView(step.file, step.line));
  });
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

const structFindings = (m) =>
  state.report.findings.filter((f) => LOCK_RULES.includes(f.rule) && f.struct === m.struct && f.package === m.package);

const otherLockFindings = () =>
  state.report.findings.filter(
    (f) => LOCK_RULES.includes(f.rule) && !state.report.lockMatrices.some((m) => m.struct === f.struct && m.package === f.package),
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
      el("p", { class: "where" }, `${findings.length} ${findings.length === 1 ? "finding" : "findings"} without a lock matrix`),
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
  const atCell = (f) =>
    m.fields.some((field) => field.cells.some((c) => c.file === f.file && c.line === f.line && c.column === f.column));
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

// lockFinding returns the finding of the locks module at an access, if any.
function lockFinding(cell) {
  return state.report.findings.find(
    (f) => LOCK_RULES.includes(f.rule) && f.file === cell.file && f.line === cell.line && f.column === cell.column,
  );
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

// ---- Tabs 2 and 3: the findings of a module and their evidence chains.

// findingView makes the view of a tab that lists the findings of some
// rules. The elements of the tab have the name of the tab in their id.
// render shows the findings of the current report.
function findingView(tab, rules) {
  const shownRules = new Set(rules);
  const buttons = new Map(); // the buttons of the list, by finding
  let selected = null;

  const all = () => state.report.findings.filter((f) => rules.includes(f.rule));

  function renderFilters() {
    const findings = all();
    $(`${tab}-filters`).replaceChildren(
      ...rules.map((rule) => {
        const count = findings.filter((f) => f.rule === rule).length;
        const button = el(
          "button",
          {
            type: "button",
            attrs: { "aria-pressed": String(shownRules.has(rule)) },
            onclick: () => {
              if (shownRules.has(rule)) shownRules.delete(rule);
              else shownRules.add(rule);
              button.setAttribute("aria-pressed", String(shownRules.has(rule)));
              renderList();
            },
          },
          `${rule} ${count}`,
        );
        return button;
      }),
    );
  }

  function renderList() {
    const shown = all().filter((f) => shownRules.has(f.rule));
    if (!shown.includes(selected)) selected = shown[0] || null;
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
    if (items.length === 0) items.push(el("li", { class: "empty" }, "No findings for the selected rules."));
    $(`${tab}-list`).replaceChildren(...items);
    select(selected);
  }

  function select(finding) {
    selected = finding;
    markCurrent(buttons, finding);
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
  }

  return {
    render() {
      $(`count-${tab}`).textContent = String(all().length);
      renderFilters();
      renderList();
    },
  };
}

const findingViews = [
  findingView("unsafe", UNSAFE_RULES),
  findingView("races", RACE_RULES),
  findingView("leaks", LEAK_RULES),
  findingView("security", SECURITY_RULES),
];

// ---- Tabs and start.

const TABS = ["locks", "races", "leaks", "security", "unsafe"];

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
  const findings = (report.findings || []).map((f) => ({ ...f, evidence: f.evidence || [] }));
  return { findings, lockMatrices: matrices, root: report.root || "" };
}

function render() {
  $("root").textContent = state.report.root;
  $("count-locks").textContent = String(state.report.findings.filter((f) => LOCK_RULES.includes(f.rule)).length);

  renderStructList();
  const first = [...state.report.lockMatrices].sort(
    (a, b) => b.outliers - a.outliers || a.struct.localeCompare(b.struct) || a.package.localeCompare(b.package),
  )[0];
  const hasOther = otherLockFindings().length > 0;
  if (first && (first.outliers > 0 || !hasOther)) selectStruct(first);
  else if (hasOther) selectStruct(OTHER_LOCK_FINDINGS);
  else renderMatrix();
  for (const view of findingViews) view.render();
}

async function start() {
  for (const tab of TABS) {
    $(`tab-${tab}`).addEventListener("click", () => selectTab(tab));
    $(`tab-${tab}`).addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const step = event.key === "ArrowRight" ? 1 : TABS.length - 1;
      const other = TABS[(TABS.indexOf(tab) + step) % TABS.length];
      selectTab(other);
      $(`tab-${other}`).focus();
    });
  }
  selectTab("locks");
  $("struct-search").addEventListener("input", renderStructList);
  $("drawer-close").addEventListener("click", () => closeDrawer(true));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDrawer(true);
  });

  try {
    const res = await fetch("/api/report");
    if (!res.ok) throw new Error(`the server answered ${res.status}`);
    state.report = normalize(await res.json());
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
