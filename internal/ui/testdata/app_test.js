// Tests of ../static/app.js. "go test" runs them if Node.js is available. They load the
// real page and script into a small model of the DOM, with the answers of the server.
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const read = (name) => fs.readFileSync(path.join(__dirname, "..", "static", name), "utf8");
const script = read("app.js");
const page = read("index.html");

// Element has the part of the DOM interface that app.js uses. A text node is a string.
class Element {
  constructor(tag) {
    Object.assign(this, { tag, className: "", children: [], attributes: {}, listeners: {}, hidden: false, value: "" });
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }
  fire(type, event = {}) {
    for (const listener of this.listeners[type] || []) listener(event);
  }
  append(...nodes) {
    this.children.push(...nodes.map((n) => (n instanceof Element ? n : String(n))));
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }
  focus() {}
  get textContent() {
    return this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
  }
  set textContent(text) {
    this.children = [text];
  }
  // all returns the elements below this one that have a tag, or a class as ".name".
  all(selector) {
    const matches = (e) => (selector[0] === "." ? e.className.split(" ").includes(selector.slice(1)) : e.tag === selector);
    return this.children.filter((c) => c instanceof Element).flatMap((c) => [...(matches(c) ? [c] : []), ...c.all(selector)]);
  }
  querySelector(selector) {
    return this.all(selector)[0] || null;
  }
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

const RULES = {
  leaks: [
    ...Array.from({ length: 98 }, (_, i) => ({ id: `leak-${i}`, summary: `Leak ${i}`, cause: `Cause ${i}.`, fix: `Repair ${i}.` })),
  ],
  locks: [{ id: "lock-rule", summary: "Lock", fix: "Lock it." }],
  races: [{ id: "race-rule", summary: "Race", cause: "Two goroutines.", fix: "Use a mutex." }],
  security: [{ id: "sec-rule", summary: "Sec", fix: "Check it." }],
  unsafe: [{ id: "unsafe-rule", summary: "Unsafe", fix: "Avoid it." }],
};

const finding = (props) => ({
  rule: "race-rule", severity: "error", message: "a message", file: "/mod/a.go", line: 10, column: 5, package: "p", symbol: "F", ...props,
});

// open loads the page with a report. source gives the answers for the source files: a
// status, or an object for the body. requests has the URLs that the page asked for.
async function open(report, source = () => 404) {
  const ids = new Map();
  for (const tag of page.split("<").filter((t) => t.includes(' id="'))) {
    const element = new Element(tag.split(" ")[0]);
    element.hidden = tag.split(">")[0].endsWith(" hidden");
    ids.set(tag.split(' id="')[1].split('"')[0], element);
  }
  const requests = [];
  const document = Object.assign(new Element("document"), {
    createElement: (tag) => new Element(tag),
    getElementById: (id) => ids.get(id) || null,
    activeElement: null,
  });
  const fetch = async (url) => {
    requests.push(url);
    const answer = url === "/api/rules" ? RULES : url === "/api/report" ? { root: "/mod", ...report } : source(url);
    const status = typeof answer === "number" ? answer : 200;
    return { status, ok: status === 200, json: async () => answer };
  };
  vm.runInNewContext(script, { document, fetch, URLSearchParams });
  await settle();
  const $ = (id) => ids.get(id);
  assert.equal($("status").hidden, true, $("status").textContent);
  const selected = () => [...ids.keys()].filter((id) => id.startsWith("tab-") && $(id).attributes["aria-selected"] === "true");
  return { $, requests, selected, names: (tab) => $(`${tab}-list`).all(".sub").map((e) => e.textContent) };
}

test("only the rules with findings have a button", async () => {
  const { $ } = await open({ findings: [finding({ rule: "leak-70" }), finding({ rule: "leak-3" }), finding({ rule: "leak-3", line: 11 })] });
  assert.deepEqual($("leaks-filters").children.map((b) => b.textContent), ["leak-3 2", "leak-70 1"]);
  assert.equal($("races-filters").children.length, 0);
  // A click hides the findings of the rule, and a second click shows them.
  const button = $("leaks-filters").children[0];
  button.fire("click");
  assert.equal(button.attributes["aria-pressed"], "false");
  assert.equal($("leaks-list").all("button").length, 1);
  button.fire("click");
  assert.equal($("leaks-list").all("button").length, 3);
});

test("the first tab with findings is selected", async () => {
  assert.deepEqual((await open({ findings: [finding({ rule: "sec-rule" }), finding({ rule: "leak-1" })] })).selected(), ["tab-leaks"]);
  assert.deepEqual((await open({ findings: [finding({ rule: "lock-rule" }), finding()] })).selected(), ["tab-locks"]);
  assert.deepEqual((await open({ findings: null })).selected(), ["tab-locks"]);
});

test("a finding of an unknown rule has a tab", async () => {
  const known = await open({ findings: [finding()] });
  assert.equal(known.$("tab-other").hidden, true);
  // The arrow keys skip the hidden tab.
  known.$("tab-locks").fire("keydown", { key: "ArrowLeft" });
  assert.deepEqual(known.selected(), ["tab-unsafe"]);

  const { $, selected } = await open({ findings: [finding({ rule: "future-rule", message: "from the future" })] });
  assert.equal($("tab-other").hidden, false);
  assert.equal($("count-other").textContent, "1");
  assert.deepEqual(selected(), ["tab-other"]);
  assert.equal($("other-filters").textContent, "future-rule 1");
  assert.match($("other-panel").textContent, /from the future/);
});

test("search and impact filters", async () => {
  const { $, names } = await open({
    findings: [
      finding({ symbol: "Alpha", confidence: "proven", consequence: "crash", exposure: "test" }),
      finding({ symbol: "Beta", file: "/mod/sub/b.go", severity: "warning", confidence: "likely", consequence: "leak", exposure: "test" }),
      finding({ symbol: "Gamma", message: "Writes a MAP", confidence: "proven", consequence: "odd", exposure: "test" }),
    ],
  });
  const search = (text) => {
    $("races-search").value = text;
    $("races-search").fire("input");
    return names("races").map((n) => n.split(" ")[0]);
  };
  assert.deepEqual(search("alpha"), ["Alpha"]);
  assert.deepEqual(search("sub/b.go:10"), ["Beta"]);
  assert.deepEqual(search(" map "), ["Gamma"]);
  assert.deepEqual(search("nothing"), []);
  assert.match($("races-list").textContent, /No finding matches/);
  assert.match($("races-panel").textContent, /No finding is selected/);
  assert.equal(search("").length, 3);

  // All findings have the same exposure: a menu for it has no use.
  const menus = $("races-facets").children;
  assert.deepEqual(menus.map((m) => m.attributes["aria-label"]), ["Confidence", "Severity", "Consequence"]);
  assert.deepEqual(menus[2].children.map((o) => o.value), ["", "crash", "leak", "odd"]);
  const choose = (menu, value) => {
    menu.value = value;
    menu.fire("change");
    return names("races").map((n) => n.split(" ")[0]);
  };
  assert.deepEqual(choose(menus[0], "proven"), ["Alpha", "Gamma"]);
  assert.deepEqual(choose(menus[2], "crash"), ["Alpha"]);
  assert.deepEqual(choose(menus[1], "warning"), []);
  choose(menus[0], "");
  choose(menus[2], "");
  assert.deepEqual(choose(menus[1], ""), ["Alpha", "Beta", "Gamma"]);
});

test("a filter keeps the panel of the selected finding", async () => {
  const { $ } = await open({ findings: [finding({ symbol: "Alpha" }), finding({ symbol: "Beta" })] });
  const before = $("races-panel").children[0];
  $("races-search").value = "alpha";
  $("races-search").fire("input");
  assert.equal($("races-panel").children[0], before);
});

test("the evidence chain shows the kinds of the steps", async () => {
  const step = (line, label, kind, column = 5) => ({ file: "/mod/a.go", line, column, label, kind });
  const { $, requests } = await open({
    findings: [
      finding({
        evidence: [step(1, "starts"), step(2, "calls f", "call"), step(3, "calls g", "call"), step(4, "written", "conflict"), step(10, "other column", undefined, 9)],
      }),
    ],
  });
  const chain = $("races-panel").querySelector(".chain").children;
  assert.deepEqual(chain.map((li) => li.className), ["", "through", "conflict", "", "conflict"]);
  assert.deepEqual(chain.map((li) => li.querySelector(".num").textContent), ["1", "↳", "2", "3", "4"]);
  assert.deepEqual(chain.map((li) => li.querySelector("details").open === true), [false, false, true, false, true]);
  assert.match(chain[1].textContent, /through 2 callscalls f → calls g/);
  // The step in the line of the finding has another column, so it is not the finding.
  assert.match(chain[4].textContent, /reported here/);
  // Only the open cards ask for source lines.
  const lines = () => requests.filter((u) => u.startsWith("/api/source")).map((u) => new URLSearchParams(u.split("?")[1]).get("line"));
  assert.deepEqual(lines(), ["4", "10"]);
  const card = chain[0].querySelector("details");
  card.open = true;
  card.fire("toggle");
  card.fire("toggle");
  assert.deepEqual(lines(), ["4", "10", "1"]);
});

test("a call at the place of the finding does not hide the finding", async () => {
  const { $ } = await open({ findings: [finding({ evidence: [{ file: "/mod/a.go", line: 10, column: 5, label: "calls f", kind: "call" }] })] });
  assert.deepEqual($("races-panel").querySelector(".chain").children.map((li) => li.className), ["through", "conflict"]);
});

test("a file outside the module has a clear note", async () => {
  const { $ } = await open({ findings: [finding()] }, () => 403);
  assert.match($("races-panel").querySelector(".snippet").textContent, /not a Go file inside the analyzed module/);
  const missing = await open({ findings: [finding()] }, () => 404);
  assert.match(missing.$("races-panel").querySelector(".snippet").textContent, /not available \(404\)/);
});

test("the panel shows how to fix a finding", async () => {
  const { $, requests } = await open(
    { findings: [finding({ rule: "leak-1" }), finding({ fixes: [{ message: "move it", edits: [] }] })] },
    (url) =>
      url.startsWith("/api/fix")
        ? [{ file: "a.go", oldLine: 3, newLine: 4, before: ["\told <b>"], after: ["\tnew", "\tmore"] }]
        : 404,
  );
  const guidance = $("races-panel").querySelector(".guidance");
  assert.match(guidance.textContent, /RaceTwo goroutines\.How to fix: Use a mutex\.Suggested fix: move it/);
  // The server finds the fix with the index in the report, not in the tab.
  assert.ok(requests.includes("/api/fix?finding=1&fix=0"), requests.join(" "));
  const diff = guidance.querySelector(".diff");
  assert.deepEqual(diff.all(".row").map((r) => r.textContent), ["a.go", "3-\told <b>", "4+\tnew", "5+\tmore"]);
  assert.match($("leaks-panel").querySelector(".guidance").textContent, /Leak 1Cause 1\.How to fix: Repair 1\./);
});
