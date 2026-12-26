// All model and snapshot text is rendered with textContent, never innerHTML,
// because it can contain attacker-controlled strings from a snapshot.
const $ = (sel) => document.querySelector(sel);
const state = { snapshotMode: null, snapshot: null, canChat: false, me: null };
const GENERAL_LABEL = "General answer, not from the indexed standards. Verify before relying on it.";
const PROVIDER_NAMES = { google: "Sign in with Google", github: "Sign in with GitHub" };
const MARKER = /\[([a-z0-9][a-z0-9-]*:[^\[\]\s]+:\d+)\]/g;

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function addMessage(kind, text) {
  const examples = $("#examples");
  if (examples) examples.remove();
  const node = el("div", { class: `msg ${kind}` }, text);
  $("#messages").append(node);
  node.scrollIntoView({ behavior: "smooth", block: "end" });
  return node;
}

// --- answer rendering ----------------------------------------------------------
// A small Markdown subset (headings, lists, bold, italic, inline code, code blocks,
// paragraphs) built with DOM nodes and textContent only: model text never reaches
// innerHTML. Citation markers [source:control:n] become numbered links to the sources.

const INLINE = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\s][^*\n]*\*|\[[a-z0-9][a-z0-9-]*:[^\[\]\s]+:\d+\])/g;

function inline(parent, text, refs) {
  let last = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > last) parent.append(document.createTextNode(text.slice(last, m.index)));
    const t = m[0];
    if (t.startsWith("**")) parent.append(el("strong", {}, t.slice(2, -2)));
    else if (t.startsWith("`")) parent.append(el("code", { class: "inline" }, t.slice(1, -1)));
    else if (t.startsWith("[")) {
      const n = refs.findIndex((r) => r.id === t.slice(1, -1)) + 1;
      if (n > 0) {
        // The link is the source itself (its page, or the cited sentence), so a copied
        // answer, a new tab or a middle click opens the source; a plain click opens the
        // citation drawer with the quote and the same link.
        const href = refs[n - 1].link;
        const attrs = { class: "ref", title: t.slice(1, -1) };
        if (href) Object.assign(attrs, { href, target: "_blank", rel: "noopener noreferrer" });
        else Object.assign(attrs, { role: "button", tabindex: "0" });
        const a = el("a", attrs, String(n));
        const open = (e) => {
          if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          const row = a.closest(".answer")?.querySelector(`.cite-row[data-n="${n}"]`);
          if (row) row.click();
        };
        a.addEventListener("click", open);
        if (!href) a.addEventListener("keydown", (e) => e.key === "Enter" && open(e));
        parent.append(a);
      }
    } else parent.append(el("em", {}, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
}

// Answers cached before the server cleaned emphasised markers ([**id**], **[id]**).
const MARKER_ID = "[a-z0-9][a-z0-9-]*:[^\\[\\]\\s*`]+:\\d+";
const EMPH_IN = new RegExp(`\\[\\s*(\\*\\*|\\*|\`)(${MARKER_ID})\\1\\s*\\]`, "g");
const EMPH_OUT = new RegExp(`(\\*\\*|\\*|\`)((?:\\[${MARKER_ID}\\])+)\\1`, "g");

function renderMarkdown(text, refs) {
  text = text.replace(EMPH_IN, "[$2]").replace(EMPH_OUT, "$2");
  const root = el("div", { class: "md" });
  const lines = text.replace(/\r/g, "").split("\n");
  let para = [];
  let list = null; // {node, ordered, indent}
  let sub = null;
  const flush = () => {
    if (para.length) {
      const p = el("p");
      inline(p, para.join(" "), refs);
      root.append(p);
      para = [];
    }
  };
  const endList = () => {
    list = null;
    sub = null;
  };
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.trim().startsWith("```")) {
      flush();
      endList();
      const code = [];
      for (i++; i < lines.length && !lines[i].trim().startsWith("```"); i++) code.push(lines[i]);
      root.append(el("pre", {}, code.join("\n")));
      continue;
    }
    if (!raw.trim()) {
      flush();
      continue;
    }
    const h = raw.match(/^\s*(#{1,4})\s+(.*)$/);
    if (h) {
      flush();
      endList();
      const node = el(h[1].length <= 2 ? "h3" : "h4");
      inline(node, h[2].replace(/\*\*/g, ""), refs);
      root.append(node);
      continue;
    }
    const li = raw.match(/^(\s*)([*\-•]|\d+[.)])\s+(.*)$/);
    if (li) {
      flush();
      const indent = li[1].replace(/\t/g, "    ").length;
      const ordered = /\d/.test(li[2]);
      if (list && indent > list.indent) {
        if (!sub || sub.ordered !== ordered) {
          sub = { node: el(ordered ? "ol" : "ul"), ordered };
          (list.node.lastElementChild || list.node).append(sub.node);
        }
        const item = el("li");
        inline(item, li[3], refs);
        sub.node.append(item);
        continue;
      }
      if (!list || list.ordered !== ordered) {
        list = { node: el(ordered ? "ol" : "ul"), ordered, indent };
        if (ordered) {
          const start = parseInt(li[2], 10);
          if (start > 1) list.node.setAttribute("start", String(start));
        }
        root.append(list.node);
      }
      sub = null;
      const item = el("li");
      inline(item, li[3], refs);
      list.node.append(item);
      continue;
    }
    if (list && /^\s{2,}\S/.test(raw)) {
      // continuation of the previous list item
      const target = (sub && sub.node.lastElementChild) || list.node.lastElementChild;
      target.append(document.createTextNode(" "));
      inline(target, raw.trim(), refs);
      continue;
    }
    endList();
    para.push(raw.trim());
  }
  flush();
  return root;
}

function sourceName(id) {
  return (
    {
      "nist-800-53r5": "NIST SP 800-53",
      "pci-dss-v4": "PCI DSS v4",
      "rbi-itgrcap": "RBI IT Governance",
      "gcp-security": "Google Cloud security",
      "rbi-ppi": "RBI PPI Directions",
      "rbi-pa": "RBI Payment Aggregator Directions",
      "rbi-dpsc": "RBI Digital Payment Security Controls",
      "rbi-pso-cyber": "RBI Cyber Resilience (non-bank PSOs)",
      "npci-upi": "NPCI UPI",
      "netc-fastag": "NETC FASTag",
      doc: "Your document",
      "nist-crosswalk": "NIST crosswalk",
    }[id] || id
  );
}

// The cited passage, with the sentence that supports the answer marked (text nodes only).
function quoteNode(quote, highlight) {
  const q = el("blockquote");
  const at = highlight ? quote.indexOf(highlight) : -1;
  if (at < 0) {
    q.textContent = quote;
    return q;
  }
  q.append(document.createTextNode(quote.slice(0, at)));
  q.append(el("mark", { class: "support", title: "Supports the answer" }, highlight));
  q.append(document.createTextNode(quote.slice(at + highlight.length)));
  return q;
}

function answerNode(data) {
  const node = el("div", { class: "msg bot answer" });
  let text = data.text;
  if (text.startsWith(GENERAL_LABEL)) {
    node.append(el("div", { class: "badge-general" }, GENERAL_LABEL));
    text = text.slice(GENERAL_LABEL.length).trim();
  }
  const refs = data.citations.map((c) => ({ id: c.chunk_id, link: citationLink(c) }));
  node.append(renderMarkdown(text, refs));

  if (data.citations.length) {
    node.append(el("div", { class: "cites-title" }, `Sources (${data.citations.length})`));
    const list = el("div", { class: "cites" });
    data.citations.forEach((c, i) => {
      const row = el("button", { class: "cite-row", type: "button", "data-n": String(i + 1) });
      row.append(el("span", { class: "cite-n" }, String(i + 1)));
      row.append(el("span", { class: "cite-src" }, sourceName(c.source_id)));
      if (c.control_id) row.append(el("span", { class: "cite-ctl" }, c.control_id));
      row.append(el("span", { class: "cite-go", "aria-hidden": "true" }, "›"));
      row.addEventListener("click", () =>
        openInspector(`Source [${i + 1}]`, citationNodes(c, data.crosswalk)),
      );
      list.append(row);
    });
    node.append(list);
  }
  return node;
}

function renderAnswer(data) {
  const node = answerNode(data);
  const llm = (data.trace || []).filter((t) => t.type === "llm" && t.model);
  const model = llm.length ? ` · ${llm[llm.length - 1].model}` : "";
  const cached = data.cached ? " · cached answer (did not use your daily limit)" : "";
  node.append(el("div", { class: "meta" }, `${model.replace(" · ", "")}${cached}`.trim() || " "));
  node.lastChild.title = `request ${data.request_id}`;
  const examples = $("#examples");
  if (examples) examples.remove();
  $("#messages").append(node);
  node.scrollIntoView({ behavior: "smooth", block: "end" });
  return node;
}

// "Maps to" pills from NIST's published crosswalks (CSF 2.0, ISO/IEC 27001:2022).
function crosswalkNode(entry) {
  const pills = [
    ...entry.csf.map((id) => `CSF 2.0 ${id}`),
    ...entry.iso.map((id) => `ISO 27001:2022 ${id}`),
  ];
  if (!pills.length) return null;
  const node = el("div", {
    class: "crosswalk",
    title: "From NIST's published mappings for SP 800-53 Rev. 5",
  });
  node.append(el("span", {}, `${entry.control}${entry.via ? ` (via ${entry.via})` : ""} maps to`));
  for (const p of pills) node.append(el("span", { class: "xw-pill" }, p));
  return node;
}

// --- inspector drawer: one citation or one finding, with its details ------------
let inspectorReturn = null;

function openInspector(title, nodes) {
  const drawer = $("#inspector");
  inspectorReturn = document.activeElement;
  $("#inspector-title").textContent = title;
  $("#inspector-body").replaceChildren(...nodes.filter(Boolean));
  drawer.hidden = false;
  requestAnimationFrame(() => drawer.classList.add("open"));
  $("#inspector-close").focus();
}

function closeInspector() {
  const drawer = $("#inspector");
  if (drawer.hidden) return;
  drawer.classList.remove("open");
  drawer.hidden = true;
  if (inspectorReturn && document.contains(inspectorReturn)) inspectorReturn.focus();
}

$("#inspector-close").addEventListener("click", closeInspector);

// Answers cached before citations carried a link fall back to the document URL.
function citationLink(c) {
  const url = c.link || c.url || "";
  return /^https?:\/\//.test(url) ? url : "";
}

function citationNodes(c, crosswalk) {
  const meta = [sourceName(c.source_id), c.control_id].filter(Boolean).join(" · ");
  const cw = c.source_id.startsWith("nist-800-53") && crosswalk?.[c.control_id];
  const nodes = [el("div", { class: "meta-line" }, meta), quoteNode(c.quote, c.highlight)];
  if (c.highlight) nodes.push(el("div", { class: "meta-line" }, "Marked: the sentence that supports the answer."));
  if (cw) nodes.push(crosswalkNode(cw));
  const link = citationLink(c);
  const label = c.page ? `Open source at page ${c.page} ↗` : "Open source ↗";
  if (link) nodes.push(el("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, label));
  return nodes;
}

function findingNodes(f, fix, crosswalk) {
  const nodes = [
    el("div", { class: `meta-line sev ${f.severity}` }, `${f.severity} severity · ${f.rule_id}`),
    f.title ? el("div", { class: "meta-line" }, f.title) : null,
    el("div", {}, f.detail),
    f.same_as ? el("div", { class: "meta-line" }, `Tests the same thing as rule ${f.same_as}.`) : null,
    f.url && /^https:\/\//.test(f.url)
      ? el("a", { href: f.url, target: "_blank", rel: "noopener noreferrer" }, "Check documentation ↗")
      : null,
    el("h3", {}, "Controls"),
    el("div", { class: "meta-line" }, f.control_ids.join(", ") || "Not mapped to a framework yet"),
  ];
  for (const id of f.control_ids) {
    const node = crosswalk?.[id] && crosswalkNode(crosswalk[id]);
    if (node) nodes.push(node);
  }
  if (fix) {
    const head = el("div", { class: "fix-head" });
    head.append(el("h3", {}, "Draft Terraform fix"));
    const copy = el("button", { class: "secondary", type: "button" }, "Copy HCL");
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(fix.terraform);
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy failed";
      }
      setTimeout(() => (copy.textContent = "Copy HCL"), 1500);
    });
    head.append(copy);
    nodes.push(head, el("p", {}, fix.explanation), el("pre", {}, fix.terraform));
    nodes.push(el("div", { class: "meta-line" }, "A draft for review: nothing is applied."));
  }
  return nodes;
}

function renderFindings(data) {
  const tbody = $("#findings-table tbody");
  tbody.replaceChildren();
  const fixes = new Map(data.fixes.map((f) => [`${f.rule_id}|${f.resource}`, f]));
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of data.findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    const fix = fixes.get(`${f.rule_id}|${f.resource}`);
    const row = el("tr", { class: "finding-row", tabindex: "0", "aria-label": `${f.rule_id} on ${f.resource}: open details` });
    row.append(el("td", { class: `sev ${f.severity}` }, f.severity));
    row.append(el("td", {}, f.rule_id));
    const res = el("td");
    res.append(el("div", {}, f.resource));
    res.append(el("div", { class: "meta" }, f.detail));
    row.append(res);
    row.append(el("td", {}, f.control_ids.join(", ")));
    const open = () => openInspector(`${f.rule_id} · ${f.resource}`, findingNodes(f, fix, data.crosswalk));
    row.addEventListener("click", open);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
      }
    });
    tbody.append(row);
  }
  const summary = $("#sev-summary");
  summary.replaceChildren(
    ...["high", "medium", "low"]
      .filter((s) => counts[s])
      .map((s) => el("span", { class: `pill ${s}` }, `${counts[s]} ${s}`)),
  );
  summary.hidden = data.findings.length === 0;
  $("#findings-count").textContent = `(${data.findings.length})`;
  $("#findings-table").hidden = data.findings.length === 0;
  $("#findings-empty").textContent = data.findings.length
    ? "Click a finding for its controls, NIST crosswalks and draft fix."
    : `No misconfigurations found in ${data.project_id}.`;
}

async function errorText(resp) {
  try {
    const body = await resp.json();
    return typeof body.detail === "string" ? body.detail : `Request failed (${resp.status})`;
  } catch {
    return `Request failed (${resp.status})`;
  }
}

async function runAudit(formData) {
  const resp = await fetch("/api/audit", { method: "POST", body: formData });
  if (!resp.ok) throw new Error(await errorText(resp));
  const data = await resp.json();
  renderFindings(data);
  return data;
}

function setSnapshotLabel(text) {
  const label = $("#snapshot-label");
  label.textContent = text;
  label.className = "pill on";
}

$("#demo-btn").addEventListener("click", async () => {
  const fd = new FormData();
  fd.append("use_demo_snapshot", "true");
  try {
    await runAudit(fd);
    state.snapshotMode = "demo";
    state.snapshot = null;
    setSnapshotLabel("Demo snapshot: demo-payments-prod");
  } catch (e) {
    addMessage("error", e.message);
  }
});

$("#upload-btn").addEventListener("click", (event) => {
  if (!state.canChat) {
    event.preventDefault();
    addMessage("error", "Sign in and get approved to audit your own snapshot. The demo audit is open to everyone.");
  }
});

async function uploadSnapshot(file) {
  if (!state.canChat) {
    addMessage("error", "Sign in and get approved to audit your own snapshot. The demo audit is open to everyone.");
    return;
  }
  const fd = new FormData();
  fd.append("file", file);
  try {
    // The server converts terraform show -json and Cloud Asset exports; chat uses its form.
    state.snapshot = (await runAudit(fd)).snapshot;
    state.snapshotMode = "upload";
    setSnapshotLabel(`Uploaded: ${file.name}`);
  } catch (e) {
    addMessage("error", e.message);
  }
}

$("#file-input").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (file) await uploadSnapshot(file);
  event.target.value = "";
});

// Drop a snapshot or export on the Findings panel.
{
  const panel = $(".panel.findings");
  let depth = 0;
  panel.addEventListener("dragenter", (e) => {
    if (![...(e.dataTransfer?.types || [])].includes("Files")) return;
    e.preventDefault();
    depth += 1;
    panel.classList.add("dropping");
  });
  panel.addEventListener("dragover", (e) => {
    if ([...(e.dataTransfer?.types || [])].includes("Files")) e.preventDefault();
  });
  panel.addEventListener("dragleave", () => {
    depth = Math.max(0, depth - 1);
    if (!depth) panel.classList.remove("dropping");
  });
  panel.addEventListener("drop", (e) => {
    e.preventDefault();
    depth = 0;
    panel.classList.remove("dropping");
    const file = e.dataTransfer?.files?.[0];
    if (file) uploadSnapshot(file);
  });
}

// --- theme, shortcuts and the evaluated badge ------------------------------------
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $("#theme-btn").textContent = theme === "dark" ? "Light" : "Dark";
}

{
  let saved = null;
  try {
    saved = localStorage.getItem("theme");
  } catch {
    // storage blocked: follow the OS
  }
  const dark = window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  applyTheme(saved || (dark ? "dark" : "light"));
  $("#theme-btn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      localStorage.setItem("theme", next);
    } catch {
      // not remembered; fine
    }
  });
}

document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    $("#question").focus();
  } else if (e.key === "Escape") {
    closeInspector();
  }
});

(async () => {
  try {
    const resp = await fetch("/api/quality");
    if (!resp.ok) return;
    const q = await resp.json();
    const pct = (v) => (typeof v === "number" ? `${Math.round(v * 100)}%` : "n/a");
    const box = $("#quality");
    box.replaceChildren(document.createTextNode("Evaluated on a golden set: "));
    const parts = [
      ["recall@5", pct(q.recall_at_5)],
      ["faithfulness", pct(q.faithfulness)],
      ["refuses unknowns", pct(q.refuses_unanswerable)],
      ["injection tests", `${q.injection_passed}/${q.injection_total}`],
    ];
    parts.forEach(([label, value], i) => {
      if (i) box.append(document.createTextNode(" · "));
      box.append(document.createTextNode(`${label} `), el("strong", {}, value));
    });
    if (q.run) box.title = `Last evaluation run: ${q.run}`;
    box.hidden = false;
  } catch {
    // the badge is optional
  }
})();

document.querySelectorAll(".chip").forEach((chip) =>
  chip.addEventListener("click", () => {
    $("#question").value = chip.textContent;
    $("#question").focus();
  }),
);

$("#question").addEventListener("input", (e) => {
  const t = e.target;
  t.style.height = "auto";
  t.style.height = `${Math.min(t.scrollHeight, 160)}px`;
});

$("#question").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    $("#chat-form").requestSubmit();
  }
});

$("#chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const question = $("#question").value.trim();
  if (!question) return;
  if (!state.canChat) {
    addMessage("error", "Sign in and get approved to ask the live agent. The examples above are free to read.");
    return;
  }
  const body = { question };
  if (state.snapshotMode === "demo") body.use_demo_snapshot = true;
  if (state.snapshotMode === "upload") body.snapshot = state.snapshot;

  addMessage("user", question);
  $("#question").value = "";
  const typing = el("div", { class: "msg bot typing", "aria-label": "Thinking" });
  typing.append(el("span"), el("span"), el("span"));
  $("#messages").append(typing);
  typing.scrollIntoView({ behavior: "smooth", block: "end" });
  const button = $("#ask-btn");
  button.disabled = true;
  button.textContent = "Thinking…";
  const status = el("span", { class: "typing-status" });
  typing.append(status);
  const started = performance.now();
  const steps = [];
  try {
    const data = await streamChat(body, (text) => {
      status.textContent = text + "…";
      steps.push({ text, at: performance.now() - started });
      window.dispatchEvent(new CustomEvent("cra:step", { detail: text }));
    });
    const node = renderAnswer(data);
    if (steps.length) node.append(traceNode(steps, performance.now() - started));
    if (data.remaining !== null && data.remaining !== undefined) setQuota(data.remaining);
    if (data.findings.length) renderFindings({ ...data, project_id: "" });
  } catch (e) {
    addMessage("error", e.message);
  } finally {
    typing.remove();
    button.disabled = false;
    button.textContent = "Ask";
  }
});

// --- sign-in, access request and status ---------------------------------------

function banner(kind, text) {
  const node = el("div", { class: `banner ${kind}` }, text);
  $("#banners").append(node);
  return node;
}

function setQuota(remaining) {
  const pill = $("#quota");
  const limit = state.me?.user?.daily_limit;
  pill.hidden = remaining === null || remaining === undefined;
  pill.textContent = `${remaining} of ${limit} questions left today`;
}

function renderAccount(me) {
  const box = $("#account");
  box.replaceChildren();
  if (!me.user) return;
  if (me.user.avatar_url) box.append(el("img", { src: me.user.avatar_url, alt: "" }));
  box.append(el("span", {}, me.user.name));
  const out = el("button", { class: "secondary", type: "button" }, "Sign out");
  out.addEventListener("click", async () => {
    await fetch("/auth/logout", { method: "POST" });
    location.reload();
  });
  box.append(out);
}

function signInPanel(me) {
  const panel = $("#access");
  panel.append(el("h2", {}, "Use the live agent"));
  panel.append(
    el(
      "p",
      { class: "summary" },
      "This is a free, personal research project by one person, not a company service. " +
        "Answers are AI-generated research aids, not legal, audit or compliance advice. " +
        "It is provided as-is, may be slow or unavailable, and can change or stop at any time. " +
        "Sign in, tell us briefly why you want access, and the owner approves requests by hand.",
    ),
  );
  const label = el("label", { class: "consent" });
  const box = el("input", { type: "checkbox", id: "consent" });
  label.append(box);
  const text = el("span");
  text.append(document.createTextNode("I am 18 or older and agree to the "));
  text.append(el("a", { href: "/terms", target: "_blank" }, "Terms"));
  text.append(document.createTextNode(" and "));
  text.append(el("a", { href: "/privacy", target: "_blank" }, "Privacy Policy"));
  text.append(document.createTextNode("."));
  label.append(text);
  panel.append(label);
  const providers = el("div", { class: "providers" });
  const links = me.providers.map((p) => {
    const a = el(
      "a",
      { class: "button", href: `/auth/${p}/login?accept=${encodeURIComponent(me.terms_version)}`, "aria-disabled": "true" },
      PROVIDER_NAMES[p] || `Sign in with ${p}`,
    );
    providers.append(a);
    return a;
  });
  box.addEventListener("change", () =>
    links.forEach((a) => a.setAttribute("aria-disabled", box.checked ? "false" : "true")),
  );
  panel.append(providers);
}

function requestPanel(me) {
  const panel = $("#access");
  panel.append(el("h2", {}, "Request access"));
  panel.append(el("p", {}, `Signed in as ${me.user.email}. Tell the owner a little about you; you will get an email when it is decided.`));
  const form = el("form", { class: "request-form" });
  const field = (name, label, tag = "input", attrs = {}) => {
    form.append(el("label", { for: name }, label));
    const input = el(tag, { id: name, name, required: "", ...attrs });
    form.append(input);
  };
  field("company", "Company or college", "input", { maxlength: "100" });
  field("role", "Role", "input", { maxlength: "100" });
  field("purpose", "Why do you want access? (20 to 500 characters)", "textarea", {
    minlength: "20", maxlength: "500", rows: "3",
  });
  const submit = el("button", { type: "submit" }, "Send request");
  form.append(submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    const body = Object.fromEntries(new FormData(form).entries());
    const resp = await fetch("/api/access-request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (resp.ok) return load();
    submit.disabled = false;
    form.append(el("p", { class: "msg error" }, await errorText(resp)));
  });
  panel.append(form);
}

function renderAccess(me) {
  const panel = $("#access");
  panel.replaceChildren();
  panel.hidden = false;
  const status = me.user?.status;
  if (!me.user) {
    if (!me.providers.length) {
      panel.hidden = true; // local mode: basic auth or ALLOW_ANONYMOUS
      return;
    }
    signInPanel(me);
  } else if (me.user.needs_consent) {
    panel.append(el("p", {}, "The Terms changed. Sign out and sign in again to accept them."));
  } else if (status === "new") {
    requestPanel(me);
  } else if (status === "pending") {
    panel.append(el("p", {}, "Your request is waiting for approval. You will get an email when it is decided."));
  } else if (status === "rejected") {
    const re = me.user.reapply || {};
    if (re.allowed) {
      panel.append(el("p", {}, "Your last request was not approved. You can send a new one with more detail."));
      requestPanel(me);
    } else if (re.after) {
      const when = new Date(re.after).toLocaleString();
      panel.append(el("p", {}, `Your access request was not approved. You can request again after ${when}. Meanwhile you can read the examples and run the demo audit.`));
    } else {
      panel.append(el("p", {}, "Your access request was not approved, and this account has used all its requests. You can still read the examples and run the demo audit."));
    }
  } else if (status === "revoked") {
    panel.append(el("p", {}, "Your access has been revoked."));
  } else {
    panel.hidden = true;
  }
}

async function renderDocs() {
  const panel = $("#docs-panel");
  panel.hidden = false;
  const resp = await fetch("/api/docs");
  if (!resp.ok) {
    panel.hidden = true;
    return;
  }
  const data = await resp.json();
  const list = $("#docs-list");
  list.replaceChildren();
  $("#docs-count").textContent = `${data.docs.length} / ${data.limits.max_docs}`;
  for (const d of data.docs) {
    const li = el("li");
    li.append(el("span", {}, `${d.name} · ${(d.bytes / 1024).toFixed(0)} KB · ${d.chunks} passages`));
    const del = el("button", { class: "secondary", type: "button" }, "Delete");
    del.addEventListener("click", async () => {
      if (!confirm(`Delete ${d.name}? This cannot be undone.`)) return;
      const r = await fetch(`/api/docs/${d.id}/delete`, { method: "POST" });
      if (!r.ok) banner("error", await errorText(r));
      renderDocs();
    });
    li.append(del);
    list.append(li);
  }
}

async function renderTokens() {
  const resp = await fetch("/api/tokens");
  if (!resp.ok) return;
  const list = $("#tokens-list");
  list.replaceChildren();
  for (const t of (await resp.json()).tokens) {
    const li = el("li");
    const used = t.last_used_at ? `last used ${t.last_used_at.slice(0, 10)}` : "never used";
    li.append(el("span", {}, `${t.name} · ${t.prefix}… · ${used}`));
    const del = el("button", { class: "secondary", type: "button" }, "Revoke");
    del.addEventListener("click", async () => {
      if (!confirm(`Revoke ${t.name}? Anything using it stops working.`)) return;
      const r = await fetch(`/api/tokens/${t.id}/revoke`, { method: "POST" });
      if (!r.ok) banner("error", await errorText(r));
      else if ($("#token-new").dataset.tokenId === String(t.id)) clearNewToken();
      renderTokens();
    });
    li.append(del);
    list.append(li);
  }
}

$("#token-btn").addEventListener("click", async () => {
  const name = prompt("Name this token (for example: laptop, Claude Desktop)");
  if (!name) return;
  const r = await fetch("/api/tokens", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
  if (!r.ok) {
    banner("error", await errorText(r));
    return;
  }
  const data = await r.json();
  showNewToken(data.token, data.id);
  renderTokens();
});

// The new token appears right under the New token button, not in the banner strip at the
// top of the workbench, which is a full screen above this panel and was never seen.
function clearNewToken() {
  const box = $("#token-new");
  box.replaceChildren();
  box.hidden = true;
  delete box.dataset.tokenId;
}

function showNewToken(token, id) {
  const box = $("#token-new");
  box.dataset.tokenId = String(id);
  const code = el("code", { class: "token-value" }, token);
  const copy = el("button", { type: "button" }, "Copy token");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(token);
      copy.textContent = "Copied";
    } catch {
      // No clipboard access (an http page or a denied permission): select it for Ctrl+C.
      getSelection().selectAllChildren(code);
      copy.textContent = "Press Ctrl+C";
    }
    setTimeout(() => (copy.textContent = "Copy token"), 2000);
  });
  const done = el("button", { class: "secondary", type: "button" }, "I have saved it");
  done.addEventListener("click", clearNewToken);
  const actions = el("div", { class: "token-actions" });
  actions.append(copy, done);
  box.replaceChildren(
    el("strong", {}, "Your new token. Copy it now: it is shown only once."),
    code,
    actions
  );
  box.hidden = false;
  box.scrollIntoView({ behavior: "smooth", block: "center" });
  copy.focus({ preventScroll: true });
}

$("#doc-input").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  const note = banner("info", `Indexing ${file.name}…`);
  const r = await fetch("/api/docs", { method: "POST", body: form });
  note.remove();
  if (!r.ok) banner("error", await errorText(r));
  renderDocs();
});

async function renderExamples() {
  const box = $("#examples");
  if (!box) return;
  let items = [];
  try {
    items = await (await fetch("/api/examples")).json();
  } catch {}
  box.replaceChildren();
  if (!items.length) {
    box.append(el("p", { class: "empty" }, "Ask a question, or run the demo audit on the right."));
    return;
  }
  box.append(el("p", { class: "empty" }, "Example answers, generated once by the live agent:"));
  for (const item of items) {
    const wrap = el("div");
    wrap.append(el("h3", {}, item.question));
    wrap.append(answerNode(item));
    if (item.generated_at) {
      wrap.append(el("div", { class: "meta" }, `pre-generated ${item.generated_at.slice(0, 10)}${item.model ? " · " + item.model : ""}`));
    }
    box.append(wrap);
  }
}

async function renderHealth() {
  try {
    const h = await (await fetch("/healthz")).json();
    if (!h.index_ready) {
      const p = h.progress;
      const detail = p ? ` (${p.embedded.toLocaleString()} of ${p.total.toLocaleString()} passages embedded)` : "";
      banner("warn", `The search index is still being built${detail}. Live answers start when it is done.`);
    }
  } catch {}
}

async function load() {
  $("#banners").replaceChildren();
  const err = new URLSearchParams(location.search).get("error");
  if (err) banner("error", err);
  const me = await (await fetch("/api/me")).json();
  state.me = me;
  const approved = me.user?.status === "approved" && !me.user.needs_consent;
  state.canChat = approved || (!me.user && !me.providers.length);
  $("#chat-form").classList.toggle("locked", !state.canChat);
  renderAccount(me);
  renderAccess(me);
  if (approved) {
    // People who use the tool land on it; the intro stays one scroll up.
    if (!location.hash && scrollY < 40) {
      const curtain = $("#curtain");
      if (curtain) curtain.hidden = true;
      // #banners sits right above the workbench; status notices appear there later.
      const go = () => $("#banners")?.scrollIntoView({ behavior: "instant", block: "start" });
      go();
      // The display font loads after this and changes the intro's height: jump again
      // once it is in, unless the reader has scrolled meanwhile.
      const landed = scrollY;
      document.fonts?.ready.then(() => {
        if (Math.abs(scrollY - landed) < 4) go();
      });
    }
    setQuota(me.user.remaining);
    renderDocs();
    renderTokens();
  }
  renderHealth();
}

load();
renderExamples();

// The agent's real steps for one answer, collapsed under it ("4 steps · 6.2 s").
function traceNode(steps, totalMs) {
  const d = el("details", { class: "trace" });
  d.append(el("summary", {}, `${steps.length} steps · ${(totalMs / 1000).toFixed(1)} s`));
  const ol = el("ol");
  for (const s of steps) {
    const li = el("li", {}, s.text);
    li.append(el("span", { class: "t" }, `${(s.at / 1000).toFixed(1)} s`));
    ol.append(li);
  }
  d.append(ol);
  return d;
}

// POST /api/chat/stream and read its server-sent events: "step" events update the
// typing indicator, the last event is the answer or an error.
async function streamChat(body, onStep) {
  const resp = await fetch("/api/chat/stream", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok || !resp.body) throw new Error(await errorText(resp));
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, cut);
      buffer = buffer.slice(cut + 2);
      for (const line of block.split("\n")) {
        if (!line.startsWith("data: ")) continue;
        const event = JSON.parse(line.slice(6));
        if (event.type === "step") onStep(event.text);
        else if (event.type === "answer") return event;
        else if (event.type === "error") throw new Error(event.detail || "Request failed");
      }
    }
  }
  throw new Error("The connection closed before the answer arrived. Please try again.");
}
