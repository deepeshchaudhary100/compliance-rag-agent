// All model and snapshot text is rendered with textContent, never innerHTML,
// because it can contain attacker-controlled strings from a snapshot.
const $ = (sel) => document.querySelector(sel);
const state = { snapshotMode: null, snapshot: null };
const MARKER = /\[([a-z0-9][a-z0-9-]*:[^\[\]\s]+:\d+)\]/g;

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function addMessage(kind, text) {
  const empty = $("#messages .empty");
  if (empty) empty.remove();
  const node = el("div", { class: `msg ${kind}` }, text);
  $("#messages").append(node);
  node.scrollIntoView({ behavior: "smooth", block: "end" });
  return node;
}

function renderAnswer(data) {
  const node = el("div", { class: "msg bot" });
  const order = data.citations.map((c) => c.chunk_id);
  let last = 0;
  for (const m of data.text.matchAll(MARKER)) {
    node.append(document.createTextNode(data.text.slice(last, m.index)));
    const n = order.indexOf(m[1]) + 1;
    node.append(el("span", { class: "ref", title: m[1] }, n > 0 ? `[${n}]` : ""));
    last = m.index + m[0].length;
  }
  node.append(document.createTextNode(data.text.slice(last)));

  if (data.citations.length) {
    const list = el("div", { class: "cites" });
    data.citations.forEach((c, i) => {
      const d = el("details", { class: "cite" });
      const label = `[${i + 1}] ${c.source_id}${c.control_id ? " · " + c.control_id : ""}`;
      d.append(el("summary", {}, label));
      d.append(el("blockquote", {}, c.quote));
      const a = el("a", { href: c.url, target: "_blank", rel: "noopener" }, "Open source");
      d.append(a);
      list.append(d);
    });
    node.append(list);
  }
  node.append(el("div", { class: "meta" }, `request ${data.request_id}`));
  const empty = $("#messages .empty");
  if (empty) empty.remove();
  $("#messages").append(node);
  node.scrollIntoView({ behavior: "smooth", block: "end" });
}

function renderFindings(data) {
  const tbody = $("#findings-table tbody");
  tbody.replaceChildren();
  const fixes = new Map(data.fixes.map((f) => [`${f.rule_id}|${f.resource}`, f]));
  for (const f of data.findings) {
    const row = el("tr");
    row.append(el("td", { class: `sev ${f.severity}` }, f.severity));
    row.append(el("td", {}, f.rule_id));
    const res = el("td");
    res.append(el("div", {}, f.resource));
    res.append(el("div", { class: "meta" }, f.detail));
    row.append(res);
    row.append(el("td", {}, f.control_ids.join(", ")));
    tbody.append(row);

    const fix = fixes.get(`${f.rule_id}|${f.resource}`);
    if (fix) {
      const fixRow = el("tr", { class: "fix-row" });
      const cell = el("td", { colspan: "4" });
      const d = el("details");
      d.append(el("summary", {}, "Draft Terraform fix"));
      d.append(el("p", {}, fix.explanation));
      const copy = el("button", { class: "copy secondary", type: "button" }, "Copy");
      copy.addEventListener("click", () => navigator.clipboard.writeText(fix.terraform));
      d.append(copy);
      d.append(el("pre", {}, fix.terraform));
      cell.append(d);
      fixRow.append(cell);
      tbody.append(fixRow);
    }
  }
  $("#findings-count").textContent = `(${data.findings.length})`;
  $("#findings-table").hidden = data.findings.length === 0;
  $("#findings-empty").textContent = data.findings.length
    ? ""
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
  renderFindings(await resp.json());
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

$("#file-input").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  try {
    await runAudit(fd);
    state.snapshot = JSON.parse(await file.text());
    state.snapshotMode = "upload";
    setSnapshotLabel(`Uploaded: ${file.name}`);
  } catch (e) {
    addMessage("error", e.message);
  } finally {
    event.target.value = "";
  }
});

document.querySelectorAll(".chip").forEach((chip) =>
  chip.addEventListener("click", () => {
    $("#question").value = chip.textContent;
    $("#question").focus();
  }),
);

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
  const body = { question };
  if (state.snapshotMode === "demo") body.use_demo_snapshot = true;
  if (state.snapshotMode === "upload") body.snapshot = state.snapshot;

  addMessage("user", question);
  $("#question").value = "";
  const button = $("#ask-btn");
  button.disabled = true;
  button.textContent = "Thinking…";
  try {
    const resp = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!resp.ok) throw new Error(await errorText(resp));
    const data = await resp.json();
    renderAnswer(data);
    if (data.findings.length) renderFindings({ ...data, project_id: "" });
  } catch (e) {
    addMessage("error", e.message);
  } finally {
    button.disabled = false;
    button.textContent = "Ask";
  }
});
