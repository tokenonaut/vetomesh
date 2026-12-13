"use strict";

const main = document.querySelector("main");
const nav = document.querySelector("nav");
const scope = document.querySelector("#scope");
const stream = document.querySelector("#stream");
const theme = document.querySelector("#theme");

// API values are always text, including names, error messages and IDs.
function el(tag, className = "", ...parts) {
  const node = document.createElement(tag);
  node.className = className;
  node.append(...parts);
  return node;
}

const icons = {
  sun: "M12 7a5 5 0 1 0 0 10 5 5 0 1 0 0-10M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2",
  moon: "M21 13A9 9 0 1 1 11 3a8 8 0 0 0 10 10Z",
  Alerts: "M12 2 1 21h22L12 2Zm0 7v4m0 4v.1",
  Systems: "m2 7 10-5 10 5-10 5L2 7Zm0 5 10 5 10-5M2 17l10 5 10-5",
  Hosts: "M3 3h18v7H3zM3 14h18v7H3ZM7 6.5h1M7 17.5h1",
  Software: "m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5",
  Policies: "M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6zM9 12l2 2 4-4",
  refresh: "M21 3v6h-6M3 21v-6h6M21 9a9.5 9.5 0 0 0-18 0m0 6a9.5 9.5 0 0 0 18 0",
  back: "M20 12H4m7-7-7 7 7 7",
  download: "M12 3v12m-5-5 5 5 5-5M3 15v6h18v-6"
};

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", icons[name]);
  for (const [k,v] of Object.entries({
    viewBox: "0 0 24 24", width: 19, height: 19, fill: "none", stroke: "currentColor",
    "stroke-width": 1.75, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true
  })) svg.setAttribute(k, v);
  svg.append(path);
  return svg;
}

function button(label, action, style = "", symbol) {
  const b = el("button", style);
  b.type = "button";
  if (symbol) b.append(icon(symbol));
  if (style === "icon") b.title = label;
  else b.append(label);
  b.setAttribute("aria-label", label);
  b.onclick = action;
  return b;
}

function setTheme(light) {
  document.documentElement.classList.toggle("light", light);
  theme.replaceChildren(icon(light ? "moon" : "sun"));
  theme.className = "icon";
  theme.title = light ? "Dark theme" : "Light theme";
  theme.setAttribute("aria-label", theme.title);
  theme.onclick = () => setTheme(!light);
}
setTheme(false);

function message(title, description, ...actions) {
  const box = el("section", "panel message", el("h1", "", title), el("p", "", description), ...actions);
  box.setAttribute("role", "status");
  main.replaceChildren(box);
  main.focus();
}

let token = "";
async function api(path, body) {
  const options = {credentials: "omit", cache: "no-store", mode: "same-origin", redirect: "error", signal: AbortSignal.timeout(30000)};
  if (body) Object.assign(options, {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  if (token) options.headers = {...options.headers, Authorization: "Bearer " + token};
  if (path === "state" || path.startsWith("state?")) options.headers["X-VetoMesh-History-Limit"] = "50";
  const reply = await fetch("/ui/v1/" + path, options);
  if (!reply.ok) {
    const data = await reply.json().catch(() => ({}));
    throw Object.assign(new Error(data?.error || "Request failed (" + reply.status + ")"), {status: reply.status});
  }
  return reply;
}

function login() {
  clearInspection();
  token = "";
  const field = el("input");
  field.type = "password";
  field.required = true;
  field.autocomplete = "off";
  const submit = el("button", "solid", "Sign in");
  const error = el("p");
  error.setAttribute("role", "alert");
  const form = el("form", "", el("label", "", "Access token", field), error, submit);
  form.onsubmit = async event => {
    event.preventDefault();
    submit.disabled = true;
    const entered = field.value;
    field.value = "";
    try {
      await api("login", {token: entered});
      token = entered;
      return load();
    } catch (e) {
      error.textContent = e.status === 401 ? "Check the token and try again." : "Cannot connect to the console.";
      submit.disabled = false;
      field.focus();
    }
  };
  message("Sign in to VetoMesh", "Use the token from your local console terminal.", form);
  field.focus();
}

let state, snapshot, expiration, streamTimer;
let view, records, byId, usages, members, hostSystems;
const trail = [];

function sourceLabel() {
  return state.sourceKeyId ? "Signed source report" : "Manual source report";
}

function clearInspection() {
  trail.length = 0;
  records = byId = usages = members = hostSystems = view = null;
  clearTimeout(expiration);
  clearInterval(streamTimer);
  document.onvisibilitychange = null;
  document.title = "VetoMesh";
  stream.replaceChildren();
  nav.replaceChildren();
  scope.replaceChildren();
  state = snapshot = null;
}

function validStatus(status, previous, head) {
  if (status?.signed !== true || !["FILE", "POSTGRESQL"].includes(status.storage)) return false;
  const {revision, completeRevision, freshness, completeFreshness} = status;
  if (!Number.isSafeInteger(revision) || !Number.isSafeInteger(completeRevision) ||
      revision < head || completeRevision < 0 || completeRevision > revision) return false;
  if (completeRevision === 0 ? completeFreshness !== "EMPTY" : !["FRESH", "STALE"].includes(completeFreshness)) return false;
  if (freshness !== (revision === completeRevision ? completeFreshness : "PARTIAL")) return false;

  // A complete report cannot disappear or first appear inside an already observed prefix.
  if (previous && (status.storage !== previous.storage || revision < previous.revision ||
      completeRevision < previous.completeRevision ||
      (completeRevision <= previous.revision && completeRevision !== previous.completeRevision))) return false;
  if (completeRevision > head) return true;
  const known = state.history?.findLast(row => row.completeness === "COMPLETE");
  if (known) return completeRevision === known.revision;
  // A page of partial reports may omit an older complete cut.
  if (!state.nextBefore || !snapshot) return completeRevision === 0;
  if (completeRevision >= state.nextBefore) return false;
  if (snapshot.completeness === "PARTIAL") return completeRevision !== snapshot.revision;
  // The selected complete cut is either historical or the last complete
  // report before the gap. A partial append cannot change that distinction.
  return state.freshness === "HISTORICAL"
    ? completeRevision > snapshot.revision
    : completeRevision === snapshot.revision;
}

function watchStream() {
  const selection = state;
  const head = state.history?.at(-1)?.revision ?? 0;
  let pending = false, previous;
  async function poll() {
    if (pending || document.hidden || selection !== state) return;
    pending = true;
    try {
      const status = await (await api("status")).json();
      if (selection !== state) return;
      if (!validStatus(status, previous, head)) throw new Error("Inconsistent stream status");
      previous = status;
      if (status.revision === head) return;
      const latest = `New report #${status.revision} (${status.freshness}).`;
      const complete = status.completeRevision
        ? `Last complete #${status.completeRevision} (${status.completeFreshness}).`
        : "No complete report.";
      const detail = ` ${complete} Refresh opens the latest state.`;
      if (stream.textContent !== latest + detail) {
        stream.replaceChildren(el("strong", status.freshness === "FRESH" ? "" : "warn", latest), detail);
      }
    } catch (e) {
      if (selection !== state) return;
      if (e.status === 401) return login();
      const id = snapshot?.snapshotId;
      clearInspection();
      message("Stream unavailable", "Could not verify the signed stream. Retry this snapshot or load the latest state.",
        button("Retry", () => load(id), "solid"), button("Load latest", () => load()));
    } finally {
      pending = false;
    }
  }
  document.onvisibilitychange = poll;
  streamTimer = setInterval(poll, 30000);
}

async function load(id = "", next = {page: view?.page === "Entities" ? "Hosts" : view?.page || "Alerts"}) {
  clearInspection();
  message("Loading inventory…", "Waiting for the local console.");
  try {
    const reply = await api("state" + (id ? "?snapshotId=" + encodeURIComponent(id) : ""));
    const data = await reply.json();
    if (data.snapshot !== null && data.snapshot?.apiVersion !== "v1alpha1") throw new Error("Unsupported snapshot");
    state = data;
    snapshot = data.snapshot;
  } catch (e) {
    if (e.status === 401) return login();
    return message("Inventory unavailable", "Check the connection and your access to this snapshot.",
      button("Retry", () => load(id), "solid"), button("Load latest", () => load()));
  }
  if (state.sourceKeyId) watchStream();
  if (!snapshot) {
    scope.append(button("Refresh", () => load(), "outline", "refresh"));
    if (state.history?.length) {
      const last = state.history.at(-1);
      message("Partial report #" + last.revision, "No complete inventory at this revision. " + (last.gaps || []).join(", "),
        fields({"Source": sourceLabel(), ...(state.sourceKeyId ? {"Source key": state.sourceKeyId} : {})}),
        button("Inspect partial snapshot", () => load(last.snapshotId), "outline"));
      return;
    }
    if (state.sourceKeyId) {
      message("No report loaded", "Refresh to open the latest report from your signed source.",
        fields({"Source key": state.sourceKeyId}));
    } else {
      message("No inventory yet", "Ask the console operator to import a snapshot from an approved inventory source. Refresh to see systems, hosts and software.");
    }
    return;
  }
  indexSnapshot();
  view = next;
  render();
  watchExpiration();
}

const pages = ["Alerts", "Systems", "Hosts", "Software", "Policies"];

function indexSnapshot() {
  records = {
    Alerts: state.alerts, Systems: snapshot.systems, Hosts: snapshot.hosts,
    Software: snapshot.software, Policies: snapshot.policies, Entities: snapshot.entities
  };
  byId = {};
  for (const [page, items] of Object.entries(records)) {
    byId[page] = new Map((items || []).map(x => [x.id ?? x.eventId, x]));
  }
  usages = {
    Software: Map.groupBy(snapshot.usages || [], u => u.softwareId),
    Entities: Map.groupBy(snapshot.usages || [], u => u.entityId)
  };
  members = new Map();
  hostSystems = new Map();
  for (const system of snapshot.systems || []) {
    const hosts = new Set();
    for (const id of system.entityIds || []) {
      if (!members.has(id)) members.set(id, []);
      members.get(id).push(system);
      const entity = byId.Entities.get(id);
      if (entity) hosts.add(entity.hostId);
    }
    for (const id of hosts) {
      if (!hostSystems.has(id)) hostSystems.set(id, []);
      hostSystems.get(id).push(system);
    }
  }
}

function show(next) {
  view = next;
  render();
  main.focus({preventScroll: true});
  window.scrollTo(0, view.scroll || 0);
}

function visit(next) {
  trail.push({...view, scroll: window.scrollY});
  show(next);
}

function link(page, id, label) {
  const item = byId[page].get(id);
  if (!item) return text(id);
  return button(label || item.name || item.title || id, () => visit({page, id}), "link");
}

function text(value) {
  if (value == null || value === "") return el("span", "muted", "Unknown");
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "None reported";
  return value;
}

function links(page, ids) {
  if (!ids?.length) return text(ids);
  const group = el("div", "row");
  for (const id of new Set(ids)) group.append(link(page, id));
  return group;
}

function tag(label) {
  const tone = ["FRESH","ONLINE","COMPLETE"].includes(label) ? "good" :
    ["HIGH","CRITICAL","OFFLINE","DENIED"].includes(label) ? "bad" :
    ["STALE","HISTORICAL","PARTIAL","UNKNOWN","PENDING","UNENROLLED","UNSUPPORTED"].includes(label) ? "warn" : "";
  return el("span", "tag " + tone, label || "Unknown");
}

function fields(data) {
  const list = el("dl");
  for (const [key, value] of Object.entries(data)) {
    list.append(el("dt", "", key), el("dd", "", text(value)));
  }
  return list;
}

function section(title, ...children) {
  return el("section", "panel pad", el("h2", "", title), ...children);
}

function heading(title, description, ...actions) {
  main.append(el("div", "spread heading", el("div", "", el("h1", "", title), el("p", "", description)), ...actions));
}

function select(label, options, value, changed) {
  const field = el("select");
  field.setAttribute("aria-label", label);
  for (const [id, name] of options) field.add(new Option(name, id));
  if (value != null) field.value = value;
  field.onchange = () => changed(field.value);
  return field;
}

function expired(at) {
  return !(Date.parse(at) > Date.now());
}

function watchExpiration() {
  if (expired(snapshot.expiresAt)) return;
  expiration = setTimeout(() => {
    if (expired(snapshot.expiresAt)) render();
    else watchExpiration();
  }, Math.min(Date.parse(snapshot.expiresAt) - Date.now() + 1, 2147483647));
}

function showHistory() {
  const rows = state.history || [];
  // A selected historical cut can fall outside the newest page.
  const choices = rows.some(x => x.snapshotId === snapshot.snapshotId) ? rows : [snapshot, ...rows];
  const options = choices.map(x => [x.snapshotId, "#" + x.revision + " · " + x.asOf + " · " + x.completeness]);
  const field = select("Snapshot history", options, snapshot.snapshotId, id => load(id));
  scope.replaceChildren(el("strong", "", snapshot.tenantId), tag(state.freshness), field,
    button("Refresh", () => load(), "outline", "refresh"));
  if (state.nextBefore) {
    const older = button("Older snapshots", async () => {
      older.disabled = true;
      try {
        const reply = await api("history?before=" + state.nextBefore);
        const page = await reply.json();
        if (!older.isConnected) return;
        state.history = page.history.reverse().concat(rows);
        state.nextBefore = page.nextBefore;
        showHistory().focus();
      } catch (e) {
        if (!older.isConnected) return;
        if (e.status === 401) return load();
        older.disabled = false;
        older.textContent = "Retry older snapshots";
        older.setAttribute("aria-label", older.textContent);
      }
    }, "outline");
    scope.append(older);
  }
  if (state.freshness === "FRESH" && expired(snapshot.expiresAt)) scope.querySelector(".tag").replaceWith(tag("STALE"));
  return field;
}

function render() {
  const {page, id} = view;
  document.title = page + " · VetoMesh";
  nav.replaceChildren();
  for (const title of pages) {
    const b = button(title, () => {
      trail.length = 0;
      show({page: title});
    }, "", title);
    if ((page === "Entities" ? "Hosts" : page) === title) b.setAttribute("aria-current", "page");
    b.append(el("span", "count", records[title]?.length ?? "?"));
    nav.append(b);
  }
  showHistory();
  const info = el("details", "source", el("summary", "", sourceLabel(), " · ", snapshot.sourceId, " · ", snapshot.snapshotId),
    fields({...(state.sourceKeyId ? {"Source key": state.sourceKeyId} : {}),
      "Snapshot ID": snapshot.snapshotId, Digest: state.snapshotDigest, Revision: snapshot.revision,
      Observed:snapshot.asOf, Completeness: snapshot.completeness, Expires: snapshot.expiresAt, Gaps: snapshot.gaps}));
  main.replaceChildren(info);
  if (state.freshness === "PARTIAL" && snapshot.completeness === "COMPLETE") {
    const last = state.history.at(-1);
    main.append(el("p", "notice", "Showing the last complete report. A later update was partial. ",
      text(last.gaps), button("Inspect partial snapshot", () => load(last.snapshotId))));
  }
  if (expired(snapshot.expiresAt) || state.freshness === "STALE") main.append(el("p", "notice", "Snapshot expired. Refresh for current observations."));
  if (snapshot.completeness !== "COMPLETE" || snapshot.gaps?.length) {
    main.append(el("p", "notice", "Inventory gaps · ", text(snapshot.gaps)));
  }
  if (trail.length) main.append(button("Back", () => show(trail.pop()), "back", "back"));
  const item = byId[page]?.get(id);
  if (id && !item) {
    main.append(section("Record unavailable", el("p", "", "The record is absent from this snapshot.")));
    return;
  }
  if (page === "Alerts") return alerts(item);
  if (page === "Policies") return policies(item);
  if (page === "Systems") return item ? systemDetail(item) : systems();
  if (page === "Hosts") return item ? hostDetail(item) : hosts();
  if (page === "Entities") return entityDetail(item);
  if (page === "Software") return item ? softwareDetail(item) : software();
}

function matches(query, ...values) {
  return values.some(value => value != null && String(value).toLowerCase().includes(query));
}

// Each search is confined to the selected snapshot. Keep the query and page on drill-down.
function list(title, items, columns, row, {filter, tools, empty, changed} = {}) {
  const box = el("section", "results");
  if (!items) {
    box.append(el("p", "notice", title + " unavailable. Check source completeness."));
    return box;
  }
  const input = el("input");
  input.type = "search";
  input.placeholder = "Search " + title.toLowerCase();
  input.setAttribute("aria-label", input.placeholder);
  input.value = view.q || "";
  const result = el("div");
  const count = el("span", "muted");
  count.setAttribute("role", "status");
  const controls = el("div", "row filters", input);
  const size = 40;
  function draw() {
    const q = input.value.toLowerCase().trim();
    const found = q ? items.filter(x => filter ? filter(x, q) : matches(q, ...Object.values(x))) : items;
    const start = view.start || 0;
    count.textContent = found.length ? (start + 1) + "–" + Math.min(start + size, found.length) + " of " + found.length : "";
    result.replaceChildren();
    if (!found.length) {
      const noMatches = title === "Software" ? "No matching components." : "No matches. Change the search.";
      result.append(el("p", "panel pad", q ? noMatches : empty || "No records reported."));
    } else {
      const table = el("table");
      table.setAttribute("aria-label", title);
      const header = el("tr");
      for (const name of columns) header.append(el("th", "", name));
      const body = el("tbody");
      for (const item of found.slice(start, start + size)) {
        const tr = el("tr");
        row(item).forEach((value,i) => {
          const td = el("td", "", text(value));
          td.dataset.label = columns[i];
          tr.append(td);
        });
        body.append(tr);
      }
      table.append(el("thead", "", header), body);
      result.append(el("div", "panel table", table));
    }
    if (found.length > size) {
      const move = step => {
        view.start = start + step;
        draw();
        input.focus();
      };
      const prev = button("Previous", () => move(-size), "outline");
      const next = button("Next", () => move(size), "outline");
      prev.disabled = start === 0;
      next.disabled = start + size >= found.length;
      result.append(el("div", "row", prev, next));
    }
    changed?.(found);
  }
  function search(q) {
    view.q = input.value = q;
    view.start = 0;
    draw();
  }
  input.oninput = () => search(input.value);
  tools?.(controls, search);
  controls.append(count);
  box.append(controls, result);
  draw();
  return box;
}

function systemHosts(system) {
  return [...new Set(system.entityIds?.map(id => byId.Entities.get(id)?.hostId).filter(Boolean))];
}

function systems() {
  heading("Systems", "Service ownership and membership in the selected snapshot.");
  main.append(list("Systems", snapshot.systems, ["System", "Owner", "Scope", "Hosts", "Selector revision"],
    x => [link("Systems", x.id), x.owner, x.scope, links("Hosts", x.entityIds && systemHosts(x)), x.selectorRevision]));
}

function systemDetail(x) {
  heading(x.name, x.id);
  main.append(section("Membership", fields({Owner:x.owner, Scope:x.scope, "Selector revision":x.selectorRevision,
    Hosts: links("Hosts", x.entityIds && systemHosts(x)), Entities: links("Entities", x.entityIds)}),
    membershipHistory("systemId", x.id)));
  assignments("SYSTEM", x.id);
}

function membershipHistory(key, id) {
  const rows = state.membership?.filter(m => m[key] === id);
  const history = el("details", "", el("summary", "", "Membership history"),
    el("p", "", "Intervals use complete snapshots only. Continuity between observations is unknown."));
  if (!rows?.length) history.append(el("p", "", text(rows)));
  history.ontoggle = () => {
    if (!history.open || history.querySelector("dl")) return;
    for (const m of rows || []) {
      history.append(fields({
        System:m.systemId, Host:m.hostId, "Boot ID":m.bootId, Entity:m.entityId,
        "First observed":m.from, "First snapshot":button(m.fromSnapshotId,
          () => load(m.fromSnapshotId, {page:"Entities", id:m.entityId}), "link"),
        "First absent":m.to || "Still present at last complete observation",
        ...(m.toSnapshotId ? {"End snapshot":button(m.toSnapshotId, () => load(m.toSnapshotId), "link")} : {})
      }));
    }
  };
  return history;
}

function hosts() {
  heading("Hosts", "Each host appears once, including shared and offline hosts.");
  main.append(list("Hosts", snapshot.hosts, ["Host", "Environment", "Status", "Systems", "Last seen"],
    x => [link("Hosts", x.id), x.kind, tag(x.status), systemLinks(hostSystems.get(x.id)), x.lastSeen],
    {filter: (x,q) => matches(q, ...Object.values(x), ...(hostSystems.get(x.id) || []).map(s => s.name)) ||
      snapshot.entities?.some(e => e.hostId === x.id && matches(q, e.name, e.id, e.pid, e.image)) ||
      snapshot.software?.some(s => s.hostId === x.id && matches(q, s.name, s.version))}));
}

function systemLinks(items) {
  return links("Systems", snapshot.systems && (items || []).map(x => x.id));
}

function hostDetail(x) {
  const related = hostSystems.get(x.id);
  heading(x.name, x.kind + " · " + x.id, tag(x.status));
  const entities = snapshot.entities?.filter(e => e.hostId === x.id);
  const packages = snapshot.software?.filter(s => s.hostId === x.id);
  const about = el("details", "", el("summary", "", "Host identity and sources"),
    fields({"Boot ID": x.bootId, ...(x.kind === "KUBERNETES" ? {"Cluster UID": x.clusterUid, "Node UID": x.nodeUid} : {}),
      OS: x.os, Version: x.version, Architecture: x.arch, Kernel: x.kernel, Runtime: x.runtime,
      Agent: x.agentVersion, "Last seen": x.lastSeen, Gaps: x.gaps}));
  const details = section(related?.length > 1 ? "Shared host" : "System membership",
    systemLinks(related), about, membershipHistory("hostId", x.id));
  if (x.gaps?.length) details.append(el("p", "warn", text(x.gaps)));
  main.append(details);
  const tabs = el("div", "row tabs");
  const modes = ["Execution", "Software", "Assignments"];
  for (const name of modes) {
    const b = button(name, () => {
      view = {page:"Hosts", id:x.id, mode:name};
      render();
      main.querySelector(".tabs [aria-current]").focus();
    });
    if (name === (view.mode || modes[0])) b.setAttribute("aria-current", "true");
    tabs.append(b);
  }
  main.append(tabs);
  if (view.mode === "Assignments") return assignments("HOST", x.id);
  main.append(el("div", "row", el("span", "", "Entities ", tag(x.entitiesState)),
    el("span", "", "Software ", tag(x.softwareState)), el("span", "", "Usage ", tag(x.usagesState))));
  if (view.mode === "Software") return software(packages, x);
  const containers = entities?.filter(e => e.kind === "CONTAINER").length;
  main.append(el("p", "", "Containers reported · ", text(x.entitiesState === "COMPLETE" || containers ? containers : null)));
  if (entities?.length) {
    const change = button(view.tree ? "Table view" : "Placement tree", () => {
      view.tree = !view.tree;
      render();
      main.querySelector(".switch").focus();
    }, "outline switch");
    main.append(change);
    if (view.tree) return placementTree(entities);
  }
  main.append(list("Entities", entities, ["Entity", "Kind", "Placement", "Parent", "Status"],
    e => [link("Entities", e.id), e.kind, link("Entities", e.placementId), link("Entities", e.parentId), e.status],
    {empty:x.entitiesState === "COMPLETE" ? "No entities reported." : "Entity count unknown."}));
}

// Expand only placement edges. Flatten with an explicit stack and bound the DOM
// even when a report contains a long, deeply nested chain.
function placementTree(entities) {
  const children = Map.groupBy(entities, e => e.placementId || "");
  const expanded = view.expanded ??= new Set();
  const rows = el("ul", "tree panel");
  const range = el("span", "muted");
  range.setAttribute("role", "status");
  const size = 100;
  const previous = button("Previous", () => draw(view.offset - size), "outline");
  const next = button("Next", () => draw(view.offset + size), "outline");
  const expand = button("Expand all", () => {
    for (const id of children.keys()) expanded.add(id);
    draw(0);
  });
  const collapse = button("Collapse all", () => {
    expanded.clear();
    draw(0);
  });
  main.append(el("div", "row", expand, collapse, range), rows, el("div", "row", previous, next));

  function draw(offset) {
    view.offset = offset;
    rows.replaceChildren();
    const stack = [];
    function push(id, depth) {
      const group = children.get(id) || [];
      for (let i = group.length - 1; i >= 0; i--) stack.push({entity:group[i], depth});
    }
    push("", 0);
    let count = 0;
    while (stack.length) {
      const {entity:e, depth} = stack.pop();
      const open = expanded.has(e.id);
      if (open) push(e.id, depth + 1);
      count++;
      if (count <= offset || count > offset + size) continue;
      const row = el("li", "row depth" + Math.min(depth, 4));
      const index = rows.children.length;
      if (children.has(e.id)) {
        const toggle = button((open ? "Collapse " : "Expand ") + e.name, () => {
          if (open) expanded.delete(e.id);
          else expanded.add(e.id);
          draw(offset);
          rows.children[index].querySelector("button").focus({preventScroll:true});
        }, "toggle");
        toggle.textContent = open ? "−" : "+";
        toggle.setAttribute("aria-expanded", open);
        row.append(toggle);
      } else {
        row.append(el("span", "toggle", "↳"));
      }
      row.append(el("div", "branch", link("Entities", e.id), " ", tag(e.kind),
        el("small", "", "Level ", depth + 1, " · ", e.id, e.pid ? " · PID " + e.pid : "")));
      if (e.parentId) row.append(link("Entities", e.parentId, "Parent · " + e.parentId));
      rows.append(row);
    }
    previous.disabled = offset === 0;
    next.disabled = offset + size >= count;
    range.textContent = (offset + 1) + "–" + Math.min(count, offset + size) + " of " + count + " visible";
  }
  draw(view.offset || 0);
}

function entityDetail(x) {
  heading(x.name, x.kind + " · " + x.id, link("Hosts", x.hostId));
  main.append(section("Execution", fields({
    Systems: systemLinks(members.get(x.id)), Status:x.status, Placement:link("Entities", x.placementId),
    Parent:link("Entities", x.parentId), Owner:link("Entities", x.ownerId),
    Dependencies:links("Entities", x.dependencies), Started:x.startedAt,
    ...(x.pid || x.kind === "PROCESS" ? {"Host PID":x.pid, "Namespace PID":x.namespacePid, User:x.user, Group:x.group} : {}),
    ...(x.namespace || x.uid ? {Namespace:x.namespace, UID:x.uid} : {}),
    ...(x.kind === "CONTAINER" ? {"Container ID":x.containerId, Role:x.role, Restarts:x.restarts, Image:x.image, Digest:x.imageDigest} : {}),
    Root:x.root, Path:x.path, "Build ID":x.buildId
  })), usageDetails("Entities", x));
}

function differs(s, u) {
  return s?.version && u.version && u.version !== s.version;
}

function incompleteSoftware(h) {
  return h.softwareState !== "COMPLETE" || h.usagesState !== "COMPLETE";
}

function softwareGapRow(h, ...actions) {
  return el("div", "row", ...actions, "Software", tag(h.softwareState),
    "Usage", tag(h.usagesState), text(h.gaps));
}

function software(items = snapshot.software, host) {
  if (!host) heading("Software", "Search installations, image contents, embedded dependencies and unowned files.");
  const error = el("p");
  error.setAttribute("role", "alert");
  const gaps = el("div");
  // Host detail already shows its own states and gap reasons above the list.
  const incomplete = host ? [] : (snapshot.hosts || []).filter(incompleteSoftware);
  function showGaps(found) {
    if (!incomplete.length) return;
    gaps.replaceChildren();
    const q = (view.q || "").trim().toLowerCase();
    const included = new Set(found.map(s => s.hostId));
    const missing = incomplete.filter(h => included.has(h.id) ||
      matches(q, h.id, h.name, h.softwareState, h.usagesState, ...(h.gaps || [])));
    const other = incomplete.length - missing.length;
    if (other) gaps.append(el("p", "notice", other, other === 1 ? " other host has" : " other hosts have",
      " incomplete software or usage data."));
    if (!missing.length) return;
    const panel = section("Incomplete software inventory",
      el("p", "", "Unknown counts are excluded from the component list."));
    for (const h of missing) panel.append(softwareGapRow(h, link("Hosts", h.id)));
    gaps.append(panel);
  }
  main.append(list("Software", items || [], ["Component", "Source", "Version", "Host", "Consumers"],
    s => {
      const uses = usages.Software.get(s.id) || [];
      const unique = new Set(uses.map(u => u.entityId)).size;
      const complete = snapshot.usages && byId.Hosts.get(s.hostId)?.usagesState === "COMPLETE";
      const count = unique + (unique === 1 ? " consumer" : " consumers") + " · " +
        uses.length + (uses.length === 1 ? " record" : " records");
      const cell = el("div", "", el("span", "", text(uses.length || complete ? count : null)));
      if (!complete) cell.append(el("p", "warn", "Incomplete usage"));
      if (uses.some(u => differs(s,u))) cell.append(el("p", "warn", "Version mismatch"));
      return [link("Software", s.id), s.kind, s.version, link("Hosts", s.hostId), cell];
    }, {
      filter: (s,q) => {
        const h = byId.Hosts.get(s.hostId);
        const uses = usages.Software.get(s.id) || [];
        if (q === "version:mismatch") return uses.some(u => differs(s,u));
        return matches(q, ...Object.values(s).filter(v => !Array.isArray(v)), h?.name) ||
          s.dependencies?.some(id => matches(q, id)) ||
          uses.some(u => matches(q, byId.Entities.get(u.entityId)?.name, u.entityId, u.version, u.path, u.digest, u.buildId));
      },
      tools: (bar, search) => {
        bar.append(button("Version mismatch", () => search("version:mismatch"), "outline"));
        if (!host && state.canExport) bar.append(button("Export JSON", () => download(error), "outline", "download"));
      },
      changed:showGaps,
      empty:!items || (host && host.softwareState !== "COMPLETE") ? "Software count unknown." : "No software reported."
    }), gaps, error);
}

async function download(error) {
  error.textContent = "";
  const params = new URLSearchParams({snapshotId: snapshot.snapshotId, q: (view.q || "").trim()});
  try {
    const reply = await api("export?" + params);
    const file = await reply.blob();
    if (!error.isConnected) return;
    const a = el("a");
    a.href = URL.createObjectURL(file);
    a.download = "vetomesh-software.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) {
    if (error.isConnected && e.status === 401) return load();
    error.textContent = "Export failed. Check access and refresh the snapshot.";
  }
}

function softwareDetail(s) {
  heading(s.name, s.kind + " · " + s.id, link("Hosts", s.hostId));
  const host = byId.Hosts.get(s.hostId);
  if (host && incompleteSoftware(host)) main.append(section("Incomplete software inventory", softwareGapRow(host)));
  main.append(section("Component", fields({
    Version:s.version, Ecosystem:s.ecosystem, Architecture:s.arch, Distribution:s.distribution,
    Root:s.root, Path:s.path, Digest:s.digest, "Build ID":s.buildId, PURL:s.purl,
    Supplier:s.supplier, License:s.license, Provenance:s.provenance, Dependencies:links("Software", s.dependencies),
    ...(s.reason || s.kind === "UNOWNED" ? {Reason:s.reason} : {})
  })), usageDetails("Software", s));
}

function usageDetails(page, x) {
  const entries = usages[page].get(x.id);
  const panel = section(page === "Software" ? "Consumers" : "Software in use");
  panel.append(el("p", "", "Usage records · ", tag(byId.Hosts.get(x.hostId)?.usagesState)));
  if (!entries) panel.append(el("p", "", "No confirmed usage reported."));
  for (const u of entries || []) {
    const s = byId.Software.get(u.softwareId);
    const target = page === "Software" ? link("Entities", u.entityId) : link("Software", u.softwareId);
    panel.append(el("div", "row", target, tag(u.kind), differs(s,u) ? el("strong", "warn", "Version mismatch") : ""),
      fields({"In use":u.version, "Component version":s?.version, Path:u.path, Digest:u.digest,
        "Build ID":u.buildId, Source:u.source, Observed:u.observedAt, Quality:u.quality}));
  }
  return panel;
}

function alerts(selected) {
  const events = state.alerts?.slice().sort((a,b) => Date.parse(b.observedAt) - Date.parse(a.observedAt) ||
    a.eventId.localeCompare(b.eventId));
  heading("Alerts", "Reported events across snapshots. OBSERVE does not block operations.");
  if (!events) {
    main.append(section("No event history available", el("p", "", "Check the source and delivery records.")));
    return;
  }
  const metrics = el("div", "panel metrics");
  const high = e => ["HIGH", "CRITICAL"].includes(e.severity);
  const partial = e => e.correlation !== "EXACT";
  const gaps = e => e.deliveryGaps?.length;
  for (const [label, filter] of [["Events", () => true], ["High or critical", high], ["Incomplete links", partial], ["Delivery gaps", gaps]]) {
    metrics.append(el("div", "", el("span", "muted", label), el("strong", "", events.filter(filter).length)));
  }
  const detail = el("div", "detail");
  const queue = list("Alerts", events, ["Event", "Severity"], e => {
    const b = button(e.title || e.eventId, () => visit({...view, id:e.eventId}), "link");
    if (selected === e) b.setAttribute("aria-current","true");
    return [el("div", "", b, el("small", "", e.hostId, " · ", e.observedAt)), tag(e.severity)];
  }, {
    changed: rows => {
      const current = rows.includes(selected) ? selected : rows[view.start || 0];
      detail.replaceChildren();
      if (current) detail.append(eventDetail(current));
    },
    empty: "No events reported in the available history."
  });
  const split = el("div", selected ? "queue selected" : "queue", queue, detail);
  main.append(metrics, split);
}

const evidenceNotes = {
  MATCHED: "The rule matched. The operation outcome is unknown from this fact.",
  DENY_RETURNED: "The mechanism returned a denial. The outcome needs independent verification.",
  OPERATION_DENIED: "The source reports a denial. This console cannot verify the operation boundary.",
  RECEIVED_DURABLY: "The source reports durable storage. The receipt cannot establish prevention."
};

function eventDetail(e) {
  const panel = section(e.title || e.eventId, el("div", "row", tag(e.severity), tag(e.status), tag(e.correlation)),
    fields({"Event ID":e.eventId, "Incident ID":e.incidentId, Observed:e.observedAt, "Clock uncertainty":e.uncertainty}));
  const target = byId.Hosts.get(e.hostId);
  const original = e.correlation === "EXACT" && snapshot.snapshotId === e.snapshotId && target?.bootId && target.bootId === e.bootId;
  panel.append(el("h3", "", "Original target"), fields({
    Snapshot:e.snapshotId, Host:original ? link("Hosts", e.hostId) : e.hostId, "Boot ID":e.bootId,
    Entity:original && byId.Entities.get(e.entityId)?.hostId === e.hostId ? link("Entities", e.entityId) : e.entityId
  }));
  if (e.snapshotId && e.snapshotId !== snapshot.snapshotId) {
    panel.append(button("Open original snapshot", () => load(e.snapshotId, {page:"Alerts", id:e.eventId}), "outline"));
  }
  panel.append(el("h3", "", "Policy at event time"));
  if (e.correlation !== "EXACT") panel.append(el("p", "notice", "Policy link unconfirmed. Reported fields may be incomplete."));
  panel.append(fields({"Policy ID":e.policyId, Version:e.version, Generation:e.generation, Scenario:e.scenario,
    Digest:e.digest, Effect:e.effect, "Reported measure":e.measure}));
  const policy = byId.Policies.get(e.policyId);
  if (policy && e.correlation === "EXACT") panel.append(link("Policies", policy.id, "Compare selected snapshot · " + policy.name + " " + policy.version));
  panel.append(el("h3", "", "Evidence"));
  if (!e.evidence?.length) panel.append(el("p", "", "No evidence reported."));
  for (const fact of e.evidence || []) {
    panel.append(el("p", "", tag(fact), " ", Object.hasOwn(evidenceNotes, fact) ? evidenceNotes[fact] : "Reported by source."));
  }
  panel.append(fields({Received:e.receivedAt, Receipt:e.receiptAt, Boundary:e.boundary,
    "Delivery gaps":e.deliveryGaps, Gaps:e.gaps}));
  if (e.actions?.length) panel.append(el("h3", "", "Response history"));
  for (const a of e.actions || []) panel.append(fields({Time:a.at, Actor:a.actor, Measure:a.measure, Result:a.result}));
  return panel;
}

function assignments(kind, id) {
  const relevant = snapshot.assignments?.filter(a => {
    if (kind === "POLICY") return a.policyId === id;
    if (kind === a.targetKind) return a.targetId === id;
    if (kind === "HOST") return hostSystems.get(id)?.some(s => s.id === a.targetId);
    return systemHosts(byId.Systems.get(id)).includes(a.targetId);
  });
  const panel = section("Assignments", el("p", "", "Versions are source reports. A host assignment does not override system requirements."));
  if (!relevant?.length) panel.append(el("p", "", text(relevant)));
  for (const a of relevant || []) {
    const target = a.targetKind === "HOST" ? "Hosts" : "Systems";
    const current = byId.Policies.get(a.policyId);
    const versions = state.policyVersions?.[a.policyId];
    const assigned = current?.version === a.desired ? current :
      (versions && Object.hasOwn(versions, a.desired) ? versions[a.desired] : null);
    const revoked = assigned?.suppressed || current?.suppressed ||
      snapshot.recovery?.revokedDigests?.includes(assigned?.digest);
    panel.append(el("div", "row", tag(a.targetKind), link(target, a.targetId), link("Policies", a.policyId),
      "Desired effect", tag(assigned?.effect)),
      fields({Desired:a.desired, Observed:a.observed, "Reported confirmation":a.confirmed,
        "Boot ID":a.bootId, Wave:a.wave, Expires:a.expiresAt}));
    if (!assigned) panel.append(el("p", "warn", "Assigned version unavailable. Effect unknown."));
    if (!assigned || !a.confirmed || a.confirmed !== a.desired || revoked || state.recoveryGap ||
        expired(a.expiresAt) || expired(snapshot.expiresAt) || state.freshness !== "FRESH") {
      panel.append(el("p", "warn", "No current confirmation. Check expiry, snapshot and recovery status."));
    }
    if (a.error) panel.append(el("p", "bad", a.error));
  }
  main.append(panel);
}

function policies(p) {
  if (!p) {
    heading("Policies", "Inspect source assignments or prepare a local review draft.");
    main.append(list("Policies", snapshot.policies, ["Policy", "Owner", "Version", "Effect", "Maturity"],
      x => [link("Policies", x.id), x.owner, x.version, tag(x.effect), x.maturity]));
    const recovery = snapshot.recovery;
    if (state.recoveryGap) main.append(el("p", "notice", "Recovery history is inconsistent. Drafts are blocked."));
    main.append(section("Recovery", fields({Epoch:recovery?.epoch, "Revoked digests":recovery?.revokedDigests, Outcome:recovery?.outcome})));
    const proposals = section("Saved drafts", el("p", "", "Non-executable proposals across snapshots. Refresh to reconcile a lost response."));
    if (!state.proposals?.length) proposals.append(el("p", "", "No drafts reported."));
    for (const item of state.proposals || []) {
      proposals.append(el("details", "", el("summary", "", item.policyId, " · ", item.targetKind, " · ", item.targetId),
        previewFields(item)));
    }
    main.append(proposals);
    return;
  }
  heading(p.name, p.id, tag(p.effect));
  main.append(section("Selected policy", fields({Version:p.version, Owner:p.owner, Scenario:p.scenario, Digest:p.digest,
    Maturity:p.maturity, Operation:p.operation, "Restart required":p.requiresRestart, Suppressed:p.suppressed})));
  main.append(proposal(p));
  assignments("POLICY", p.id);
}

function previewFields(p) {
  return fields({Created:p.createdAt, Snapshot:p.snapshotDigest, Version:p.version, Owner:p.owner,
    "Expected effect":p.effect, Systems:p.systemIds, Hosts:p.hostIds, Entities:p.entityIds,
    Overlaps:p.overlaps, Blockers:p.blockers});
}

function proposal(p) {
  const panel = section("Propose an assignment", el("p", "", "A preview makes no changes. Saving records a local review draft. Neither action authorizes activation."));
  const result = el("div", "preview");
  result.setAttribute("role", "status");
  const kind = select("Target type", [["SYSTEM","System"],["HOST","Host"]], null, targets);
  const target = select("Target", [], null, reset);
  const preview = button("Preview assignment", calculate, "solid");
  const permission = el("p");
  const controls = el("div", "row filters", el("label", "", "Target type", kind), el("label", "", "Target", target), preview);
  let revision = 0;
  function reset() {
    revision++;
    result.replaceChildren();
  }
  function targets() {
    reset();
    target.replaceChildren();
    const host = kind.value === "HOST";
    for (const x of (host ? snapshot.hosts : snapshot.systems) || []) {
      target.add(new Option(x.name + " · " + x.id, x.id));
    }
    const allowed = host ? state.canProposeHost : state.canProposeSystem;
    permission.textContent = allowed ? "Draft permission granted for this scope." : "Read-only access for this scope.";
    preview.disabled = !target.value;
    if (!target.value) permission.textContent = "No targets reported for this scope.";
  }
  async function calculate() {
    reset();
    const run = revision;
    const body = {snapshotDigest:state.snapshotDigest, policyId:p.id, targetKind:kind.value, targetId:target.value};
    result.textContent = "Calculating scope…";
    try {
      const plan = await (await api("preview", body)).json();
      if (run !== revision || !result.isConnected) return;
      const allowed = plan.allowed && plan.activationAuthorized === false && !plan.blockers?.length &&
        plan.effect === "OBSERVE" && state.freshness === "FRESH" && !expired(snapshot.expiresAt) &&
        Object.keys(body).every(key => plan[key] === body[key]);
      result.replaceChildren(el("h3", "", allowed ? "Ready for review" : "Proposal blocked"), previewFields(plan));
      if (allowed) result.append(button("Save draft", () => save(body), "solid"));
      else result.append(el("p", "warn", "Resolve the blockers and refresh before recalculating. No assignments changed."));
    } catch (e) {
      if (run !== revision || !result.isConnected) return;
      if (e.status === 401) return load();
      result.textContent = "Preview failed. Refresh the snapshot and check permissions.";
    }
  }
  async function save(body) {
    result.textContent = "Saving draft…";
    kind.disabled = target.disabled = preview.disabled = true;
    try {
      const saved = await (await api("proposals", body)).json();
      if (!result.isConnected) return;
      result.replaceChildren(el("h3", "good", "Draft saved"), el("p", "", "No activation authorized. Refresh to view saved drafts."));
      if (!state.proposals?.some(x => Object.keys(body).every(key => x[key] === body[key]))) {
        (state.proposals ??= []).push(saved);
      }
    } catch (e) {
      if (!result.isConnected) return;
      if (e.status === 401) return load();
      result.textContent = e.status === 409 ? "Inventory changed. Refresh and recalculate." :
        "Save outcome unknown. Refresh and check saved drafts before trying again.";
    }
  }
  targets();
  panel.append(controls, permission, result);
  return panel;
}

login();
