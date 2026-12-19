const API_VERSION = "2026-09-17";
const WS_PROTOCOL = "advance.client.2026-09-17";
const state = {
  token: "",
  csrf: "",
  socket: null,
  eventCursor: null,
  reconnectTimer: null,
  replyTo: null,
};
const cf = /[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/gu;

function safeText(value) {
  const source = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  const text = source.replace(cf, "");
  return { text, changed: text !== source };
}

function render(container, value, actions = []) {
  const fragment = document.querySelector("#record-template").content.cloneNode(true);
  const safe = safeText(value);
  const article = fragment.querySelector("article");
  const pre = fragment.querySelector("pre");
  pre.textContent = safe.text;
  pre.dir = "auto";
  fragment.querySelector(".warning").hidden = !safe.changed;
  const actionBar = fragment.querySelector(".actions");
  for (const action of actions) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = action.label;
    button.addEventListener("click", action.run, { once: true });
    actionBar.append(button);
  }
  container.append(article);
}

async function request(path, { method = "GET", body, mutation = false } = {}) {
  if (!path.startsWith("/client/")) throw new Error("public Client API path required");
  const headers = { "x-advance-api-version": API_VERSION };
  if (state.token) headers.authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  if (mutation) {
    headers["x-csrf-token"] = state.csrf;
    headers["idempotency-key"] = crypto.randomUUID();
  }
  const response = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const envelope = await response.json();
  if (!response.ok || envelope.error) throw new Error(envelope.error?.message || `HTTP ${response.status}`);
  return envelope.data;
}

async function requestEnvelope(path, { method = "GET", body, mutation = false } = {}) {
  if (!path.startsWith("/client/")) throw new Error("public Client API path required");
  const headers = { "x-advance-api-version": API_VERSION };
  if (state.token) headers.authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  if (mutation) {
    headers["x-csrf-token"] = state.csrf;
    headers["idempotency-key"] = crypto.randomUUID();
  }
  const response = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return response.json();
}

document.querySelector("#login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const input = document.querySelector("#bootstrap-code");
  const code = input.value;
  input.value = "";
  const data = await request("/client/session/login", {
    method: "POST",
    body: { bootstrap_code: code, platform: "web" },
  });
  state.token = data.token;
  state.csrf = data.csrf_token || "";
  document.querySelector("#connection").textContent = "connected";
  connectDashboard();
  await Promise.allSettled([
    refreshGrants(),
    refreshAgents(),
    refreshConversation(),
    refreshExecutions(),
    refreshRuns(),
    refreshTools(),
    refreshDevices(),
    refreshContext(),
  ]);
});

document.querySelector("#history-form").addEventListener("submit", async event => {
  event.preventDefault();
  const kind = document.querySelector("#history-kind").value;
  const id = encodeURIComponent(document.querySelector("#history-id").value);
  const data = await request(`/client/${kind}/${id}/history`);
  const target = document.querySelector("#history");
  target.replaceChildren();
  for (const item of data.entries || []) render(target, item);
});

async function decide(grant, action) {
  const encoded = encodeURIComponent(grant.request_id);
  const body = { decision_revision: grant.decision_revision };
  if (action === "deny") {
    const reason = window.prompt("Reason for denial");
    if (!reason) return;
    body.reason = reason;
  }
  await request(`/client/grants/pending/${encoded}:${action}`, { method: "POST", body, mutation: true });
  await refreshGrants();
}

async function refreshGrants() {
  const target = document.querySelector("#grants");
  target.replaceChildren();
  try {
    const data = await request("/client/grants/pending");
    for (const grant of data.requests || []) {
      render(target, grant, [
        { label: "Approve", run: () => decide(grant, "approve") },
        { label: "Deny", run: () => decide(grant, "deny") },
      ]);
    }
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#refresh-grants").addEventListener("click", refreshGrants);

async function controlAgent(agentId, action) {
  const body = action === "stop" ? { reason: "manual" } : { reason: "manual" };
  await request(`/client/agents/${encodeURIComponent(agentId)}:${action}`, {
    method: "POST",
    body,
    mutation: true,
  });
  await refreshAgents();
}

async function refreshAgents() {
  const target = document.querySelector("#agents");
  if (!target) return;
  target.replaceChildren();
  try {
    const data = await request("/client/agents");
    for (const agent of data.agents || []) {
      render(target, agent, [
        { label: "Stop", run: () => controlAgent(agent.agent_id, "stop") },
        { label: "Pause", run: () => controlAgent(agent.agent_id, "pause") },
        { label: "Resume", run: () => controlAgent(agent.agent_id, "resume") },
      ]);
    }
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#refresh-agents")?.addEventListener("click", refreshAgents);

async function controlExecution(executionId, action) {
  const encoded = encodeURIComponent(executionId);
  if (action === "delete") {
    await request(`/client/executions/${encoded}`, {
      method: "DELETE",
      mutation: true,
    });
  } else {
    await request(`/client/executions/${encoded}:${action}`, {
      method: "POST",
      body: { reason: "manual" },
      mutation: true,
    });
  }
  await Promise.allSettled([refreshExecutions(), refreshAgents()]);
}

async function refreshExecutions() {
  const target = document.querySelector("#executions");
  if (!target) return;
  target.replaceChildren();
  const viewSelect = document.querySelector("#executions-view");
  const lifecycleKind = viewSelect?.value || undefined;
  try {
    const data = await request("/client/executions:query", {
      method: "POST",
      body: lifecycleKind ? { lifecycle_kind: lifecycleKind } : {},
    });
    for (const item of data.executions || []) {
      render(target, item, [
        { label: "Run", run: () => controlExecution(item.execution_id, "run") },
        { label: "Pause", run: () => controlExecution(item.execution_id, "pause") },
        { label: "Resume", run: () => controlExecution(item.execution_id, "resume") },
        { label: "Stop", run: () => controlExecution(item.execution_id, "stop") },
        { label: "Restart", run: () => controlExecution(item.execution_id, "restart") },
        { label: "Delete", run: () => controlExecution(item.execution_id, "delete") },
      ]);
    }
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#refresh-executions")?.addEventListener("click", refreshExecutions);
document.querySelector("#executions-view")?.addEventListener("change", refreshExecutions);

async function mutateRun(runId, action) {
  const body = action === "resume" ? { reason: "manual" } : {};
  await request(`/client/runs/${encodeURIComponent(runId)}:${action}`, {
    method: "POST",
    body,
    mutation: true,
  });
  await refreshRuns();
}

async function refreshRuns() {
  const target = document.querySelector("#runs");
  target.replaceChildren();
  try {
    const data = await request("/client/runs");
    for (const run of data.runs || []) {
      render(target, run, [
        { label: "Pause", run: () => mutateRun(run.run_id, "pause") },
        { label: "Resume", run: () => mutateRun(run.run_id, "resume") },
        { label: "Cancel", run: () => mutateRun(run.run_id, "cancel") },
      ]);
    }
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#refresh-runs").addEventListener("click", refreshRuns);

function setReplyDraft(reply) {
  state.replyTo = reply;
  const hint = document.querySelector("#message-reply-hint");
  const clearBtn = document.querySelector("#message-clear-reply");
  if (!hint || !clearBtn) return;
  if (reply) {
    hint.textContent = `Replying to ${reply.role} (${reply.turn_key})`;
    hint.hidden = false;
    clearBtn.hidden = false;
  } else {
    hint.textContent = "";
    hint.hidden = true;
    clearBtn.hidden = true;
  }
}

document.querySelector("#message-clear-reply")?.addEventListener("click", () => setReplyDraft(null));

async function renameTopic(agent, topic, resetToAuto) {
  const body = resetToAuto ? { reset_to_auto: true } : { title: window.prompt("New topic title", topic.title) || "" };
  if (!resetToAuto && !body.title.trim()) return;
  await request(
    `/client/agents/${encodeURIComponent(agent)}/topics/${encodeURIComponent(topic.task_id)}:rename`,
    { method: "POST", body, mutation: true },
  );
  await refreshConversation();
}

async function inspectTurnDetail(agent, turnKey) {
  const target = document.querySelector("#conversation");
  if (!target) return;
  const detail = await request(`/client/agents/${encodeURIComponent(agent)}/conversation/turn:detail`, {
    method: "POST",
    body: { turn_key: turnKey },
  });
  render(target, detail);
}

async function refreshConversation() {
  const agent = document.querySelector("#conversation-agent")?.value || "root";
  const select = document.querySelector("#conversation-topic");
  const topicsTarget = document.querySelector("#conversation-topics");
  const turnsTarget = document.querySelector("#conversation");
  if (!turnsTarget || !topicsTarget) return;
  const selectedTopic = select?.value || "";
  topicsTarget.replaceChildren();
  turnsTarget.replaceChildren();
  try {
    const [topicData, pageData] = await Promise.all([
      request(`/client/agents/${encodeURIComponent(agent)}/topics`),
      request(`/client/agents/${encodeURIComponent(agent)}/conversation:query`, {
        method: "POST",
        body: selectedTopic ? { task_id: selectedTopic, limit: 30 } : { limit: 30 },
      }),
    ]);
    if (select) {
      select.replaceChildren();
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All topics";
      select.append(allOpt);
      for (const topic of topicData.topics || []) {
        const opt = document.createElement("option");
        opt.value = topic.task_id;
        opt.textContent = `${topic.title} (${topic.turns_total})`;
        if (topic.task_id === selectedTopic) opt.selected = true;
        select.append(opt);
        render(topicsTarget, topic, [
          { label: "Rename", run: () => renameTopic(agent, topic, false) },
          { label: "Auto title", run: () => renameTopic(agent, topic, true) },
        ]);
      }
    }
    for (const turn of pageData.turns || []) {
      const actions = [
        {
          label: "Reply assistant",
          run: () => {
            document.querySelector("#message-to").value = `agent:${agent}`;
            setReplyDraft({
              turn_key: turn.turn_key,
              message_id: turn.message_id || undefined,
              role: "assistant",
              excerpt: (turn.assistant_text || "").slice(0, 200),
            });
          },
        },
        {
          label: "Reply user",
          run: () => {
            document.querySelector("#message-to").value = `agent:${agent}`;
            setReplyDraft({
              turn_key: turn.turn_key,
              message_id: turn.message_id || undefined,
              role: "user",
              excerpt: (turn.user_text || "").slice(0, 200),
            });
          },
        },
      ];
      if ((turn.tool_call_count || 0) > 0) {
        actions.push({ label: `Tools (${turn.tool_call_count})`, run: () => inspectTurnDetail(agent, turn.turn_key) });
      }
      render(turnsTarget, turn, actions);
    }
  } catch (error) {
    render(turnsTarget, { error: String(error.message || error) });
  }
}

document.querySelector("#conversation-form")?.addEventListener("submit", async event => {
  event.preventDefault();
  await refreshConversation();
});
document.querySelector("#conversation-topic")?.addEventListener("change", refreshConversation);

document.querySelector("#message-form").addEventListener("submit", async event => {
  event.preventDefault();
  const to = document.querySelector("#message-to").value;
  const payload = document.querySelector("#message-payload").value;
  const selectedTopic = document.querySelector("#conversation-topic")?.value || "";
  const body = { to, payload };
  if (state.replyTo) {
    body.reply_to = state.replyTo;
  } else if (selectedTopic) {
    body.task_id = selectedTopic;
  }
  const data = await request("/client/messages", {
    method: "POST",
    body,
    mutation: true,
  });
  setReplyDraft(null);
  const target = document.querySelector("#messages");
  render(target, data);
});

async function refreshTools() {
  const target = document.querySelector("#tools");
  target.replaceChildren();
  try {
    const data = await request("/client/tools");
    for (const tool of data.wasm || []) render(target, tool);
    for (const tool of data.mcp || []) render(target, tool);
    for (const skill of data.skills || []) render(target, skill);
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#refresh-tools").addEventListener("click", refreshTools);

async function refreshContext() {
  const target = document.querySelector("#context");
  target.replaceChildren();
  const agent = document.querySelector("#context-agent").value || "root";
  try {
    const data = await request(`/client/agents/${encodeURIComponent(agent)}/context`);
    render(target, data);
  } catch (error) {
    render(target, { error: String(error.message || error) });
  }
}
document.querySelector("#context-form").addEventListener("submit", async event => {
  event.preventDefault();
  await refreshContext();
});
document.querySelector("#refresh-context").addEventListener("click", refreshContext);

async function refreshDevices() {
  const target = document.querySelector("#devices");
  target.replaceChildren();
  const envelope = await requestEnvelope("/client/devices");
  render(target, envelope);
}
document.querySelector("#refresh-devices").addEventListener("click", refreshDevices);

function connectDashboard() {
  if (state.socket) state.socket.close();
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  state.socket = new WebSocket(
    `${protocol}//${location.host}/client/events/stream`,
    [WS_PROTOCOL, `advance.bearer.${state.token}`],
  );
  state.socket.addEventListener("open", () => {
    if (state.eventCursor) state.socket.send(JSON.stringify(state.eventCursor));
  });
  state.socket.addEventListener("message", async event => {
    try {
      const envelope = JSON.parse(event.data);
      if (envelope.error) { console.error(envelope.error.message); return; }
      if (envelope.data?.cursor) {
        state.eventCursor = {
          stream_id: envelope.data.cursor.stream_id,
          last_event_id: envelope.data.cursor.last_event_id,
        };
      }
      for (const item of envelope.data?.events || []) {
        if (item.event_type === "genui.emitted" && item.data?.document_json) {
          try {
            const { renderGenUiDocument } = await import("./genui-renderer.js");
            renderGenUiDocument(document.querySelector("#genui"), item.data.document_json);
          } catch (_e) { /* genui renderer unavailable — skip, don't break console */ }
          continue;
        }
        render(document.querySelector("#events"), item);
      }
    } catch (e) { console.error("event handler error:", e); }
  });
  state.socket.addEventListener("close", () => {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = setTimeout(connectDashboard, 2000);
  });
}
