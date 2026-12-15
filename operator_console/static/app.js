"use strict";

/* Operator console (D69-UI-2, plan item 227).
 *
 * Everything that comes from the database or from evidence is written with textContent. No
 * markup is built from data, no link is made, and the only highlighting is a string cut at the
 * proposal's target and wrapped in mark elements. The token is read from the hash once, the hash
 * is cleared at once, and the token lives in this closure only.
 */
(function () {
  const POLL_MS = 1000;
  const MAX_ROUNDS = 8;
  const TOKEN_HEADER = "X-Operator-Token";
  const APPROVE_BODY = { approved_scope: "this_proposal_only", valid_for_seconds: 600 };

  const token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
  history.replaceState(null, "", location.pathname + location.search);

  const ROLE_NAMES = { supervisor: "Supervisor", worker: "Worker", reviewer: "Reviewer" };
  const STOP_TEXT = {
    signal_or_once: "收到停止訊號，或只跑一回合",
    cap_reached: "達到上限",
    no_progress: "連續回合沒有進展",
    stop_event: "停止事件",
    startup_check_refused: "啟動檢查拒絕",
    lock_held: "另一個執行已持有鎖",
    lock_lost: "鎖遺失",
    audit_failed: "稽核紀錄寫不進去",
    db_lost: "資料庫連線中斷",
    fault_outside_the_list: "清單外的錯誤",
  };
  const DECISION_TEXT = { ALLOW: "允許", HUMAN_APPROVAL: "需要人工批准", DENY: "拒絕" };

  const state = {
    engagementId: null,
    runId: null,
    next: 0,
    events: [],
    decisions: [],
    pending: [],
    selected: null,
    run: null,
    timer: null,
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setError(message) {
    $("error-line").textContent = message || "";
  }

  async function api(method, path, body) {
    const headers = { [TOKEN_HEADER]: token };
    const options = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    if (!response.ok) {
      const failure = new Error("HTTP " + response.status);
      failure.status = response.status;
      throw failure;
    }
    const type = response.headers.get("content-type") || "";
    return type.includes("application/json") ? response.json() : response.text();
  }

  function clock(ms) {
    return new Date(ms).toISOString().slice(11, 19);
  }

  function tickClock() {
    $("utc-clock").textContent = clock(Date.now()) + " UTC";
  }

  /* the left column */

  function eventRow(event) {
    const at = Math.round(event.at * 1000);
    const common = { ms: at };
    switch (event.type) {
      case "enrolled":
        return { ...common, what: "登記 engagement", result: "以 " + event.purpose + " 登記" };
      case "banner":
        return { ...common, what: "啟動橫幅", result: "harness 列出啟動事實" };
      case "call": {
        const name = ROLE_NAMES[event.role] || event.role;
        const tokens = event.input_tokens + " 進，" + event.output_tokens + " 出";
        return { ...common, what: name + " 呼叫", result: event.failed ? "失敗" : tokens };
      }
      case "round":
        return { ...common, what: "第 " + event.number + " 回合",
                 result: event.progress ? "有進展" : "沒有進展" };
      case "refusal":
        return { ...common, what: "harness 拒絕", result: event.side + "：" + event.reason };
      case "stop":
        return { ...common, what: "停止",
                 result: (STOP_TEXT[event.reason] || event.reason) + "，exit code " + event.code };
      case "withdrawn":
        return { ...common, what: "撤回登記", result: event.result };
      case "error":
        return { ...common, what: "錯誤", result: event.where + (event.kind ? "：" + event.kind : "") };
      default:
        return { ...common, what: event.type, result: "" };
    }
  }

  function decisionRow(decision) {
    const ms = Date.parse(decision.created_at);
    const target = decision.target_value || "";
    return {
      ms: Number.isNaN(ms) ? 0 : ms,
      what: "提議決定",
      result: decision.action + " " + target + "：" + (DECISION_TEXT[decision.decision] || decision.decision),
      proposalId: decision.proposal_id,
    };
  }

  function renderTimeline() {
    const rows = state.events.map(eventRow).concat(state.decisions.map(decisionRow));
    rows.sort((a, b) => a.ms - b.ms);
    const list = $("timeline");
    clear(list);
    for (const row of rows) {
      const item = el("li", "row");
      item.appendChild(el("span", "time", clock(row.ms)));
      item.appendChild(el("span", "what", row.what));
      item.appendChild(el("span", "result", row.result));
      if (row.proposalId) {
        item.classList.add("clickable");
        item.tabIndex = 0;
        item.setAttribute("role", "button");
        if (state.selected === row.proposalId) item.classList.add("selected");
        const open = () => select(row.proposalId);
        item.addEventListener("click", open);
        item.addEventListener("keydown", (key) => {
          if (key.key === "Enter" || key.key === " ") { key.preventDefault(); open(); }
        });
      }
      list.appendChild(item);
    }
  }

  function renderAgents() {
    const list = $("agents");
    clear(list);
    for (const role of ["supervisor", "worker", "reviewer"]) {
      const calls = state.events.filter((e) => e.type === "call" && e.role === role);
      const item = el("li", "agent");
      item.appendChild(el("span", "name", ROLE_NAMES[role]));
      if (calls.length === 0) {
        item.appendChild(el("span", "note", "沒有觀察到呼叫事件"));
      } else {
        const last = calls[calls.length - 1];
        const state_ = last.failed ? "最近一次失敗" : "最近一次成功";
        item.appendChild(el("span", "note",
          state_ + "，共 " + calls.length + " 次，" + last.model + "，" + clock(Math.round(last.at * 1000))));
      }
      list.appendChild(item);
    }
  }

  function currentRound() {
    let round = 0;
    for (const event of state.events) if (event.type === "round") round = event.number;
    return round;
  }

  function renderRun() {
    const run = state.run;
    $("run-title").textContent = run ? "Run " + run.run_id : "尚未啟動";
    const round = currentRound();
    $("round-text").textContent = "Round " + round + " of " + MAX_ROUNDS;
    const cells = $("rounds").children;
    for (let i = 0; i < cells.length; i += 1) cells[i].classList.toggle("on", i < round);

    const status = $("run-status");
    status.className = "status";
    const stop = state.events.filter((e) => e.type === "stop").pop();
    if (!run) {
      status.textContent = "尚未啟動";
    } else if (run.state === "running") {
      status.classList.add("running");
      status.textContent = "執行中";
    } else if (state.pending.length > 0) {
      status.classList.add("waiting");
      status.textContent = "等待批准（" + state.pending.length + " 件）" + stopSuffix(run, stop);
    } else {
      status.textContent = "已停止" + stopSuffix(run, stop);
    }
    $("stop-run").disabled = !(run && run.state === "running");
    $("start-run").disabled = !state.engagementId || Boolean(run && run.state === "running");
  }

  function stopSuffix(run, stop) {
    const reason = stop ? "，原因：" + (STOP_TEXT[stop.reason] || stop.reason) : "";
    return "，exit code " + run.exit_code + reason;
  }

  /* the right column */

  function appendHighlighted(parent, value, needle) {
    if (!needle || !value.includes(needle)) {
      parent.appendChild(document.createTextNode(value));
      return;
    }
    const parts = value.split(needle);
    parts.forEach((part, index) => {
      if (index > 0) {
        const mark = document.createElement("mark");
        mark.textContent = needle;
        parent.appendChild(mark);
      }
      parent.appendChild(document.createTextNode(part));
    });
  }

  function definition(list, label, value) {
    list.appendChild(el("dt", null, label));
    const term = el("dd");
    if (value instanceof Node) term.appendChild(value); else term.textContent = String(value);
    list.appendChild(term);
  }

  function targetValue(proposal) {
    const identity = proposal.target && proposal.target.logical_identity;
    return identity ? String(identity.value) : "";
  }

  async function renderDetail(proposal) {
    const pane = $("detail");
    clear(pane);
    const needle = targetValue(proposal);
    const head = el("div", "detail-head");
    const badge = el("span", "badge", proposal.decision);
    if (proposal.decision === "HUMAN_APPROVAL") badge.classList.add("human");
    if (proposal.decision === "DENY") badge.classList.add("deny");
    head.appendChild(badge);
    head.appendChild(el("span", "code", proposal.proposal_id));
    pane.appendChild(head);

    const approval = proposal.approval.state;
    if (proposal.decision === "HUMAN_APPROVAL") {
      const text = { pending: "需要人工批准", approved: "已批准", denied: "已拒絕" }[approval];
      const notice = el("p", "notice", text);
      if (approval === "pending") notice.classList.add("waiting");
      if (approval === "denied") notice.classList.add("denied");
      pane.appendChild(notice);
    }

    const list = el("dl", "field-list");
    definition(list, "決定", DECISION_TEXT[proposal.decision] || proposal.decision);
    definition(list, "動作", proposal.action);
    definition(list, "目標", target(proposal, needle));
    const auth = proposal.authorization;
    const scope = auth.scope
      ? auth.scope.type + " " + auth.scope.value + "（" + auth.scope.allowed_actions.join("、") + "）"
      : "沒有找到授權範圍物件";
    definition(list, "授權範圍", scope + (auth.in_scope ? "；目標在範圍內" : "；目標不在範圍內"));
    if (proposal.reviewer && reviewerText(proposal.reviewer)) {
      definition(list, "Reviewer 意見", reviewerText(proposal.reviewer));
    }
    pane.appendChild(list);

    pane.appendChild(el("h3", "block-title",
      proposal.decision === "HUMAN_APPROVAL" ? "為什麼需要批准"
        : proposal.decision === "DENY" ? "為什麼被拒絕" : "決定的理由"));
    const reasons = el("ul", "reasons");
    if (proposal.reasons.length === 0) {
      reasons.appendChild(el("li", null, "沒有需要人工處理或拒絕的理由。"));
    }
    for (const reason of proposal.reasons) {
      const item = el("li");
      item.appendChild(document.createTextNode(reason.text === null ? reason.code : reason.text));
      if (reason.text !== null) {
        item.appendChild(document.createTextNode(" "));
        item.appendChild(el("span", "code", reason.code));
      }
      reasons.appendChild(item);
    }
    pane.appendChild(reasons);

    if (proposal.discovery && proposal.discovery.evidence_id) {
      pane.appendChild(el("h3", "block-title", "來源證據：" + proposal.discovery.evidence_id));
      const excerpt = el("pre", "excerpt");
      pane.appendChild(excerpt);
      try {
        const path = "/api/engagements/" + state.engagementId + "/evidence/" +
          proposal.discovery.evidence_id + "/excerpt";
        appendHighlighted(excerpt, await api("GET", path), needle);
      } catch (failure) {
        excerpt.textContent = "讀不到證據摘錄（" + failure.message + "）";
      }
    }

    const details = el("details");
    details.appendChild(el("summary", null, "Policy 細節"));
    const policy = el("dl", "field-list");
    definition(policy, "pipeline stage", proposal.policy.pipeline_stage);
    definition(policy, "stage detail", proposal.policy.stage_detail || "");
    definition(policy, "policy 版本", proposal.policy.decided_policy_version);
    definition(policy, "decision reasons", proposal.reasons.map((r) => r.code).join("、") || "無");
    definition(policy, "discovery", JSON.stringify(proposal.discovery));
    if (proposal.reviewer && proposal.reviewer.reviewer_hints) {
      definition(policy, "reviewer hints", JSON.stringify(proposal.reviewer.reviewer_hints));
    }
    details.appendChild(policy);
    pane.appendChild(details);

    if (proposal.decision === "HUMAN_APPROVAL" && approval === "pending") {
      const actions = $("tpl-actions").content.cloneNode(true);
      pane.appendChild(actions);
      $("approve").addEventListener("click", () => decide("approve", proposal.proposal_id));
      $("deny").addEventListener("click", () => decide("deny", proposal.proposal_id));
    }
  }

  function target(proposal, needle) {
    const identity = proposal.target && proposal.target.logical_identity;
    const holder = el("span");
    holder.appendChild(document.createTextNode((identity ? identity.type : "?") + " "));
    appendHighlighted(holder, needle, needle);
    return holder;
  }

  function reviewerText(reviewer) {
    const parts = [];
    if (reviewer.risk_hint) parts.push("風險：" + reviewer.risk_hint);
    if (reviewer.possible_sensitive_data_hint.length > 0) {
      parts.push("可能的敏感資料：" + reviewer.possible_sensitive_data_hint.join("、"));
    }
    return parts.join("；");
  }

  async function select(proposalId) {
    state.selected = proposalId;
    renderTimeline();
    try {
      const path = "/api/engagements/" + state.engagementId + "/proposals/" + proposalId;
      await renderDetail(await api("GET", path));
    } catch (failure) {
      setError("讀不到提議（" + failure.message + "）");
    }
  }

  async function decide(kind, proposalId) {
    setError("");
    try {
      const path = "/api/engagements/" + state.engagementId + "/approvals/" + proposalId + "/" + kind;
      await api("POST", path, kind === "approve" ? APPROVE_BODY : {});
      await refresh();
      await select(proposalId);
    } catch (failure) {
      setError("操作失敗（" + failure.message + "）");
    }
  }

  /* the data */

  async function refresh() {
    if (!state.engagementId) return;
    const base = "/api/engagements/" + state.engagementId;
    const overview = await api("GET", base + "/overview");
    state.decisions = overview.state.recent_decisions.slice().reverse();
    state.pending = await api("GET", base + "/approvals");
    renderTimeline();
    renderRun();
    const pendingFirst = state.pending[0];
    if (!state.selected && pendingFirst) await select(pendingFirst.proposal_id);
  }

  async function poll() {
    state.timer = null;
    try {
      const run = await api("GET", "/api/runs/" + state.runId);
      const batch = await api("GET", "/api/runs/" + state.runId + "/events?after=" + state.next);
      state.run = run;
      state.events = state.events.concat(batch.events);
      state.next = batch.next;
      renderTimeline();
      renderAgents();
      renderRun();
      if (batch.events.some((e) => e.type === "round" || e.type === "stop")) await refresh();
      if (run.state === "finished") {
        await refresh();
        renderRun();
        return;
      }
    } catch (failure) {
      setError("輪詢失敗（" + failure.message + "）");
      return;
    }
    state.timer = setTimeout(poll, POLL_MS);
  }

  /* the buttons */

  async function createEngagement() {
    setError("");
    try {
      const made = await api("POST", "/api/sim/engagements");
      state.engagementId = made.engagement_id;
      state.runId = null;
      state.run = null;
      state.events = [];
      state.decisions = [];
      state.pending = [];
      state.selected = null;
      state.next = 0;
      $("engagement-id").textContent = made.engagement_id;
      clear($("detail"));
      $("detail").appendChild(el("p", "empty", "選取左側時間軸中的提議，這裡會顯示它的詳細內容。"));
      renderTimeline();
      renderAgents();
      renderRun();
    } catch (failure) {
      setError(failure.status === 409
        ? "還沒有發布全域 baseline：請先用 scripts/manage_global_policy.py 發布，再建立 engagement。"
        : "建立失敗（" + failure.message + "）");
    }
  }

  async function startRun() {
    setError("");
    if (state.timer) clearTimeout(state.timer);
    try {
      const scenario = $("scenario").value;
      const run = await api("POST",
        "/api/engagements/" + state.engagementId + "/runs?scenario=" + encodeURIComponent(scenario));
      state.runId = run.run_id;
      state.run = run;
      state.events = [];
      state.decisions = [];
      state.pending = [];
      state.selected = null;
      state.next = 0;
      renderTimeline();
      renderAgents();
      renderRun();
      state.timer = setTimeout(poll, 0);
    } catch (failure) {
      setError("啟動失敗（" + failure.message + "）");
    }
  }

  async function stopRun() {
    setError("");
    try {
      await api("POST", "/api/runs/" + state.runId + "/stop");
    } catch (failure) {
      setError("停止失敗（" + failure.message + "）");
    }
  }

  $("create-engagement").addEventListener("click", createEngagement);
  $("start-run").addEventListener("click", startRun);
  $("stop-run").addEventListener("click", stopRun);
  tickClock();
  setInterval(tickClock, POLL_MS);
  renderAgents();
  renderRun();
})();
