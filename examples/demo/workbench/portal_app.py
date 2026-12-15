#!/usr/bin/env python3
"""In-sandbox interactive Operations Approval Portal & Workspace HTTP server.

Runs inside the hardened workbench container on 127.0.0.1:18090 so Chromium CDP
can browse realistic interactive web apps (search, filter, ticket drawer,
high-risk human-in-the-loop approval) and generated workspace dashboards with
zero external internet dependency.
"""

from __future__ import annotations

import json
import mimetypes
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

WORKSPACE_ROOT = "/mnt/user-data"

INITIAL_TICKETS = [
    {
        "id": "CHG-2026-409",
        "title": "Production API Gateway Canary Rollout (20% -> 100%)",
        "env": "Production",
        "owner": "platform-sre",
        "risk": "HIGH",
        "status": "PENDING_APPROVAL",
        "note": "",
        "approved_by": "",
    },
    {
        "id": "CHG-2026-412",
        "title": "Production Redis Cluster TLS Certificate Rotation",
        "env": "Production",
        "owner": "secops",
        "risk": "HIGH",
        "status": "PENDING_APPROVAL",
        "note": "",
        "approved_by": "",
    },
    {
        "id": "CHG-2026-415",
        "title": "Staging Browser Pool Warm Size 4 -> 8",
        "env": "Staging",
        "owner": "runtime-team",
        "risk": "LOW",
        "status": "APPROVED",
        "note": "Auto-approved in staging",
        "approved_by": "policy-bot",
    },
    {
        "id": "CHG-2026-418",
        "title": "Production Database Read-Replica Autoscale Policy",
        "env": "Production",
        "owner": "data-infra",
        "risk": "MEDIUM",
        "status": "PENDING_APPROVAL",
        "note": "",
        "approved_by": "",
    },
]

TICKETS = [dict(t) for t in INITIAL_TICKETS]

PORTAL_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>Ops Portal · Production Change Approval</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "DejaVu Sans", -apple-system, BlinkMacSystemFont, sans-serif; background: #0b1120; color: #e2e8f0; }
  .topbar { background: #111827; border-bottom: 1px solid #1e293b; padding: 14px 28px; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-weight: 700; font-size: 17px; color: #38bdf8; letter-spacing: 0.02em; }
  .pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #1e293b; color: #94a3b8; border: 1px solid #334155; }
  .wrap { max-width: 1180px; margin: 22px auto; padding: 0 24px; display: grid; grid-template-columns: 1.35fr 1fr; gap: 20px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px; }
  .controls { display: flex; gap: 10px; margin-bottom: 14px; }
  input, textarea { background: #0f172a; border: 1px solid #334155; color: #f8fafc; border-radius: 8px; padding: 9px 12px; font-size: 14px; outline: none; }
  input:focus, textarea:focus { border-color: #38bdf8; }
  .btn { border: 1px solid #334155; background: #1e293b; color: #e2e8f0; border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }
  .btn:hover { background: #334155; }
  .btn.active { background: #0284c7; border-color: #38bdf8; color: #fff; }
  .btn.approve { background: #16a34a; border-color: #22c55e; color: #fff; width: 100%; padding: 12px; font-size: 15px; margin-top: 12px; }
  .btn.approve:hover { background: #15803d; }
  .btn.approve:disabled { background: #1e293b; border-color: #334155; color: #64748b; cursor: not-allowed; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: #94a3b8; font-weight: 600; padding: 9px 8px; border-bottom: 1px solid #1f2937; }
  td { padding: 11px 8px; border-bottom: 1px solid #1e293b; cursor: pointer; }
  tr.row:hover { background: #1e293b; }
  tr.selected { background: #0c4a6e !important; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; }
  .risk-HIGH { background: #7f1d1d; color: #fecaca; }
  .risk-MEDIUM { background: #78350f; color: #fde68a; }
  .risk-LOW { background: #14532d; color: #bbf7d0; }
  .st-PENDING_APPROVAL { background: #422006; color: #fbbf24; }
  .st-APPROVED { background: #052e16; color: #4ade80; }
  .detail-title { font-size: 18px; font-weight: 700; margin: 4px 0 10px; color: #f8fafc; }
  .kv { display: grid; grid-template-columns: 95px 1fr; gap: 6px; font-size: 13px; margin-bottom: 12px; color: #cbd5e1; }
  .kv span:first-child { color: #94a3b8; }
  .warn-box { background: #451a03; border: 1px solid #f59e0b; color: #fde68a; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin: 12px 0; }
  .ok-box { background: #052e16; border: 1px solid #22c55e; color: #86efac; border-radius: 8px; padding: 12px; font-size: 13px; margin-top: 12px; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">CloudOps Change Portal · Sandbox Demo App</div>
    <div class="pill" id="stats-pill">Loading...</div>
  </div>
  <div class="wrap">
    <div class="card">
      <div class="controls">
        <input id="search-input" type="text" placeholder="Search environment or ticket ID..." style="flex:1" />
        <button class="btn active" id="filter-all" onclick="setFilter('ALL')">All</button>
        <button class="btn" id="filter-prod" onclick="setFilter('Production')">Production</button>
        <button class="btn" id="filter-pending" onclick="setFilter('PENDING_APPROVAL')">Pending</button>
      </div>
      <table>
        <thead>
          <tr><th>ID</th><th>Title</th><th>Env</th><th>Risk</th><th>Status</th></tr>
        </thead>
        <tbody id="ticket-rows"></tbody>
      </table>
    </div>
    <div class="card" id="detail-panel">
      <div style="color:#94a3b8;font-size:13px;">Select a change ticket on the left to inspect &amp; approve.</div>
    </div>
  </div>
<script>
let allTickets = [];
let selectedId = null;
let currentFilter = 'ALL';

async function loadTickets() {
  const res = await fetch('/api/tickets');
  allTickets = await res.json();
  if (!selectedId && allTickets.length) selectedId = allTickets[0].id;
  render();
}

function setFilter(f) {
  currentFilter = f;
  ['all','prod','pending'].forEach(k => document.getElementById('filter-'+k).classList.remove('active'));
  if (f === 'ALL') document.getElementById('filter-all').classList.add('active');
  if (f === 'Production') document.getElementById('filter-prod').classList.add('active');
  if (f === 'PENDING_APPROVAL') document.getElementById('filter-pending').classList.add('active');
  render();
}

function getFiltered() {
  const q = (document.getElementById('search-input').value || '').trim().toLowerCase();
  return allTickets.filter(t => {
    if (currentFilter === 'Production' && t.env !== 'Production') return false;
    if (currentFilter === 'PENDING_APPROVAL' && t.status !== 'PENDING_APPROVAL') return false;
    if (q && !(t.id + ' ' + t.title + ' ' + t.env + ' ' + t.owner).toLowerCase().includes(q)) return false;
    return true;
  });
}

function selectTicket(id) {
  selectedId = id;
  render();
}

async function approveTicket(id) {
  const noteEl = document.getElementById('approval-note');
  const note = noteEl ? noteEl.value : 'Verified in sandbox';
  const res = await fetch('/api/tickets/approve', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({id, note, approved_by: 'human-or-agent-operator'})
  });
  if (res.ok) await loadTickets();
}

function render() {
  const rows = getFiltered();
  const pendingCount = allTickets.filter(t => t.status === 'PENDING_APPROVAL').length;
  document.getElementById('stats-pill').textContent = `Total: ${allTickets.length} · Pending: ${pendingCount}`;
  const tbody = document.getElementById('ticket-rows');
  tbody.innerHTML = rows.map(t => `
    <tr class="row ${t.id === selectedId ? 'selected' : ''}" data-id="${t.id}" onclick="selectTicket('${t.id}')">
      <td style="font-family:monospace;color:#7dd3fc;">${t.id}</td>
      <td>${t.title}</td>
      <td>${t.env}</td>
      <td><span class="tag risk-${t.risk}">${t.risk}</span></td>
      <td><span class="tag st-${t.status}">${t.status}</span></td>
    </tr>
  `).join('');

  const cur = allTickets.find(t => t.id === selectedId) || rows[0];
  const panel = document.getElementById('detail-panel');
  if (!cur) { panel.innerHTML = '<div style="color:#94a3b8;">No matching tickets.</div>'; return; }
  panel.innerHTML = `
    <div style="font-family:monospace;color:#38bdf8;font-size:13px;">${cur.id}</div>
    <div class="detail-title">${cur.title}</div>
    <div class="kv">
      <span>Environment</span><span><b>${cur.env}</b></span>
      <span>Owner</span><span>${cur.owner}</span>
      <span>Risk Level</span><span><span class="tag risk-${cur.risk}">${cur.risk}</span></span>
      <span>Status</span><span id="detail-status"><span class="tag st-${cur.status}">${cur.status}</span></span>
    </div>
    ${cur.risk === 'HIGH' && cur.status === 'PENDING_APPROVAL' ? `
      <div class="warn-box">
        <b>High-Risk Gate:</b> Production rollout requires explicit operator review. Use Workbench <b>Human Takeover</b> to verify and click Approve directly!
      </div>` : ''}
    <label style="display:block;font-size:12px;color:#94a3b8;margin-bottom:6px;">Audit / Review Note</label>
    <textarea id="approval-note" rows="3" style="width:100%" placeholder="Enter approval justification...">${cur.note || ''}</textarea>
    <button id="approve-btn" class="btn approve" ${cur.status === 'APPROVED' ? 'disabled' : ''} onclick="approveTicket('${cur.id}')">
      ${cur.status === 'APPROVED' ? 'Approved (' + cur.approved_by + ')' : 'Approve & Release Change'}
    </button>
    ${cur.status === 'APPROVED' ? `<div class="ok-box" id="approval-banner"><b>Change Approved!</b> Ticket ${cur.id} released with audit note: "${cur.note}"</div>` : ''}
  `;
}

document.getElementById('search-input').addEventListener('input', render);
loadTickets();
</script>
</body>
</html>
"""


class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, code: int, payload) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/portal"):
            body = PORTAL_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/tickets":
            self._send_json(200, TICKETS)
            return

        if parsed.path.startswith("/files/"):
            rel = parsed.path[len("/files/") :].lstrip("/")
            full = os.path.realpath(os.path.join(WORKSPACE_ROOT, rel))
            if not full.startswith(os.path.realpath(WORKSPACE_ROOT) + os.sep) or not os.path.isfile(full):
                self.send_error(404, "Not found")
                return
            mime, _ = mimetypes.guess_type(full)
            with open(full, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_error(404, "Not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        body = json.loads(raw.decode("utf-8") or "{}")

        if parsed.path == "/api/tickets/reset":
            TICKETS[:] = [dict(t) for t in INITIAL_TICKETS]
            self._send_json(200, {"ok": True, "count": len(TICKETS)})
            return

        if parsed.path == "/api/tickets/approve":
            tid = body.get("id")
            for t in TICKETS:
                if t["id"] == tid:
                    t["status"] = "APPROVED"
                    t["note"] = str(body.get("note", "")) or "Approved via live browser"
                    t["approved_by"] = str(body.get("approved_by", "operator"))
                    t["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    self._send_json(200, {"ok": True, "ticket": t})
                    return
            self._send_json(404, {"ok": False, "error": "ticket not found"})
            return

        self.send_error(404, "Not found")


def main() -> None:
    port = int(os.environ.get("PORTAL_PORT", "18090"))
    srv = ThreadingHTTPServer(("127.0.0.1", port), PortalHandler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
