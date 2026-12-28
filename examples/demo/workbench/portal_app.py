#!/usr/bin/env python3
"""In-sandbox interactive Operations Approval Portal & Workspace HTTP server.

Runs inside the hardened workbench container on 127.0.0.1:18090 so Chromium
can browse realistic interactive web apps (search, filter, ticket drawer,
high-risk human-in-the-loop approval) and generated workspace dashboards with
a refined shadcn/ui Zinc aesthetic and zero external internet dependency.
"""

from __future__ import annotations

import json
import mimetypes
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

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
<title>CloudOps Change Approval · Sandbox Portal</title>
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "WenQuanYi Zen Hei", "DejaVu Sans", sans-serif;
    background: #fafafa;
    color: #09090b;
    -webkit-font-smoothing: antialiased;
  }
  .topbar {
    background: #ffffff;
    border-bottom: 1px solid #e4e4e7;
    padding: 14px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .brand { font-weight: 600; font-size: 15px; letter-spacing: -0.02em; display: flex; align-items: center; gap: 8px; }
  .brand-mark { width: 22px; height: 22px; border-radius: 6px; background: #18181b; color: #fafafa; display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; }
  .pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #f4f4f5; color: #52525b; border: 1px solid #e4e4e7; font-variant-numeric: tabular-nums; }
  .wrap { max-width: 1180px; margin: 24px auto; padding: 0 24px; display: grid; grid-template-columns: 1.35fr 1fr; gap: 18px; }
  .card { background: #ffffff; border: 1px solid #e4e4e7; border-radius: 12px; padding: 18px; box-shadow: 0 1px 2px rgba(0,0,0,0.03); }
  .controls { display: flex; gap: 8px; margin-bottom: 14px; }
  input, textarea {
    background: #ffffff; border: 1px solid #e4e4e7; color: #09090b;
    border-radius: 8px; padding: 8px 12px; font-size: 13px; outline: none; font-family: inherit;
    transition: border-color .15s, box-shadow .15s;
  }
  input:focus, textarea:focus { border-color: #18181b; box-shadow: 0 0 0 2px rgba(24,24,27,0.08); }
  .btn {
    border: 1px solid #e4e4e7; background: #ffffff; color: #18181b;
    border-radius: 8px; padding: 7px 13px; font-size: 13px; font-weight: 500; cursor: pointer;
    transition: background .15s, border-color .15s;
  }
  .btn:hover { background: #f4f4f5; }
  .btn.active { background: #18181b; border-color: #18181b; color: #fafafa; }
  .btn.approve {
    background: #16a34a; border-color: #16a34a; color: #ffffff;
    width: 100%; padding: 11px; font-size: 14px; font-weight: 600; margin-top: 12px;
  }
  .btn.approve:hover { background: #15803d; }
  .btn.approve:disabled { background: #f4f4f5; border-color: #e4e4e7; color: #a1a1aa; cursor: not-allowed; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: #71717a; font-weight: 500; font-size: 12px; padding: 9px 8px; border-bottom: 1px solid #e4e4e7; }
  td { padding: 11px 8px; border-bottom: 1px solid #f4f4f5; cursor: pointer; }
  tr.row:hover { background: #fafafa; }
  tr.selected { background: #f4f4f5 !important; }
  .tag { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; border: 1px solid transparent; }
  .risk-HIGH { background: #fef2f2; color: #b91c1c; border-color: #fecaca; }
  .risk-MEDIUM { background: #fffbeb; color: #b45309; border-color: #fde68a; }
  .risk-LOW { background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }
  .st-PENDING_APPROVAL { background: #fffbeb; color: #b45309; border-color: #fde68a; }
  .st-APPROVED { background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }
  .detail-title { font-size: 17px; font-weight: 600; letter-spacing: -0.015em; margin: 6px 0 12px; color: #09090b; }
  .kv { display: grid; grid-template-columns: 95px 1fr; gap: 7px; font-size: 13px; margin-bottom: 14px; color: #27272a; }
  .kv span:first-child { color: #71717a; }
  .warn-box { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; border-radius: 8px; padding: 10px 12px; font-size: 12.5px; line-height: 1.5; margin: 12px 0; }
  .ok-box { background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; border-radius: 8px; padding: 11px 12px; font-size: 12.5px; line-height: 1.5; margin-top: 12px; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand"><span class="brand-mark">C</span> CloudOps Change Portal</div>
    <div class="pill" id="stats-pill">Loading...</div>
  </div>
  <div class="wrap">
    <div class="card">
      <div class="controls">
        <input id="search-input" type="text" placeholder="搜索环境、编号或变更标题..." style="flex:1" />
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
      <div style="color:#71717a;font-size:13px;">点击左侧变更工单查看详情并审批。</div>
    </div>
  </div>
<script>
let allTickets = [];
let selectedId = null;
let currentFilter = 'ALL';

async function loadTickets() {
  const res = await fetch('/api/tickets', {
    headers: {
      'Authorization': 'Bearer sr-demo-session-token',
      'X-API-Key': 'sr_demo_audit_key'
    }
  });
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
    body: JSON.stringify({id, note, approved_by: 'operator'})
  });
  if (res.ok) await loadTickets();
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'className') node.className = v;
      else if (k === 'style' && typeof v === 'string') node.style.cssText = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k === 'disabled') node.disabled = Boolean(v);
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child === undefined || child === null || child === false) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function render() {
  const rows = getFiltered();
  const pendingCount = allTickets.filter(t => t.status === 'PENDING_APPROVAL').length;
  document.getElementById('stats-pill').textContent = `Total ${allTickets.length} · Pending ${pendingCount}`;
  const tbody = document.getElementById('ticket-rows');
  tbody.replaceChildren(...rows.map(t => el('tr', {
    className: `row ${t.id === selectedId ? 'selected' : ''}`,
    'data-id': t.id,
    onclick: () => selectTicket(t.id),
  },
    el('td', { style: 'font-family:ui-monospace,monospace;font-weight:600;color:#18181b;', textContent: t.id }),
    el('td', { style: 'font-weight:500;', textContent: t.title }),
    el('td', { style: 'color:#52525b;', textContent: t.env }),
    el('td', null, el('span', { className: `tag risk-${t.risk}`, textContent: t.risk })),
    el('td', null, el('span', { className: `tag st-${t.status}`, textContent: t.status })),
  )));

  const cur = allTickets.find(t => t.id === selectedId) || rows[0];
  const panel = document.getElementById('detail-panel');
  if (!cur) {
    panel.replaceChildren(el('div', { style: 'color:#71717a;', textContent: 'No matching tickets.' }));
    return;
  }
  const nodes = [
    el('div', { style: 'font-family:ui-monospace,monospace;color:#71717a;font-size:12px;', textContent: cur.id }),
    el('div', { className: 'detail-title', textContent: cur.title }),
    el('div', { className: 'kv' },
      el('span', { textContent: 'Environment' }),
      el('span', null, el('b', { textContent: cur.env })),
      el('span', { textContent: 'Owner' }),
      el('span', { textContent: cur.owner }),
      el('span', { textContent: 'Risk Level' }),
      el('span', null, el('span', { className: `tag risk-${cur.risk}`, textContent: cur.risk })),
      el('span', { textContent: 'Status' }),
      el('span', { id: 'detail-status' }, el('span', { className: `tag st-${cur.status}`, textContent: cur.status })),
    ),
  ];
  if (cur.risk === 'HIGH' && cur.status === 'PENDING_APPROVAL') {
    nodes.push(el('div', { className: 'warn-box' },
      el('b', { textContent: '高风险发布门禁：' }),
      '生产变更需要人工复核。你现在可以直接在实时 30fps Chrome 画面里移动鼠标，点击下方绿色按钮完成审批。',
    ));
  }
  const noteEl = el('textarea', {
    id: 'approval-note',
    rows: '3',
    style: 'width:100%',
    placeholder: 'Enter approval justification...',
  });
  noteEl.value = cur.note || '';
  nodes.push(
    el('label', { style: 'display:block;font-size:12px;font-weight:500;color:#52525b;margin-bottom:6px;', textContent: 'Audit / Review Note' }),
    noteEl,
    el('button', {
      id: 'approve-btn',
      className: 'btn approve',
      disabled: cur.status === 'APPROVED',
      onclick: () => approveTicket(cur.id),
      textContent: cur.status === 'APPROVED' ? `Approved (${cur.approved_by})` : 'Approve & Release Change',
    }),
  );
  if (cur.status === 'APPROVED') {
    nodes.push(el('div', { className: 'ok-box', id: 'approval-banner' },
      el('b', { textContent: '变更已批准' }),
      ` · 工单 ${cur.id} 审计备注："${cur.note || ''}"`,
    ));
  }
  panel.replaceChildren(...nodes);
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
