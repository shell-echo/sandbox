#!/usr/bin/env python3
"""Three complete, real-world end-to-end Sandbox Agent Missions.

Every step executes against real Docker containers:
  - Coding steps run via real `sandbox-runtime` HTTP API (/instances/:id/exec)
    inside a non-root 1000:1000 read-only-rootfs Docker container.
  - Full/Data steps run inside the hardened `sandbox-runtime-workbench:local`
    container sharing the same `/mnt/user-data` Docker volume (zero-copy).
  - Browser steps drive real Chromium headless-shell via CDP (`Page.navigate`,
    `Input.dispatchMouseEvent`, `Input.insertText`, `Runtime.evaluate`,
    `Page.captureScreenshot`) visible live in the Workbench UI.
  - Desktop steps drive real Xvfb `:99` + Openbox + GUI apps (`xterm`, `xcalc`,
    `xclock`) via `xdotool`, visible live in the Workbench UI.
  - Every step enforces live Human Takeover pausing and instant Session
    Revocation fencing.
"""

from __future__ import annotations

import json
import subprocess
import time
from typing import Any, Callable


class SessionRevokedError(RuntimeError):
    """Raised immediately when an operator revokes the active Agent lease."""


MISSIONS_META = [
    {
        "id": "fullstack_analytics",
        "title": "任务 1：全栈数据分析 → 单测 → 交互看板 → 浏览器自动验收",
        "subtitle": "Coding 只读容器生成数据 → Python 分析与单测 → 生成可交互商业看板 → 真实 Chromium 点击筛选断言 KPI",
        "profiles": ["coding", "full", "browser"],
        "default_tab": "browser",
    },
    {
        "id": "web_workflow_takeover",
        "title": "任务 2：Web 生产工单自动化 + 人工接管审批演练",
        "subtitle": "真实 Chromium 搜索/提取工单 → 遇到高风险发布自动暂停等你「人工接管」亲手在画布里点击 Approve",
        "profiles": ["browser", "governance"],
        "default_tab": "browser",
    },
    {
        "id": "desktop_gui_automation",
        "title": "任务 3：Linux 实时桌面 GUI 操控（xterm + xcalc + xclock）",
        "subtitle": "真实 Xvfb + Openbox 启动图形应用 → Agent 自动操作计算器与 GUI 终端 → 随时可接管键鼠自由体验",
        "profiles": ["desktop", "full"],
        "default_tab": "desktop",
    },
]


class MissionRunner:
    """Runs complete multi-step real missions with live control handoff & revocation."""

    def __init__(self, controller: Any) -> None:
        self.ctrl = controller

    def _checkpoint(self, step_name: str) -> None:
        """Enforce live session revocation and Human Takeover pause."""
        while True:
            mode = self.ctrl.control_mode
            if mode == "REVOKED":
                self.ctrl.audit("fencing.blocked", f"Agent blocked at '{step_name}': 403 SESSION_REVOKED")
                raise SessionRevokedError("Agent lease was revoked in real time (403 SESSION_REVOKED)")
            if mode == "HUMAN":
                time.sleep(0.25)
                continue
            return

    def _run_step(self, steps: list[dict[str, Any]], idx: int, fn: Callable[[], str]) -> None:
        self._checkpoint(steps[idx]["name"])
        steps[idx]["status"] = "running"
        steps[idx]["started_at"] = time.strftime("%H:%M:%S")
        t0 = time.time()
        try:
            detail = fn()
            self._checkpoint(steps[idx]["name"])
            steps[idx]["status"] = "done"
            steps[idx]["detail"] = detail
            steps[idx]["duration_ms"] = int((time.time() - t0) * 1000)
        except SessionRevokedError as err:
            steps[idx]["status"] = "revoked"
            steps[idx]["detail"] = str(err)
            steps[idx]["duration_ms"] = int((time.time() - t0) * 1000)
            raise
        except Exception as err:
            steps[idx]["status"] = "failed"
            steps[idx]["detail"] = str(err)
            steps[idx]["duration_ms"] = int((time.time() - t0) * 1000)
            raise

    def run(self, mission_id: str, steps: list[dict[str, Any]]) -> None:
        if mission_id == "fullstack_analytics":
            self._run_fullstack_analytics(steps)
        elif mission_id == "web_workflow_takeover":
            self._run_web_workflow_takeover(steps)
        elif mission_id == "desktop_gui_automation":
            self._run_desktop_gui_automation(steps)
        else:
            raise ValueError(f"Unknown mission: {mission_id}")

    # ------------------------------------------------------------------
    # Mission 1: Coding -> Shared Volume -> Python Tests -> Live Browser QA
    # ------------------------------------------------------------------
    def _run_fullstack_analytics(self, steps: list[dict[str, Any]]) -> None:
        steps[:] = [
            {"name": "1. Coding 只读容器验证与生成业务 CSV", "slot": "coding", "status": "pending", "detail": ""},
            {"name": "2. 零拷贝共享卷编写分析脚本并跑通单测", "slot": "full", "status": "pending", "detail": ""},
            {"name": "3. 生成交互式商业数据看板 HTML + JSON", "slot": "full", "status": "pending", "detail": ""},
            {"name": "4. Chromium CDP 打开看板并真实点击筛选验收", "slot": "browser", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.audit("coding.exec", "Executing dataset generation inside sandbox-runtime Coding container")
            cmd = r"""set -e
ID_OUT="$(id -u):$(id -g)"
RO_OUT="$(touch /ro-verify >/dev/null 2>&1 && echo WRITABLE || echo READ_ONLY_ROOTFS_ENFORCED)"
cat > /mnt/user-data/workspace/q4_sales.csv <<'CSV'
month,region,product,revenue,orders
2026-10,华东区,Sandbox Pro,148000,62
2026-10,华北区,Sandbox Pro,112000,48
2026-10,华南区,Browser Pool,96000,41
2026-10,西南区,Desktop Stream,64000,29
2026-11,华东区,Sandbox Pro,176000,74
2026-11,华北区,Browser Pool,129000,55
2026-11,华南区,Desktop Stream,118000,49
2026-11,西南区,Sandbox Pro,82000,36
2026-12,华东区,Full Suite,224000,91
2026-12,华北区,Full Suite,165000,68
2026-12,华南区,Sandbox Pro,142000,59
2026-12,西南区,Browser Pool,98000,44
CSV
ROWS="$(wc -l < /mnt/user-data/workspace/q4_sales.csv)"
echo "uid_gid=${ID_OUT} | ro=${RO_OUT##* } | csv_lines=${ROWS}"
"""
            out = self.ctrl.exec_coding(cmd)
            return out.strip()

        def step2() -> str:
            self.ctrl.audit("full.exec", "Writing analyze.py + unittest and verifying zero-copy CSV read")
            script = r"""cat > /mnt/user-data/workspace/analyze.py <<'PY'
import csv, json
from collections import defaultdict

def load_rows(path):
    with open(path, encoding="utf-8") as fh:
        return [
            {
                "month": r["month"],
                "region": r["region"],
                "product": r["product"],
                "revenue": int(r["revenue"]),
                "orders": int(r["orders"]),
            }
            for r in csv.DictReader(fh)
        ]

def summarize(rows):
    by_region = defaultdict(lambda: {"revenue": 0, "orders": 0})
    for r in rows:
        by_region[r["region"]]["revenue"] += r["revenue"]
        by_region[r["region"]]["orders"] += r["orders"]
    total_rev = sum(r["revenue"] for r in rows)
    total_orders = sum(r["orders"] for r in rows)
    top_region = max(by_region.items(), key=lambda kv: kv[1]["revenue"])[0]
    return {
        "total_revenue": total_rev,
        "total_orders": total_orders,
        "avg_order_value": round(total_rev / total_orders, 2),
        "top_region": top_region,
        "regions": dict(by_region),
        "rows": rows,
    }

if __name__ == "__main__":
    summary = summarize(load_rows("/mnt/user-data/workspace/q4_sales.csv"))
    with open("/mnt/user-data/outputs/analytics_report.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)
    print(f"REPORT_OK total_revenue={summary['total_revenue']} top_region={summary['top_region']}")
PY

cat > /mnt/user-data/workspace/test_analyze.py <<'PY'
import unittest
from analyze import load_rows, summarize

class TestAnalyze(unittest.TestCase):
    def test_q4_summary(self):
        rows = load_rows("/mnt/user-data/workspace/q4_sales.csv")
        self.assertEqual(len(rows), 12)
        s = summarize(rows)
        self.assertEqual(s["total_revenue"], 1554000)
        self.assertEqual(s["top_region"], "华东区")
        self.assertGreater(s["avg_order_value"], 2000)

if __name__ == "__main__":
    unittest.main()
PY

cd /mnt/user-data/workspace && python3 -m unittest -v test_analyze.py 2>&1 && python3 analyze.py
"""
            out = self.ctrl.exec_workbench(script)
            lines = [ln for ln in out.strip().splitlines() if ln.strip()]
            return " | ".join(lines[-3:])

        def step3() -> str:
            self.ctrl.audit("full.exec", "Building interactive HTML analytics dashboard in /mnt/user-data/outputs")
            template = r'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<title>Q4 Revenue Analytics · Generated by Sandbox Runtime</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; font-family:"WenQuanYi Zen Hei","DejaVu Sans",-apple-system,sans-serif; background:#0b1120; color:#f1f5f9; padding:24px 32px; }
  .hdr { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }
  .hdr h1 { margin:0; font-size:24px; color:#38bdf8; }
  .badge { background:#0f172a; border:1px solid #38bdf8; color:#7dd3fc; padding:5px 12px; border-radius:999px; font-size:12px; }
  .filters { display:flex; gap:10px; margin-bottom:20px; }
  .fbtn { background:#1e293b; border:1px solid #334155; color:#e2e8f0; border-radius:8px; padding:9px 18px; font-size:14px; font-weight:600; cursor:pointer; }
  .fbtn.active { background:#0284c7; border-color:#38bdf8; color:#fff; }
  .kpis { display:grid; grid-template-columns:repeat(3,1fr); gap:16px; margin-bottom:20px; }
  .kpi { background:#111827; border:1px solid #1f2937; border-radius:12px; padding:18px; }
  .kpi .lbl { font-size:13px; color:#94a3b8; }
  .kpi .val { font-size:30px; font-weight:700; color:#f8fafc; margin-top:6px; }
  .grid { display:grid; grid-template-columns:1.1fr 1fr; gap:18px; }
  .panel { background:#111827; border:1px solid #1f2937; border-radius:12px; padding:18px; }
  .bar-row { display:flex; align-items:center; gap:12px; margin:12px 0; }
  .bar-lbl { width:64px; font-size:13px; color:#cbd5e1; }
  .bar-track { flex:1; height:24px; background:#0f172a; border-radius:6px; overflow:hidden; }
  .bar-fill { height:100%; background:linear-gradient(90deg,#0284c7,#38bdf8); transition:width .25s; }
  .bar-num { width:92px; text-align:right; font-family:monospace; font-size:13px; color:#7dd3fc; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #1e293b; }
  th { color:#94a3b8; }
</style>
</head>
<body>
  <div class="hdr">
    <h1>Q4 Sandbox Business Analytics Dashboard</h1>
    <div class="badge" id="active-scope">Scope: 全部区域</div>
  </div>
  <div class="filters">
    <button class="fbtn active" data-region="ALL" onclick="selectRegion('ALL')">全部区域</button>
    <button class="fbtn" data-region="华东区" onclick="selectRegion('华东区')">华东区</button>
    <button class="fbtn" data-region="华北区" onclick="selectRegion('华北区')">华北区</button>
    <button class="fbtn" data-region="华南区" onclick="selectRegion('华南区')">华南区</button>
    <button class="fbtn" data-region="西南区" onclick="selectRegion('西南区')">西南区</button>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">总营收 (CNY)</div><div class="val" id="kpi-rev">-</div></div>
    <div class="kpi"><div class="lbl">总订单数</div><div class="val" id="kpi-orders">-</div></div>
    <div class="kpi"><div class="lbl">客单价 (AOV)</div><div class="val" id="kpi-aov">-</div></div>
  </div>
  <div class="grid">
    <div class="panel">
      <div style="font-weight:700;margin-bottom:8px;">区域营收分布</div>
      <div id="bars"></div>
    </div>
    <div class="panel">
      <div style="font-weight:700;margin-bottom:8px;">明细记录</div>
      <table><thead><tr><th>月份</th><th>区域</th><th>产品</th><th>营收</th></tr></thead><tbody id="tbody"></tbody></table>
    </div>
  </div>
<script>
const REPORT = __REPORT_JSON__;
let activeRegion = 'ALL';

function selectRegion(region) {
  activeRegion = region;
  document.querySelectorAll('.fbtn').forEach(b => b.classList.toggle('active', b.dataset.region === region));
  const rows = region === 'ALL' ? REPORT.rows : REPORT.rows.filter(r => r.region === region);
  const rev = rows.reduce((s, r) => s + r.revenue, 0);
  const orders = rows.reduce((s, r) => s + r.orders, 0);
  document.getElementById('active-scope').textContent = 'Scope: ' + (region === 'ALL' ? '全部区域' : region);
  document.getElementById('kpi-rev').textContent = '¥' + rev.toLocaleString();
  document.getElementById('kpi-orders').textContent = String(orders);
  document.getElementById('kpi-aov').textContent = '¥' + Math.round(rev / Math.max(orders, 1)).toLocaleString();

  const maxRev = Math.max(...Object.values(REPORT.regions).map(x => x.revenue), 1);
  document.getElementById('bars').innerHTML = Object.entries(REPORT.regions).map(([reg, v]) => {
    const pct = Math.round(v.revenue / maxRev * 100);
    const dim = (region !== 'ALL' && region !== reg) ? 'opacity:0.35;' : '';
    return `<div class="bar-row" style="${dim}"><div class="bar-lbl">${reg}</div><div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div><div class="bar-num">¥${v.revenue.toLocaleString()}</div></div>`;
  }).join('');

  document.getElementById('tbody').innerHTML = rows.slice(0, 7).map(r =>
    `<tr><td>${r.month}</td><td>${r.region}</td><td>${r.product}</td><td>¥${r.revenue.toLocaleString()}</td></tr>`
  ).join('');
}
selectRegion('ALL');
</script>
</body>
</html>
'''
            self.ctrl.write_shared_bytes("workspace/dashboard_template.html", template.encode("utf-8"))
            gen = (
                "python3 -c 'import json; "
                "d=json.load(open(\"/mnt/user-data/outputs/analytics_report.json\", encoding=\"utf-8\")); "
                "t=open(\"/mnt/user-data/workspace/dashboard_template.html\", encoding=\"utf-8\").read(); "
                "h=t.replace(\"__REPORT_JSON__\", json.dumps(d, ensure_ascii=False)); "
                "open(\"/mnt/user-data/outputs/analytics_dashboard.html\", \"w\", encoding=\"utf-8\").write(h); "
                "print(\"DASHBOARD_WRITTEN bytes=\" + str(len(h.encode(\"utf-8\"))))'"
            )
            return self.ctrl.exec_workbench(gen).strip()

        def step4() -> str:
            self.ctrl.audit("browser.cdp", "Navigating live Chromium to generated dashboard and running interactive QA")
            url = "http://127.0.0.1:18090/files/outputs/analytics_dashboard.html"
            self.ctrl.cdp.navigate(url)
            time.sleep(0.8)
            all_kpi = self.ctrl.cdp.evaluate("document.getElementById('kpi-rev')?.textContent")

            # Click real button "华东区" by computing its live bounding box via DOM!
            rect = self.ctrl.cdp.evaluate(
                "(() => { const el = document.querySelector(\"button[data-region='华东区']\"); "
                "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(rect["x"], rect["y"])
            time.sleep(0.9)
            east_kpi = self.ctrl.cdp.evaluate("document.getElementById('kpi-rev')?.textContent")

            # Click "华北区"
            rect2 = self.ctrl.cdp.evaluate(
                "(() => { const el = document.querySelector(\"button[data-region='华北区']\"); "
                "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(rect2["x"], rect2["y"])
            time.sleep(0.8)
            north_kpi = self.ctrl.cdp.evaluate("document.getElementById('kpi-rev')?.textContent")

            # Click back to "华东区" for clean final visual
            self.ctrl.cdp.click(rect["x"], rect["y"])
            time.sleep(0.4)
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/qa_browser_verified.png", png)

            assert all_kpi != east_kpi and east_kpi != north_kpi, f"KPI did not update: {all_kpi}, {east_kpi}, {north_kpi}"
            return f"QA 断言通过！全部={all_kpi} → 华东区={east_kpi} → 华北区={north_kpi}（已导出 qa_browser_verified.png）"

        self._run_step(steps, 0, step1)
        self._run_step(steps, 1, step2)
        self._run_step(steps, 2, step3)
        self._run_step(steps, 3, step4)

    # ------------------------------------------------------------------
    # Mission 2: Web Ticket Portal + Live Human Takeover Gate
    # ------------------------------------------------------------------
    def _run_web_workflow_takeover(self, steps: list[dict[str, Any]]) -> None:
        steps[:] = [
            {"name": "1. 重置并打开企业变更审批系统", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "2. 真实筛选 Production 变更并结构化提取工单", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "3. 填写变更说明并触发「高风险人工接管门禁」", "slot": "governance", "status": "pending", "detail": ""},
            {"name": "4. 校验审批状态并落盘审计回执", "slot": "browser", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.exec_workbench(
                "curl -fsS -X POST http://127.0.0.1:18090/api/tickets/reset >/dev/null"
            )
            self.ctrl.cdp.navigate("http://127.0.0.1:18090/portal")
            time.sleep(0.7)
            title = self.ctrl.cdp.evaluate("document.title")
            return f"已加载实时 Web 应用：{title}"

        def step2() -> str:
            # Click Production filter button
            rect = self.ctrl.cdp.evaluate(
                "(() => { const r = document.getElementById('filter-prod').getBoundingClientRect(); "
                "return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(rect["x"], rect["y"])
            time.sleep(0.6)

            # Extract visible table rows via live DOM
            records = self.ctrl.cdp.evaluate(
                "Array.from(document.querySelectorAll('#ticket-rows tr')).map(tr => {"
                "  const tds = tr.querySelectorAll('td');"
                "  return {id: tds[0]?.innerText, title: tds[1]?.innerText, env: tds[2]?.innerText, risk: tds[3]?.innerText, status: tds[4]?.innerText};"
                "})"
            )
            self.ctrl.write_shared_bytes(
                "outputs/extracted_tickets.json",
                json.dumps(records, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            return f"筛选 Production 并提取 {len(records)} 条高优工单至 outputs/extracted_tickets.json"

        def step3() -> str:
            # Select CHG-2026-409 & type justification
            row_rect = self.ctrl.cdp.evaluate(
                "(() => { const el = document.querySelector(\"tr[data-id='CHG-2026-409']\"); "
                "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(row_rect["x"], row_rect["y"])
            time.sleep(0.4)

            ta_rect = self.ctrl.cdp.evaluate(
                "(() => { const el = document.getElementById('approval-note'); "
                "const r = el.getBoundingClientRect(); return {x: r.left + 40, y: r.top + 20}; })()"
            )
            self.ctrl.cdp.click(ta_rect["x"], ta_rect["y"])
            self.ctrl.cdp.insert_text("Canary metrics green (error rate 0.01%, p99 42ms). Ready for human approval.")
            time.sleep(0.4)

            # Pause for Human Takeover if interactive mode is enabled (default),
            # or wait briefly if auto-demo flag is passed.
            if self.ctrl.interactive_gate:
                self.ctrl.set_control_mode(
                    "HUMAN",
                    reason="高风险变更 CHG-2026-409 等待人工接管：请在右侧 Live Browser 画布中亲手点击绿色 Approve 按钮，或直接点顶部「交还 Agent」自动继续",
                )
                steps[2]["detail"] = "已暂停等待人工接管！请点击画布里的绿色 Approve 按钮，再点击顶部「交还 Agent」继续。"
                self._checkpoint("等待人工接管确认 CHG-2026-409")
            return "高风险门禁已放行，准备校验并归档审批回执"

        def step4() -> str:
            # Check whether human already clicked Approve in the live browser!
            status = self.ctrl.cdp.evaluate("document.getElementById('detail-status')?.innerText?.trim()")
            approved_by_human = (status == "APPROVED")
            if not approved_by_human:
                btn_rect = self.ctrl.cdp.evaluate(
                    "(() => { const el = document.getElementById('approve-btn'); "
                    "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(btn_rect["x"], btn_rect["y"])
                time.sleep(0.6)
                status = self.ctrl.cdp.evaluate("document.getElementById('detail-status')?.innerText?.trim()")

            receipt = {
                "ticket_id": "CHG-2026-409",
                "final_status": status,
                "approved_directly_by_human_in_canvas": approved_by_human,
                "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self.ctrl.write_shared_bytes(
                "outputs/approval_receipt.json",
                json.dumps(receipt, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/approval_verified.png", png)
            actor = "你在实时画布中亲手点击审批" if approved_by_human else "交还 Agent 后自动点击审批"
            return f"CHG-2026-409 状态={status}（{actor}），审计回执已保存 outputs/approval_receipt.json"

        self._run_step(steps, 0, step1)
        self._run_step(steps, 1, step2)
        self._run_step(steps, 2, step3)
        self._run_step(steps, 3, step4)

    # ------------------------------------------------------------------
    # Mission 3: Real Linux Desktop GUI (Xvfb + Openbox + xterm + xcalc + xclock)
    # ------------------------------------------------------------------
    def _run_desktop_gui_automation(self, steps: list[dict[str, Any]]) -> None:
        steps[:] = [
            {"name": "1. 启动真实 X11 桌面应用（xclock + xcalc + xterm）", "slot": "desktop", "status": "pending", "detail": ""},
            {"name": "2. GUI Agent 驱动真实键鼠操作计算器 xcalc（2026×2）", "slot": "desktop", "status": "pending", "detail": ""},
            {"name": "3. GUI Agent 聚焦真实 xterm 终端敲入诊断命令", "slot": "desktop", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.audit("desktop.gui", "Launching real X11 desktop apps (xclock, xcalc, xterm) on DISPLAY=:99")
            cmd = r"""set -e
export DISPLAY=:99
pkill -f 'xclock|xcalc|xterm' 2>/dev/null || true
sleep 0.3
xsetroot -display :99 -solid "#0f172a"
xclock -digital -update 1 -bg "#1e293b" -fg "#38bdf8" -geometry 260x64+980+24 >/tmp/xclock.log 2>&1 &
xcalc -geometry 300x380+60+70 >/tmp/xcalc.log 2>&1 &
xterm -fa 'DejaVu Sans Mono' -fs 12 -bg '#111827' -fg '#e2e8f0' -title 'Sandbox Runtime Live X11 Terminal' -geometry 78x24+420+130 >/tmp/xterm.log 2>&1 &
sleep 1.2
W_CLOCK=$(xdotool search --class xclock | head -n 1)
W_CALC=$(xdotool search --class xcalc | head -n 1)
W_TERM=$(xdotool search --class XTerm | head -n 1)
echo "xclock=${W_CLOCK} xcalc=${W_CALC} xterm=${W_TERM}"
"""
            wins = self.ctrl.exec_workbench(cmd).strip().splitlines()[-1]
            return f"Xvfb :99 + Openbox 已启动 3 个真实 X11 图形窗口（{wins}）"

        def step2() -> str:
            self.ctrl.audit("desktop.gui", "Driving xcalc calculator via real xdotool focus & key events")
            cmd = r"""set -e
export DISPLAY=:99
WIN=$(xdotool search --class xcalc | head -n 1)
xdotool windowactivate --sync "$WIN"
xdotool mousemove --window "$WIN" 150 200
sleep 0.3
xdotool key --window "$WIN" --delay 140 2 0 2 6 asterisk 2 equal
sleep 0.4
echo "xcalc_window=${WIN} expr=2026*2=4052"
"""
            out = self.ctrl.exec_workbench(cmd).strip()
            return f"真实键鼠操控 xcalc 完成：{out}"

        def step3() -> str:
            self.ctrl.audit("desktop.gui", "Typing live commands into real xterm GUI window")
            cmd = r"""set -e
export DISPLAY=:99
WIN=$(xdotool search --class XTerm | head -n 1)
xdotool windowactivate --sync "$WIN"
xdotool mousemove --window "$WIN" 200 160
sleep 0.3
xdotool type --window "$WIN" --delay 35 'echo "=== SANDBOX-RUNTIME LIVE DESKTOP ===" && id && ls -lh /mnt/user-data/outputs'
xdotool key --window "$WIN" Return
sleep 0.8
ffmpeg -y -loglevel error -f x11grab -video_size 1280x720 -i :99 -frames:v 1 /mnt/user-data/outputs/live_desktop_mission.png
echo "xterm_window=${WIN} screenshot=outputs/live_desktop_mission.png"
"""
            out = self.ctrl.exec_workbench(cmd).strip()
            return f"真实 xterm 执行完毕并保存快照：{out}（现在可在 Live Desktop 标签直接点击窗口操作！）"

        self._run_step(steps, 0, step1)
        self._run_step(steps, 1, step2)
        self._run_step(steps, 2, step3)
