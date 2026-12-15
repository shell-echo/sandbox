#!/usr/bin/env python3
"""Three complete, real-world end-to-end Sandbox Agent Missions.

Agent and Human share the EXACT SAME live full GUI Chromium 156 window running
inside a real 30-60fps TigerVNC + XFCE4 desktop container (non-root 1000:1000,
cap-drop=ALL, custom chromium-seccomp.json), alongside a real `sandbox-runtime`
read-only Coding container sharing `/mnt/user-data`.

Every mission supports instant cancellation (no more 'A mission is already
running' lockouts), live Human Takeover pausing/resuming, and instant 403
Session Revocation fencing.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable


class SessionRevokedError(RuntimeError):
    """Raised immediately when an operator revokes the active Agent lease."""


class MissionCancelledError(RuntimeError):
    """Raised when the user cancels or switches to another mission."""


MISSIONS_META = [
    {
        "id": "fullstack_analytics",
        "title": "全栈数据分析 · 单测 · 浏览器实时验收",
        "subtitle": "Coding 只读容器生成 CSV → Python 跑单测并构建看板 → 真实图形 Chromium 30fps 自动点击筛选断言 KPI",
        "profiles": ["coding", "full", "browser"],
        "default_tab": "desktop",
    },
    {
        "id": "web_workflow_takeover",
        "title": "生产工单自动化 · 人工同屏接管审批",
        "subtitle": "同屏实时观看 Chrome 筛选工单 → 高风险节点暂停等你直接用鼠标在 Chrome 里点 Approve",
        "profiles": ["browser", "governance"],
        "default_tab": "desktop",
    },
    {
        "id": "desktop_gui_automation",
        "title": "现代 Linux 桌面工作区（编辑器 + 文件 + 终端）",
        "subtitle": "在 XFCE 桌面中打开 Mousepad 代码编辑器、Thunar 文件管理器与 XFCE 终端，随时拖拽编辑",
        "profiles": ["desktop", "full"],
        "default_tab": "desktop",
    },
]


class MissionRunner:
    """Runs multi-step real missions with instant cancel, takeover & revocation."""

    def __init__(self, controller: Any) -> None:
        self.ctrl = controller

    def _checkpoint(self, step_name: str, cancel_ev: threading.Event) -> None:
        while True:
            if cancel_ev.is_set():
                raise MissionCancelledError(f"Mission cancelled at '{step_name}'")
            mode = self.ctrl.control_mode
            if mode == "REVOKED":
                self.ctrl.audit("fencing.blocked", f"Agent blocked at '{step_name}': 403 SESSION_REVOKED")
                raise SessionRevokedError("Agent lease was revoked in real time (403 SESSION_REVOKED)")
            if mode == "HUMAN":
                time.sleep(0.15)
                continue
            return

    def _sleep(self, seconds: float, cancel_ev: threading.Event) -> None:
        end = time.time() + seconds
        while time.time() < end:
            if cancel_ev.is_set():
                raise MissionCancelledError("Mission cancelled")
            if self.ctrl.control_mode == "REVOKED":
                raise SessionRevokedError("Agent lease revoked")
            time.sleep(min(0.1, max(0.0, end - time.time())))

    def _run_step(
        self,
        steps: list[dict[str, Any]],
        idx: int,
        cancel_ev: threading.Event,
        fn: Callable[[], str],
    ) -> None:
        self._checkpoint(steps[idx]["name"], cancel_ev)
        steps[idx]["status"] = "running"
        steps[idx]["started_at"] = time.strftime("%H:%M:%S")
        t0 = time.time()
        try:
            detail = fn()
            self._checkpoint(steps[idx]["name"], cancel_ev)
            steps[idx]["status"] = "done"
            steps[idx]["detail"] = detail
            steps[idx]["duration_ms"] = int((time.time() - t0) * 1000)
        except MissionCancelledError as err:
            steps[idx]["status"] = "cancelled"
            steps[idx]["detail"] = "已切换或手动中止"
            steps[idx]["duration_ms"] = int((time.time() - t0) * 1000)
            raise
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

    def _focus_chromium_window(self) -> None:
        self.ctrl.exec_workbench(
            "DISPLAY=:99 bash -c 'WIN=$(xdotool search --onlyvisible --class chromium | head -n 1); "
            "if [ -n \"$WIN\" ]; then xdotool windowactivate \"$WIN\" >/dev/null 2>&1 || true; fi'"
        )

    def run(self, mission_id: str, steps: list[dict[str, Any]], cancel_ev: threading.Event) -> None:
        if mission_id == "fullstack_analytics":
            self._run_fullstack_analytics(steps, cancel_ev)
        elif mission_id == "web_workflow_takeover":
            self._run_web_workflow_takeover(steps, cancel_ev)
        elif mission_id == "desktop_gui_automation":
            self._run_desktop_gui_automation(steps, cancel_ev)
        else:
            raise ValueError(f"Unknown mission: {mission_id}")

    # ------------------------------------------------------------------
    # Mission 1: Coding -> Shared Volume -> Python Tests -> Live GUI Chrome QA
    # ------------------------------------------------------------------
    def _run_fullstack_analytics(self, steps: list[dict[str, Any]], cancel_ev: threading.Event) -> None:
        steps[:] = [
            {"name": "1. Coding 只读容器生成 Q4 业务 CSV", "slot": "coding", "status": "pending", "detail": ""},
            {"name": "2. 零拷贝共享卷编写分析脚本并跑通单测", "slot": "full", "status": "pending", "detail": ""},
            {"name": "3. 生成交互式商业数据看板 HTML + JSON", "slot": "full", "status": "pending", "detail": ""},
            {"name": "4. 实时图形 Chrome 30fps 自动点击筛选验收", "slot": "browser", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.audit("coding.exec", "Generating q4_sales.csv inside read-only Coding container")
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
echo "uid=${ID_OUT} · ${RO_OUT} · ${ROWS} lines"
"""
            return self.ctrl.exec_coding(cmd).strip()

        def step2() -> str:
            self.ctrl.audit("full.exec", "Writing analyze.py + unittest and verifying zero-copy read")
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
            return " · ".join(lines[-2:])

        def step3() -> str:
            self.ctrl.audit("full.exec", "Generating interactive shadcn-styled Q4 analytics dashboard")
            template = r'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<title>Q4 Business Analytics · Sandbox Runtime</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Inter","WenQuanYi Zen Hei","DejaVu Sans",sans-serif; background:#fafafa; color:#09090b; padding:26px 32px; }
  .hdr { display:flex; justify-content:space-between; align-items:center; margin-bottom:18px; }
  .hdr h1 { margin:0; font-size:21px; font-weight:600; letter-spacing:-0.02em; }
  .badge { background:#ffffff; border:1px solid #e4e4e7; color:#52525b; padding:4px 11px; border-radius:999px; font-size:12px; font-weight:500; }
  .filters { display:inline-flex; gap:4px; padding:4px; background:#f4f4f5; border:1px solid #e4e4e7; border-radius:9px; margin-bottom:20px; }
  .fbtn { background:transparent; border:none; color:#52525b; border-radius:6px; padding:7px 14px; font-size:13px; font-weight:500; cursor:pointer; transition:all .15s; }
  .fbtn:hover { color:#09090b; }
  .fbtn.active { background:#ffffff; color:#09090b; box-shadow:0 1px 2px rgba(0,0,0,0.06); }
  .kpis { display:grid; grid-template-columns:repeat(3,1fr); gap:14px; margin-bottom:18px; }
  .kpi { background:#ffffff; border:1px solid #e4e4e7; border-radius:12px; padding:18px; box-shadow:0 1px 2px rgba(0,0,0,0.03); }
  .kpi .lbl { font-size:12.5px; color:#71717a; font-weight:500; }
  .kpi .val { font-size:28px; font-weight:600; letter-spacing:-0.02em; color:#09090b; margin-top:6px; font-variant-numeric:tabular-nums; }
  .grid { display:grid; grid-template-columns:1.05fr 1fr; gap:16px; }
  .panel { background:#ffffff; border:1px solid #e4e4e7; border-radius:12px; padding:18px; box-shadow:0 1px 2px rgba(0,0,0,0.03); }
  .panel-title { font-size:14px; font-weight:600; margin-bottom:12px; color:#09090b; }
  .bar-row { display:flex; align-items:center; gap:12px; margin:12px 0; transition:opacity .2s; }
  .bar-lbl { width:58px; font-size:13px; color:#3f3f46; }
  .bar-track { flex:1; height:22px; background:#f4f4f5; border-radius:6px; overflow:hidden; }
  .bar-fill { height:100%; background:#18181b; border-radius:6px; transition:width .25s; }
  .bar-num { width:86px; text-align:right; font-family:ui-monospace,monospace; font-size:12.5px; color:#52525b; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #f4f4f5; }
  th { color:#71717a; font-weight:500; font-size:12px; border-bottom-color:#e4e4e7; }
</style>
</head>
<body>
  <div class="hdr">
    <h1>Q4 Business Analytics</h1>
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
      <div class="panel-title">区域营收分布</div>
      <div id="bars"></div>
    </div>
    <div class="panel">
      <div class="panel-title">明细记录</div>
      <table><thead><tr><th>月份</th><th>区域</th><th>产品</th><th>营收</th></tr></thead><tbody id="tbody"></tbody></table>
    </div>
  </div>
<script>
const REPORT = __REPORT_JSON__;

function selectRegion(region) {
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
    const dim = (region !== 'ALL' && region !== reg) ? 'opacity:0.3;' : '';
    return `<div class="bar-row" style="${dim}"><div class="bar-lbl">${reg}</div><div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div><div class="bar-num">¥${v.revenue.toLocaleString()}</div></div>`;
  }).join('');

  document.getElementById('tbody').innerHTML = rows.slice(0, 7).map(r =>
    `<tr><td>${r.month}</td><td>${r.region}</td><td>${r.product}</td><td style="font-family:ui-monospace,monospace;">¥${r.revenue.toLocaleString()}</td></tr>`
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
                "print(\"已生成 outputs/analytics_dashboard.html (\" + str(len(h.encode(\"utf-8\"))) + \" bytes)\")'"
            )
            return self.ctrl.exec_workbench(gen).strip()

        def step4() -> str:
            self.ctrl.audit("browser.cdp", "Driving live GUI Chromium on XFCE desktop via CDP")
            self._focus_chromium_window()
            url = "http://127.0.0.1:18090/files/outputs/analytics_dashboard.html"
            self.ctrl.cdp.navigate(url)
            self._sleep(0.9, cancel_ev)
            all_kpi = self.ctrl.cdp.evaluate("document.getElementById('kpi-rev')?.textContent")

            for reg in ("华东区", "华北区", "华南区", "华东区"):
                self._checkpoint(f"点击 {reg}", cancel_ev)
                rect = self.ctrl.cdp.evaluate(
                    f"(() => {{ const el = document.querySelector(\"button[data-region='{reg}']\"); "
                    "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(rect["x"], rect["y"])
                self._sleep(0.85, cancel_ev)

            east_kpi = self.ctrl.cdp.evaluate("document.getElementById('kpi-rev')?.textContent")
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/qa_browser_verified.png", png)
            assert all_kpi != east_kpi, f"KPI unchanged: {all_kpi}"
            return f"实时 Chrome QA 断言通过：全部 {all_kpi} → 华东区 {east_kpi}（你现在可以直接在桌面 Chrome 里自由点选）"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
        self._run_step(steps, 3, cancel_ev, step4)

    # ------------------------------------------------------------------
    # Mission 2: Web Ticket Portal + Live Human Takeover Gate in Real Chrome
    # ------------------------------------------------------------------
    def _run_web_workflow_takeover(self, steps: list[dict[str, Any]], cancel_ev: threading.Event) -> None:
        steps[:] = [
            {"name": "1. 在桌面 Chrome 打开企业变更审批系统", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "2. 筛选 Production 变更并提取结构化数据", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "3. 填写审核意见并触发「人工接管门禁」", "slot": "governance", "status": "pending", "detail": ""},
            {"name": "4. 校验审批状态并落盘审计回执", "slot": "browser", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self._focus_chromium_window()
            self.ctrl.exec_workbench("curl -fsS -X POST http://127.0.0.1:18090/api/tickets/reset >/dev/null")
            self.ctrl.cdp.navigate("http://127.0.0.1:18090/portal")
            self._sleep(0.8, cancel_ev)
            return f"实时 Chrome 已打开：{self.ctrl.cdp.evaluate('document.title')}"

        def step2() -> str:
            rect = self.ctrl.cdp.evaluate(
                "(() => { const r = document.getElementById('filter-prod').getBoundingClientRect(); "
                "return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(rect["x"], rect["y"])
            self._sleep(0.7, cancel_ev)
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
            return f"已提取 {len(records)} 条 Production 工单至 outputs/extracted_tickets.json"

        def step3() -> str:
            row_rect = self.ctrl.cdp.evaluate(
                "(() => { const el = document.querySelector(\"tr[data-id='CHG-2026-409']\"); "
                "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(row_rect["x"], row_rect["y"])
            self._sleep(0.5, cancel_ev)

            ta_rect = self.ctrl.cdp.evaluate(
                "(() => { const el = document.getElementById('approval-note'); "
                "const r = el.getBoundingClientRect(); return {x: r.left + 40, y: r.top + 20}; })()"
            )
            self.ctrl.cdp.click(ta_rect["x"], ta_rect["y"])
            self.ctrl.cdp.insert_text("Canary metrics green (error rate 0.01%, p99 42ms). Ready for human sign-off.")
            self._sleep(0.4, cancel_ev)

            if self.ctrl.interactive_gate:
                self.ctrl.set_control_mode(
                    "HUMAN",
                    reason="高风险变更 CHG-2026-409 等待人工接管：直接用鼠标在右侧 30fps Chrome 里点击绿色 Approve 按钮，再点顶部「交还 Agent」继续（或随时切换其他任务）",
                )
                steps[2]["detail"] = "已暂停等待人工接管：请直接在右侧 Chrome 里点击绿色 Approve，再点「交还 Agent」。"
                self._checkpoint("等待人工接管 CHG-2026-409", cancel_ev)
            return "人工接管门禁放行，正在校验最终审批结果"

        def step4() -> str:
            status = self.ctrl.cdp.evaluate("document.getElementById('detail-status')?.innerText?.trim()")
            approved_by_human = status == "APPROVED"
            if not approved_by_human:
                btn_rect = self.ctrl.cdp.evaluate(
                    "(() => { const el = document.getElementById('approve-btn'); "
                    "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(btn_rect["x"], btn_rect["y"])
                self._sleep(0.6, cancel_ev)
                status = self.ctrl.cdp.evaluate("document.getElementById('detail-status')?.innerText?.trim()")

            receipt = {
                "ticket_id": "CHG-2026-409",
                "final_status": status,
                "approved_directly_by_human_in_chrome": approved_by_human,
                "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self.ctrl.write_shared_bytes(
                "outputs/approval_receipt.json",
                json.dumps(receipt, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/approval_verified.png", png)
            actor = "你在实时 Chrome 中亲手点击审批" if approved_by_human else "交还 Agent 后自动点击审批"
            return f"CHG-2026-409 已 {status}（{actor}），回执已保存 outputs/approval_receipt.json"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
        self._run_step(steps, 3, cancel_ev, step4)

    # ------------------------------------------------------------------
    # Mission 3: Modern XFCE4 Desktop Apps (Mousepad + Thunar + XFCE Terminal)
    # ------------------------------------------------------------------
    def _run_desktop_gui_automation(self, steps: list[dict[str, Any]], cancel_ev: threading.Event) -> None:
        steps[:] = [
            {"name": "1. 准备共享代码文件与目录", "slot": "coding", "status": "pending", "detail": ""},
            {"name": "2. 拉起 Mousepad 编辑器 + Thunar 文件管理器", "slot": "desktop", "status": "pending", "detail": ""},
            {"name": "3. 拉起现代 XFCE 终端展示共享卷状态", "slot": "desktop", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            cmd = r"""set -e
if [ ! -f /mnt/user-data/workspace/hello_sandbox.py ]; then
cat > /mnt/user-data/workspace/hello_sandbox.py <<'PY'
# Sandbox Runtime Interactive Workspace Demo
import os, platform

def main():
    print("Host Arch :", platform.machine())
    print("UID / GID :", os.getuid(), os.getgid())
    print("Workspace :", sorted(os.listdir("/mnt/user-data/workspace")))

if __name__ == "__main__":
    main()
PY
fi
ls -lh /mnt/user-data/workspace/hello_sandbox.py
"""
            return self.ctrl.exec_coding(cmd).strip()

        def step2() -> str:
            self.ctrl.audit("desktop.gui", "Launching Mousepad editor and Thunar file manager on XFCE4")
            cmd = r"""set -e
export DISPLAY=:99
TARGET="/mnt/user-data/workspace/analyze.py"
[ -f "$TARGET" ] || TARGET="/mnt/user-data/workspace/hello_sandbox.py"
pkill -x mousepad 2>/dev/null || true
pkill -x thunar 2>/dev/null || true
pkill -x xfce4-terminal 2>/dev/null || true
sleep 0.3
nohup mousepad "$TARGET" >/tmp/mousepad.log 2>&1 &
nohup thunar /mnt/user-data/outputs >/tmp/thunar.log 2>&1 &
sleep 1.4
W_MP=$(xdotool search --onlyvisible --class mousepad | head -n 1 || true)
W_TH=$(xdotool search --onlyvisible --class Thunar | head -n 1 || true)
[ -n "$W_MP" ] && xdotool windowmove "$W_MP" 40 50 && xdotool windowsize "$W_MP" 680 480
[ -n "$W_TH" ] && xdotool windowmove "$W_TH" 740 50 && xdotool windowsize "$W_TH" 640 420
echo "mousepad=${W_MP:-ok} thunar=${W_TH:-ok} file=${TARGET}"
"""
            out = self.ctrl.exec_workbench(cmd).strip()
            return f"已启动现代图形应用：{out}"

        def step3() -> str:
            self.ctrl.audit("desktop.gui", "Launching XFCE4 Terminal with live workspace status")
            cmd = r"""set -e
export DISPLAY=:99
nohup xfce4-terminal --title="Sandbox Runtime Terminal" --geometry=100x16+160+480 \
  --hold -e "bash -lc 'echo \"=== Sandbox Runtime Live Cloud Desktop (XFCE4 + TigerVNC 30fps) ===\"; id; echo; ls -lh --color=always /mnt/user-data/workspace /mnt/user-data/outputs; echo; exec bash'" >/tmp/xfceterm.log 2>&1 &
sleep 1.2
echo "xfce4-terminal launched (draggable, resizable, interactive)"
"""
            out = self.ctrl.exec_workbench(cmd).strip()
            return f"{out} — 现在可以直接在 30fps 桌面上拖动窗口、编辑代码或切回 Chrome！"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
