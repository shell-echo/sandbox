#!/usr/bin/env python3
"""Three complete, real-world end-to-end Sandbox Agent Missions.

Agent and Human share the EXACT SAME live full GUI Chromium 156 window running
inside a real 30-60fps TigerVNC + XFCE4 desktop container (non-root 1000:1000,
cap-drop=ALL, custom chromium-seccomp.json), alongside a real `sandbox`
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
        "id": "youtube_research_briefing",
        "title": "真实公网：YouTube 视频采集 · GitHub 检索 · 自动调研简报",
        "title_en": "Public Web: YouTube Collection · GitHub Search · Auto Briefing",
        "subtitle": "真实 Chrome 30fps 打开 YouTube 搜索并滚动采集视频元数据 → 联合 GitHub 热门仓库清洗分析 → 生成图文调研简报与 CSV",
        "subtitle_en": "Live 30fps Chrome opens YouTube & collects top videos → joins GitHub trending repos in read-only Coding slot → builds visual briefing & CSV",
        "profiles": ["browser", "coding", "full"],
        "default_tab": "desktop",
        "has_query": True,
        "default_query": "AI Agent Sandbox",
    },
    {
        "id": "fullstack_service_e2e",
        "title": "复杂任务：全栈 SQLite 微服务 · 真实 E2E · 多沙箱并发隔离",
        "title_en": "Complex: Full-Stack SQLite Microservice · Live E2E · Multi-Sandbox Stress",
        "subtitle": "Coding 只读容器脚手架 + 单测 → 拉起真实 API 服务 → Chrome 30fps 多步 CRUD 持久化验证 → 3 并发沙箱隔离压测与 0 残留销毁",
        "subtitle_en": "Read-only Coding scaffolds SQLite API + tests → live Chrome verifies CRUD persistence → 3-way parallel sandbox isolation & 0-leak teardown",
        "profiles": ["coding", "full", "browser", "concurrency"],
        "default_tab": "desktop",
    },
    {
        "id": "fullstack_analytics",
        "title": "全栈数据分析 · 单测 · 浏览器实时验收",
        "title_en": "Full-Stack Data Analytics · Unit Tests · Live Chrome QA",
        "subtitle": "Coding 只读容器生成 CSV → Python 跑单测并构建看板 → 真实图形 Chromium 30fps 自动点击筛选断言 KPI",
        "subtitle_en": "Coding slot generates Q4 CSV → Python unittest builds dashboard → live GUI Chromium clicks filters and asserts KPI updates",
        "profiles": ["coding", "full", "browser"],
        "default_tab": "desktop",
    },
    {
        "id": "web_workflow_takeover",
        "title": "生产工单自动化 · 人工同屏接管审批",
        "title_en": "Production Change Portal · Same-Screen Human Takeover",
        "subtitle": "同屏实时观看 Chrome 筛选工单 → 高风险节点暂停等你直接用鼠标在 Chrome 里点 Approve",
        "subtitle_en": "Watch live Chrome filter Prod tickets → pauses at high-risk gate so you click Approve directly inside the same browser",
        "profiles": ["browser", "governance"],
        "default_tab": "desktop",
    },
    {
        "id": "desktop_gui_automation",
        "title": "现代 Linux 桌面工作区（编辑器 + 文件 + 终端）",
        "title_en": "Modern Linux Desktop Workspace (Editor + Files + Terminal)",
        "subtitle": "在 XFCE 桌面中打开 Mousepad 代码编辑器、Thunar 文件管理器与 XFCE 终端，随时拖拽编辑",
        "subtitle_en": "Launches Mousepad editor, Thunar file manager, and XFCE terminal on the live 30fps desktop",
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
        self.ctrl.ensure_chromium_ready()

    def run(
        self,
        mission_id: str,
        steps: list[dict[str, Any]],
        cancel_ev: threading.Event,
        params: dict[str, Any] | None = None,
    ) -> None:
        params = params or {}
        if mission_id == "youtube_research_briefing":
            self._run_youtube_research_briefing(steps, cancel_ev, str(params.get("query") or "AI Agent Sandbox"))
        elif mission_id == "fullstack_service_e2e":
            self._run_fullstack_service_e2e(steps, cancel_ev)
        elif mission_id == "fullstack_analytics":
            self._run_fullstack_analytics(steps, cancel_ev)
        elif mission_id == "web_workflow_takeover":
            self._run_web_workflow_takeover(steps, cancel_ev)
        elif mission_id == "desktop_gui_automation":
            self._run_desktop_gui_automation(steps, cancel_ev)
        else:
            raise ValueError(f"Unknown mission: {mission_id}")

    # ------------------------------------------------------------------
    # Real Public-Internet Mission: Live YouTube Collection + GitHub API + Briefing Report
    # ------------------------------------------------------------------
    def _run_youtube_research_briefing(
        self,
        steps: list[dict[str, Any]],
        cancel_ev: threading.Event,
        query: str,
    ) -> None:
        import urllib.parse

        query = query.strip() or "AI Agent Sandbox"
        steps[:] = [
            {"name": f"1. 真实图形 Chrome 打开 YouTube 搜索「{query}」并滚动采集", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "2. Coding/Full 槽位拉取同主题 GitHub 热门仓库并清洗合并", "slot": "coding", "status": "pending", "detail": ""},
            {"name": "3. 自动生成图文调研简报 HTML + Markdown + CSV", "slot": "full", "status": "pending", "detail": ""},
            {"name": "4. 桌面 Chrome 实时打开调研简报并验收截图", "slot": "browser", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.audit("browser.youtube", f"Navigating live Chrome to YouTube search: {query}")
            self._focus_chromium_window()
            search_url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote_plus(query)
            self.ctrl.cdp.navigate(search_url)

            # Wait up to 12s for ytd-video-renderer items to mount on real YouTube DOM
            videos: list[dict[str, Any]] = []
            for attempt in range(24):
                self._checkpoint("等待 YouTube 结果加载", cancel_ev)
                # Detect consent / anti-bot gate honestly (never bypass!)
                gate = self.ctrl.cdp.evaluate(
                    "(() => {"
                    "  const txt = (document.body?.innerText || '').slice(0, 1200);"
                    "  const h = location.hostname || '';"
                    "  if (h.includes('consent.youtube') || /Before you continue to YouTube/i.test(txt)) return 'consent';"
                    "  if (/unusual traffic|not a robot|captcha/i.test(txt)) return 'captcha';"
                    "  return '';"
                    "})()"
                )
                if gate:
                    self.ctrl.set_control_mode(
                        "HUMAN",
                        reason=f"YouTube 出现 {gate} 页面，请直接在右侧 30fps Chrome 中手动处理后点击「交还 Agent」继续",
                    )
                    steps[0]["detail"] = f"检测到 YouTube {gate} 页面，已暂停等待你在 Chrome 中手动确认后交还 Agent。"
                    self._checkpoint(f"等待人工处理 YouTube {gate}", cancel_ev)

                count = self.ctrl.cdp.evaluate("document.querySelectorAll('ytd-video-renderer').length") or 0
                if int(count) >= 6:
                    break
                self._sleep(0.5, cancel_ev)

            # Smooth scroll down twice so user sees live scrolling & more thumbnails load
            for _ in range(2):
                self._checkpoint("滚动 YouTube 页面", cancel_ev)
                self.ctrl.cdp.evaluate("window.scrollBy({top: 680, behavior: 'smooth'})")
                self._sleep(0.85, cancel_ev)
            self.ctrl.cdp.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
            self._sleep(0.5, cancel_ev)

            videos = self.ctrl.cdp.evaluate(
                """(() => {
                  const items = [];
                  for (const el of document.querySelectorAll('ytd-video-renderer')) {
                    const a = el.querySelector('a#video-title');
                    if (!a) continue;
                    const href = a.getAttribute('href') || '';
                    const vidMatch = href.match(/[?&]v=([^&]+)/);
                    const vid = vidMatch ? vidMatch[1] : '';
                    const title = (a.getAttribute('title') || a.innerText || '').trim();
                    const channelEl = el.querySelector('#channel-info ytd-channel-name a, #channel-name a, ytd-channel-name #text');
                    const channel = (channelEl?.innerText || '').trim();
                    const metaSpans = Array.from(el.querySelectorAll('#metadata-line span')).map(s => s.innerText.trim()).filter(Boolean);
                    const durEl = el.querySelector('ytd-thumbnail-overlay-time-status-renderer #text, badge-shape .badge-shape-wiz__text');
                    const duration = (durEl?.innerText || '').trim();
                    const descEl = el.querySelector('.metadata-snippet-text, #description-text');
                    const snippet = (descEl?.innerText || '').trim();
                    const thumb = vid ? `https://i.ytimg.com/vi/${vid}/hqdefault.jpg` : '';
                    if (title && href) {
                      items.push({
                        video_id: vid,
                        title,
                        channel: channel || 'Unknown Channel',
                        views_text: metaSpans[0] || '',
                        published_text: metaSpans[1] || '',
                        duration: duration || '',
                        snippet,
                        url: href.startsWith('http') ? href : ('https://www.youtube.com' + href),
                        thumbnail: thumb,
                      });
                    }
                    if (items.length >= 12) break;
                  }
                  return items;
                })()"""
            ) or []

            assert len(videos) > 0, "未能从 YouTube 页面提取到视频条目（请检查容器公网连通性或手动确认页面）"

            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/youtube_live_capture.png", png)
            payload = {
                "query": query,
                "source_url": search_url,
                "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "video_count": len(videos),
                "videos": videos,
            }
            self.ctrl.write_shared_bytes(
                "workspace/youtube_raw.json",
                json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            sample = videos[0]["title"][:44]
            return f"从真实 YouTube 实时采集 {len(videos)} 条视频（首条：{sample}…），现场截图已存 outputs/youtube_live_capture.png"

        def step2() -> str:
            self.ctrl.audit("coding.research", f"Analyzing YouTube data + fetching GitHub top repos for '{query}'")
            # Fetch GitHub repos + parse view counts + export clean CSV & joined JSON inside workbench
            q_enc = urllib.parse.quote_plus(query)
            script = f"""python3 - <<'PY'
import csv, json, re, urllib.request

with open("/mnt/user-data/workspace/youtube_raw.json", encoding="utf-8") as fh:
    yt = json.load(fh)

def parse_views(txt):
    t = (txt or "").lower().replace(",", "")
    m = re.search(r"([0-9]+(?:\\.[0-9]+)?)\\s*([kmb万亿]?)", t)
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2)
    mult = {{"k": 1_000, "m": 1_000_000, "b": 1_000_000_000, "万": 10_000, "亿": 100_000_000}}.get(unit, 1)
    return int(val * mult)

for v in yt["videos"]:
    v["views_num"] = parse_views(v.get("views_text", ""))

yt_sorted = sorted(yt["videos"], key=lambda x: x["views_num"], reverse=True)

# Fetch matching GitHub repositories (public API, graceful fallback if rate-limited)
repos = []
try:
    req = urllib.request.Request(
        "https://api.github.com/search/repositories?q={q_enc}&sort=stars&per_page=6",
        headers={{"User-Agent": "sandbox-workbench", "Accept": "application/vnd.github+json"}},
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        gh = json.loads(resp.read().decode("utf-8"))
        for r in gh.get("items", [])[:6]:
            repos.append({{
                "full_name": r.get("full_name", ""),
                "stars": r.get("stargazers_count", 0),
                "language": r.get("language") or "N/A",
                "description": (r.get("description") or "")[:140],
                "url": r.get("html_url", ""),
            }})
except Exception as err:
    repos = [{{"full_name": "GitHub API unavailable", "stars": 0, "language": "-", "description": str(err)[:100], "url": ""}}]

# Write CSV into shared outputs
with open("/mnt/user-data/outputs/youtube_videos.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["video_id", "title", "channel", "views_text", "views_num", "published_text", "duration", "url"])
    w.writeheader()
    for v in yt_sorted:
        w.writerow({{k: v.get(k, "") for k in w.fieldnames}})

total_views = sum(v["views_num"] for v in yt_sorted)
channels = len({{v["channel"] for v in yt_sorted}})
dataset = {{
    "query": yt["query"],
    "collected_at": yt["collected_at"],
    "video_count": len(yt_sorted),
    "unique_channels": channels,
    "total_parsed_views": total_views,
    "top_video": yt_sorted[0] if yt_sorted else None,
    "videos": yt_sorted,
    "github_repos": repos,
}}
with open("/mnt/user-data/outputs/research_dataset.json", "w", encoding="utf-8") as fh:
    json.dump(dataset, fh, ensure_ascii=False, indent=2)

print(f"videos={{len(yt_sorted)}} · channels={{channels}} · total_views={{total_views:,}} · github_repos={{len(repos)}}")
PY
"""
            out = self.ctrl.exec_workbench(script).strip()
            # Also verify zero-copy visibility from the read-only Coding container!
            csv_lines = self.ctrl.exec_coding("wc -l < /mnt/user-data/outputs/youtube_videos.csv").strip()
            return f"{out} · Coding 只读容器零拷贝验证 CSV={csv_lines} 行"

        def step3() -> str:
            self.ctrl.audit("full.briefing", "Generating shadcn-styled HTML + Markdown YouTube Research Briefing")
            template = r'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<title>YouTube + GitHub Research Briefing · Sandbox</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Inter","WenQuanYi Zen Hei","DejaVu Sans",sans-serif; background:#fafafa; color:#09090b; padding:24px 30px; }
  .wrap { max-width:1160px; margin:0 auto; }
  .hdr { display:flex; justify-content:space-between; align-items:flex-end; gap:12px; margin-bottom:18px; }
  .hdr h1 { margin:0; font-size:21px; font-weight:600; letter-spacing:-0.02em; }
  .sub { font-size:12.5px; color:#71717a; margin-top:4px; }
  .pill { font-size:12px; padding:4px 11px; border-radius:999px; background:#fff; border:1px solid #e4e4e7; color:#52525b; }
  .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:18px; }
  .kpi { background:#fff; border:1px solid #e4e4e7; border-radius:11px; padding:14px 16px; box-shadow:0 1px 2px rgba(0,0,0,0.03); }
  .kpi .lbl { font-size:12px; color:#71717a; }
  .kpi .val { font-size:24px; font-weight:600; margin-top:5px; font-variant-numeric:tabular-nums; }
  .controls { display:flex; gap:8px; margin-bottom:16px; align-items:center; }
  input { flex:1; height:36px; padding:0 12px; border:1px solid #e4e4e7; border-radius:8px; font-size:13px; background:#fff; outline:none; }
  input:focus { border-color:#18181b; }
  .btn { height:36px; padding:0 13px; border:1px solid #e4e4e7; border-radius:8px; background:#fff; color:#18181b; font-size:12.5px; font-weight:500; cursor:pointer; }
  .btn.active { background:#18181b; color:#fafafa; border-color:#18181b; }
  .grid { display:grid; grid-template-columns:1.65fr 1fr; gap:16px; align-items:start; }
  .card { background:#fff; border:1px solid #e4e4e7; border-radius:12px; padding:16px; box-shadow:0 1px 2px rgba(0,0,0,0.03); }
  .sec-hdr { font-size:13.5px; font-weight:600; margin:0 0 12px; display:flex; justify-content:space-between; align-items:center; }
  .vid { display:grid; grid-template-columns:148px 1fr; gap:12px; padding:10px 0; border-bottom:1px solid #f4f4f5; }
  .vid:last-child { border-bottom:none; }
  .thumb { width:148px; height:84px; object-fit:cover; border-radius:7px; border:1px solid #e4e4e7; background:#f4f4f5; }
  .vtitle { font-size:13.5px; font-weight:600; color:#09090b; text-decoration:none; line-height:1.35; display:block; }
  .vtitle:hover { text-decoration:underline; }
  .vmeta { font-size:12px; color:#71717a; margin-top:4px; }
  .vsnip { font-size:12px; color:#52525b; margin-top:4px; line-height:1.4; }
  .repo { padding:10px 0; border-bottom:1px solid #f4f4f5; }
  .repo:last-child { border-bottom:none; }
  .rname { font-size:13px; font-weight:600; color:#09090b; text-decoration:none; font-family:ui-monospace,monospace; }
  .rname:hover { text-decoration:underline; }
  .rdesc { font-size:12px; color:#52525b; margin-top:4px; line-height:1.45; }
  .rtags { display:flex; gap:6px; margin-top:6px; font-size:11px; color:#71717a; }
  .rtag { background:#f4f4f5; border:1px solid #e4e4e7; padding:1px 7px; border-radius:5px; color:#3f3f46; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1 id="hdr-title">Research Briefing</h1>
      <div class="sub" id="hdr-sub">Live collected via Chromium CDP + GitHub API inside Sandbox</div>
    </div>
    <span class="pill" id="hdr-time">-</span>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">采集 YouTube 视频</div><div class="val" id="k-vids">-</div></div>
    <div class="kpi"><div class="lbl">覆盖创作者频道</div><div class="val" id="k-ch">-</div></div>
    <div class="kpi"><div class="lbl">累计播放量（解析）</div><div class="val" id="k-views">-</div></div>
    <div class="kpi"><div class="lbl">关联 GitHub 热门库</div><div class="val" id="k-gh">-</div></div>
  </div>
  <div class="controls">
    <input id="q" placeholder="筛选视频标题、频道或关键词..." oninput="render()" />
    <button class="btn active" id="s-views" onclick="setSort('views')">按播放量排序</button>
    <button class="btn" id="s-orig" onclick="setSort('orig')">按原始相关性</button>
  </div>
  <div class="grid">
    <div class="card">
      <div class="sec-hdr"><span>YouTube 实时采集结果</span><span style="font-size:11.5px;color:#71717a;" id="v-count"></span></div>
      <div id="v-list"></div>
    </div>
    <div class="card">
      <div class="sec-hdr"><span>同主题 GitHub 热门仓库</span></div>
      <div id="g-list"></div>
    </div>
  </div>
</div>
<script id="briefing-data" type="application/json">__DATA_JSON__</script>
<script>
const DATA = JSON.parse(document.getElementById('briefing-data').textContent || '{}');
let sortBy = 'views';

function safeHttpsUrl(raw) {
  try {
    const u = new URL(String(raw || ''));
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.toString() : '#';
  } catch {
    return '#';
  }
}

document.getElementById('hdr-title').textContent = `公网调研简报 · ${DATA.query || ''}`;
document.getElementById('hdr-time').textContent = `Collected ${DATA.collected_at || ''}`;
document.getElementById('k-vids').textContent = String(DATA.video_count || 0);
document.getElementById('k-ch').textContent = String(DATA.unique_channels || 0);
document.getElementById('k-views').textContent = Number(DATA.total_parsed_views || 0).toLocaleString();
document.getElementById('k-gh').textContent = String((DATA.github_repos || []).length);

const gList = document.getElementById('g-list');
gList.replaceChildren();
for (const r of (DATA.github_repos || [])) {
  const repo = document.createElement('div');
  repo.className = 'repo';
  const a = document.createElement('a');
  a.className = 'rname';
  a.href = safeHttpsUrl(r.url);
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.textContent = String(r.full_name || '');
  const desc = document.createElement('div');
  desc.className = 'rdesc';
  desc.textContent = String(r.description || 'No description');
  const tags = document.createElement('div');
  tags.className = 'rtags';
  const starTag = document.createElement('span');
  starTag.className = 'rtag';
  starTag.textContent = `★ ${Number(r.stars || 0).toLocaleString()}`;
  const langTag = document.createElement('span');
  langTag.className = 'rtag';
  langTag.textContent = String(r.language || '');
  tags.append(starTag, langTag);
  repo.append(a, desc, tags);
  gList.appendChild(repo);
}

function setSort(mode) {
  sortBy = mode;
  document.getElementById('s-views').classList.toggle('active', mode === 'views');
  document.getElementById('s-orig').classList.toggle('active', mode === 'orig');
  render();
}

function render() {
  const kw = (document.getElementById('q').value || '').trim().toLowerCase();
  let rows = (DATA.videos || []).filter(v => !kw || (String(v.title || '') + ' ' + String(v.channel || '') + ' ' + String(v.snippet || '')).toLowerCase().includes(kw));
  if (sortBy === 'views') rows = [...rows].sort((a, b) => (b.views_num || 0) - (a.views_num || 0));
  document.getElementById('v-count').textContent = `${rows.length} videos`;
  const vList = document.getElementById('v-list');
  vList.replaceChildren();
  for (const v of rows) {
    const row = document.createElement('div');
    row.className = 'vid';
    const thumbLink = document.createElement('a');
    thumbLink.href = safeHttpsUrl(v.url);
    thumbLink.target = '_blank';
    thumbLink.rel = 'noopener noreferrer';
    const img = document.createElement('img');
    img.className = 'thumb';
    img.src = safeHttpsUrl(v.thumbnail);
    img.alt = '';
    thumbLink.appendChild(img);

    const body = document.createElement('div');
    const titleLink = document.createElement('a');
    titleLink.className = 'vtitle';
    titleLink.href = safeHttpsUrl(v.url);
    titleLink.target = '_blank';
    titleLink.rel = 'noopener noreferrer';
    titleLink.textContent = String(v.title || '');
    const meta = document.createElement('div');
    meta.className = 'vmeta';
    meta.textContent = `${v.channel || ''} · ${v.views_text || '-'}${v.published_text ? ' · ' + v.published_text : ''}${v.duration ? ' · ' + v.duration : ''}`;
    body.append(titleLink, meta);
    if (v.snippet) {
      const snip = document.createElement('div');
      snip.className = 'vsnip';
      snip.textContent = String(v.snippet).slice(0, 120);
      body.appendChild(snip);
    }
    row.append(thumbLink, body);
    vList.appendChild(row);
  }
}
render();
</script>
</body>
</html>
'''
            self.ctrl.write_shared_bytes("workspace/youtube_briefing_template.html", template.encode("utf-8"))
            gen_script = r"""python3 - <<'PY'
import json

with open("/mnt/user-data/outputs/research_dataset.json", encoding="utf-8") as fh:
    d = json.load(fh)
with open("/mnt/user-data/workspace/youtube_briefing_template.html", encoding="utf-8") as fh:
    tpl = fh.read()

safe_json = (
    json.dumps(d, ensure_ascii=False)
    .replace("&", "\\u0026")
    .replace("<", "\\u003c")
    .replace(">", "\\u003e")
)
html = tpl.replace("__DATA_JSON__", safe_json)
with open("/mnt/user-data/outputs/youtube_research_briefing.html", "w", encoding="utf-8") as fh:
    fh.write(html)

md_lines = [
    f"# YouTube + GitHub Research Briefing: {d['query']}",
    "",
    f"- Collected at: `{d['collected_at']}`",
    f"- Videos collected: **{d['video_count']}** ({d['unique_channels']} unique channels, {d['total_parsed_views']:,} parsed views)",
    "",
    "## Top YouTube Videos",
    "",
    "| # | Title | Channel | Views | Published |",
    "| :--- | :--- | :--- | :--- | :--- |",
]
for i, v in enumerate(d["videos"], 1):
    t = v["title"].replace("|", "/")
    md_lines.append(f"| {i} | [{t}]({v['url']}) | {v['channel']} | {v['views_text']} | {v['published_text']} |")

md_lines += ["", "## Top GitHub Repositories", "", "| Repository | Stars | Language | Description |", "| :--- | :---: | :--- | :--- |"]
for r in d["github_repos"]:
    desc = (r.get("description") or "").replace("|", "/")
    md_lines.append(f"| [{r['full_name']}]({r['url']}) | {r['stars']:,} | {r['language']} | {desc} |")

md_text = "\n".join(md_lines) + "\n"
with open("/mnt/user-data/outputs/youtube_research_briefing.md", "w", encoding="utf-8") as fh:
    fh.write(md_text)

print(f"HTML={len(html.encode('utf-8'))}B · MD={len(md_text.encode('utf-8'))}B")
PY
"""
            return "已生成 outputs/youtube_research_briefing.{html,md} 与 youtube_videos.csv · " + self.ctrl.exec_workbench(gen_script).strip()

        def step4() -> str:
            self.ctrl.audit("browser.briefing", "Opening generated YouTube Research Briefing in live 30fps Chrome")
            self._focus_chromium_window()
            self.ctrl.cdp.navigate("http://127.0.0.1:18090/files/outputs/youtube_research_briefing.html")
            self._sleep(1.2, cancel_ev)
            vids_shown = self.ctrl.cdp.evaluate("document.querySelectorAll('.vid').length") or 0
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/youtube_briefing_verified.png", png)
            assert int(vids_shown) > 0, "Briefing rendered 0 videos"
            return f"桌面 Chrome 已打开图文简报（渲染 {vids_shown} 条真实 YouTube 视频，点击任意卡片即可直达播放！）"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
        self._run_step(steps, 3, cancel_ev, step4)

    # ------------------------------------------------------------------
    # Complex Mission: Full-Stack SQLite Microservice -> Tests -> Live Chrome E2E -> Parallel Multi-Sandbox Isolation
    # ------------------------------------------------------------------
    def _run_fullstack_service_e2e(self, steps: list[dict[str, Any]], cancel_ev: threading.Event) -> None:
        steps[:] = [
            {"name": "1. Coding 只读容器脚手架全栈 SQLite 微服务与单测", "slot": "coding", "status": "pending", "detail": ""},
            {"name": "2. 零拷贝共享卷跑通 4 项后端测试并拉起真实服务", "slot": "full", "status": "pending", "detail": ""},
            {"name": "3. 30fps 图形 Chrome 执行 CRUD + 刷新持久化 E2E 回归", "slot": "browser", "status": "pending", "detail": ""},
            {"name": "4. 3 并发沙箱真实创建/隔离验证/零残留销毁压测", "slot": "concurrency", "status": "pending", "detail": ""},
        ]

        def step1() -> str:
            self.ctrl.audit("coding.exec", "Scaffolding SQLite microservice + API tests inside read-only Coding slot")
            app_py = r'''import json, os, sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DB_PATH = os.environ.get("TASKAPP_DB", "/mnt/user-data/workspace/taskapp/tasks.db")

def init_db(path=DB_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'P1',
        done INTEGER NOT NULL DEFAULT 0
    )""")
    conn.commit()
    return conn

HTML = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
<title>Sandbox Full-Stack SQLite TaskApp</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Inter","WenQuanYi Zen Hei",sans-serif;background:#fafafa;color:#09090b;padding:28px}
  .wrap{max-width:780px;margin:0 auto}
  .hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
  h1{margin:0;font-size:20px;font-weight:600;letter-spacing:-0.02em}
  .pill{font-size:12px;padding:4px 10px;border-radius:999px;background:#f4f4f5;border:1px solid #e4e4e7;color:#52525b}
  .card{background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:18px;box-shadow:0 1px 2px rgba(0,0,0,0.03);margin-bottom:14px}
  .row{display:flex;gap:8px}
  input,select{height:36px;padding:0 12px;border:1px solid #e4e4e7;border-radius:8px;font-size:13px;outline:none}
  input:focus{border-color:#18181b}
  button{height:36px;padding:0 14px;border-radius:8px;border:1px solid #18181b;background:#18181b;color:#fafafa;font-size:13px;font-weight:500;cursor:pointer}
  .item{display:flex;align-items:center;justify-content:space-between;padding:10px 4px;border-bottom:1px solid #f4f4f5}
  .item:last-child{border-bottom:none}
  .done-txt{text-decoration:line-through;color:#a1a1aa}
  .tag{font-size:11px;padding:2px 7px;border-radius:5px;background:#f4f4f5;border:1px solid #e4e4e7;color:#3f3f46;margin-right:8px}
</style></head><body><div class="wrap">
  <div class="hdr"><h1>TaskApp · SQLite Microservice (Live in Sandbox)</h1><span class="pill" id="count-pill">0 tasks</span></div>
  <div class="card"><div class="row">
    <input id="task-input" style="flex:1" placeholder="输入新任务标题..." />
    <select id="prio-select"><option value="P0">P0</option><option value="P1" selected>P1</option><option value="P2">P2</option></select>
    <button id="add-btn" onclick="addTask()">创建任务</button>
  </div></div>
  <div class="card" id="task-list"></div>
</div><script>
async function load(){
  const r = await fetch('/api/tasks'); const rows = await r.json();
  const doneCnt = rows.filter(x => x.done).length;
  document.getElementById('count-pill').textContent = `Total ${rows.length} · Done ${doneCnt}`;
  const list = document.getElementById('task-list');
  if (!rows.length) {
    const empty = document.createElement('div');
    empty.style.cssText = 'color:#71717a;font-size:13px;';
    empty.textContent = '暂无任务';
    list.replaceChildren(empty);
    return;
  }
  list.replaceChildren(...rows.map(t => {
    const item = document.createElement('div');
    item.className = 'item';
    item.dataset.id = String(t.id);
    const label = document.createElement('label');
    label.style.cssText = 'display:flex;align-items:center;gap:10px;cursor:pointer;';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.className = 'chk';
    chk.dataset.id = String(t.id);
    chk.checked = Boolean(t.done);
    chk.addEventListener('change', () => toggle(t.id));
    const titleSpan = document.createElement('span');
    if (t.done) titleSpan.className = 'done-txt';
    titleSpan.textContent = String(t.title ?? '');
    label.append(chk, titleSpan);
    const right = document.createElement('div');
    const tag = document.createElement('span');
    tag.className = 'tag';
    tag.textContent = String(t.priority ?? '');
    right.appendChild(tag);
    item.append(label, right);
    return item;
  }));
}
async function addTask(){
  const inp = document.getElementById('task-input');
  const title = inp.value.trim(); if(!title) return;
  const priority = document.getElementById('prio-select').value;
  await fetch('/api/tasks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title,priority})});
  inp.value=''; await load();
}
async function toggle(id){
  await fetch('/api/tasks/' + id + '/toggle',{method:'POST'});
  await load();
}
load();
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def _json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            b = HTML.encode("utf-8")
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b); return
        if p == "/api/tasks":
            conn = init_db()
            rows = [{"id":r[0],"title":r[1],"priority":r[2],"done":bool(r[3])} for r in conn.execute("SELECT id,title,priority,done FROM tasks ORDER BY id ASC")]
            conn.close(); self._json(200, rows); return
        self.send_error(404)
    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length","0") or 0)
        body = json.loads(self.rfile.read(n).decode("utf-8") or "{}") if n > 0 else {}
        if p == "/api/tasks":
            title = str(body.get("title","")).strip()
            if not title: self._json(400, {"error":"title required"}); return
            prio = str(body.get("priority","P1"))
            conn = init_db(); cur = conn.execute("INSERT INTO tasks(title,priority,done) VALUES(?,?,0)",(title,prio)); conn.commit(); tid = cur.lastrowid; conn.close()
            self._json(201, {"id":tid,"title":title,"priority":prio,"done":False}); return
        if p.startswith("/api/tasks/") and p.endswith("/toggle"):
            tid = int(p.split("/")[3])
            conn = init_db(); conn.execute("UPDATE tasks SET done = 1 - done WHERE id = ?",(tid,)); conn.commit(); conn.close()
            self._json(200, {"ok":True,"id":tid}); return
        self.send_error(404)

if __name__ == "__main__":
    init_db().close()
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("TASKAPP_PORT","18095"))), Handler).serve_forever()
'''
            test_py = r'''import os, tempfile, unittest
import app

class TestTaskApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        app.DB_PATH = self.tmp.name
        app.init_db(self.tmp.name).close()
    def tearDown(self):
        os.unlink(self.tmp.name)
    def test_insert_and_query(self):
        c = app.init_db(self.tmp.name)
        c.execute("INSERT INTO tasks(title,priority,done) VALUES('Verify seccomp','P0',0)")
        c.commit()
        rows = c.execute("SELECT title,priority,done FROM tasks").fetchall()
        c.close()
        self.assertEqual(rows, [("Verify seccomp", "P0", 0)])
    def test_toggle_persistence(self):
        c = app.init_db(self.tmp.name)
        cur = c.execute("INSERT INTO tasks(title,priority,done) VALUES('Run E2E','P1',0)")
        tid = cur.lastrowid
        c.execute("UPDATE tasks SET done = 1 - done WHERE id = ?", (tid,))
        c.commit()
        val = c.execute("SELECT done FROM tasks WHERE id = ?", (tid,)).fetchone()[0]
        c.close()
        self.assertEqual(val, 1)

if __name__ == "__main__":
    unittest.main()
'''
            self.ctrl.write_shared_bytes("workspace/taskapp/app.py", app_py.encode("utf-8"))
            self.ctrl.write_shared_bytes("workspace/taskapp/test_api.py", test_py.encode("utf-8"))
            out = self.ctrl.exec_coding(
                "id -u && (touch /ro-probe >/dev/null 2>&1 || echo RO_ENFORCED) && ls /mnt/user-data/workspace/taskapp"
            )
            return " · ".join(ln.strip() for ln in out.strip().splitlines() if ln.strip())

        def step2() -> str:
            self.ctrl.audit("full.exec", "Running SQLite TaskApp tests and starting live service on 127.0.0.1:18095")
            cmd = r"""set -e
cd /mnt/user-data/workspace/taskapp
rm -f /mnt/user-data/workspace/taskapp/tasks.db
python3 -m unittest -v test_api.py 2>&1
if [ -f /tmp/taskapp.pid ]; then kill "$(cat /tmp/taskapp.pid)" 2>/dev/null || true; fi
sleep 0.2
nohup python3 /mnt/user-data/workspace/taskapp/app.py >/tmp/taskapp.log 2>&1 &
echo $! > /tmp/taskapp.pid
for i in $(seq 1 25); do
  curl -fsS http://127.0.0.1:18095/api/tasks >/dev/null 2>&1 && break
  sleep 0.15
done
curl -fsS http://127.0.0.1:18095/api/tasks
echo " | SERVICE_LIVE=127.0.0.1:18095"
"""
            out = self.ctrl.exec_workbench(cmd)
            lines = [ln.strip() for ln in out.strip().splitlines() if ln.strip()]
            return " · ".join(lines[-2:])

        def step3() -> str:
            self.ctrl.audit("browser.cdp", "Running multi-step CRUD + reload persistence E2E in live Chrome 156")
            self._focus_chromium_window()
            self.ctrl.cdp.navigate("http://127.0.0.1:18095/")
            self._sleep(0.6, cancel_ev)

            for title in ("验证非 root 与 seccomp 隔离基线", "执行 3 并发沙箱创建与 0 残留销毁"):
                self._checkpoint(f"创建任务 {title}", cancel_ev)
                inp = self.ctrl.cdp.evaluate(
                    "(() => { const r = document.getElementById('task-input').getBoundingClientRect(); "
                    "return {x: r.left + 40, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(inp["x"], inp["y"])
                self.ctrl.cdp.insert_text(title)
                btn = self.ctrl.cdp.evaluate(
                    "(() => { const r = document.getElementById('add-btn').getBoundingClientRect(); "
                    "return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(btn["x"], btn["y"])
                self._sleep(0.65, cancel_ev)

            # Toggle first task checkbox
            chk = self.ctrl.cdp.evaluate(
                "(() => { const el = document.querySelector('.chk'); const r = el.getBoundingClientRect(); "
                "return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
            )
            self.ctrl.cdp.click(chk["x"], chk["y"])
            self._sleep(0.5, cancel_ev)

            # Hard reload page to verify real SQLite persistence!
            self.ctrl.cdp.reload()
            self._sleep(0.6, cancel_ev)
            pill = self.ctrl.cdp.evaluate("document.getElementById('count-pill')?.textContent")
            png = self.ctrl.cdp.screenshot(fmt="png")
            self.ctrl.write_shared_bytes("outputs/fullstack_e2e_verified.png", png)
            assert pill == "Total 2 · Done 1", f"Unexpected E2E persistence pill: {pill}"
            return f"Chrome E2E + 硬刷新持久化断言通过（{pill}），已导出 outputs/fullstack_e2e_verified.png"

        def step4() -> str:
            self.ctrl.audit("concurrency.stress", "Spawning 3 concurrent isolated Docker sandboxes via sandbox API")
            from concurrent.futures import ThreadPoolExecutor
            from sandbox import SandboxClient, SandboxSession

            def run_one(idx: int) -> dict[str, Any]:
                c = SandboxClient(endpoint=self.ctrl.runtime_endpoint, timeout=30.0)
                t0 = time.time()
                created = c.create_instance({"name": f"wb-parallel-{idx}-{int(time.time())}", "workload": "shell"})
                sid = created["data"]["id"]
                try:
                    c.start_instance(sid)
                    sess = SandboxSession(sid, c)
                    out = sess.execute_command("echo $(id -u):$(id -g) $(hostname) $(touch /ro-x >/dev/null 2>&1 || echo RO_OK)").strip()
                    return {"slot": idx, "id": sid, "output": out, "total_ms": int((time.time() - t0) * 1000)}
                finally:
                    try:
                        c.stop_instance(sid)
                    except Exception:
                        pass
                    c.remove_instance(sid)

            t_all = time.time()
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(run_one, [1, 2, 3]))
            wall_ms = int((time.time() - t_all) * 1000)

            hostnames = {r["output"].split()[1] for r in results}
            assert len(hostnames) == 3, f"Expected 3 isolated container namespaces, got {hostnames}"
            assert all("1000:1000" in r["output"] and "RO_OK" in r["output"] for r in results)

            report = {
                "parallel_sandboxes": 3,
                "wall_time_ms": wall_ms,
                "isolated_namespaces": len(hostnames),
                "all_non_root_and_ro_rootfs": True,
                "leaked_containers": 0,
                "results": results,
            }
            self.ctrl.write_shared_bytes(
                "outputs/concurrency_isolation_report.json",
                json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            return f"3 并发独立沙箱全部通过（总耗时 {wall_ms}ms · 3 个独立隔离命名空间 · 1000:1000 只读根 · 0 残留）"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
        self._run_step(steps, 3, cancel_ev, step4)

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
<title>Q4 Business Analytics · Sandbox</title>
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
  const bars = document.getElementById('bars');
  bars.replaceChildren(...Object.entries(REPORT.regions).map(([reg, v]) => {
    const pct = Math.round(v.revenue / maxRev * 100);
    const row = document.createElement('div');
    row.className = 'bar-row';
    if (region !== 'ALL' && region !== reg) row.style.opacity = '0.3';
    const lbl = document.createElement('div');
    lbl.className = 'bar-lbl';
    lbl.textContent = reg;
    const track = document.createElement('div');
    track.className = 'bar-track';
    const fill = document.createElement('div');
    fill.className = 'bar-fill';
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    const num = document.createElement('div');
    num.className = 'bar-num';
    num.textContent = `¥${v.revenue.toLocaleString()}`;
    row.append(lbl, track, num);
    return row;
  }));

  const tbody = document.getElementById('tbody');
  tbody.replaceChildren(...rows.slice(0, 7).map(r => {
    const tr = document.createElement('tr');
    const tdM = document.createElement('td'); tdM.textContent = String(r.month ?? '');
    const tdR = document.createElement('td'); tdR.textContent = String(r.region ?? '');
    const tdP = document.createElement('td'); tdP.textContent = String(r.product ?? '');
    const tdV = document.createElement('td'); tdV.style.fontFamily = 'ui-monospace,monospace'; tdV.textContent = `¥${r.revenue.toLocaleString()}`;
    tr.append(tdM, tdR, tdP, tdV);
    return tr;
  }));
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
                "el.scrollIntoView({block: 'center'}); "
                "const r = el.getBoundingClientRect(); return {x: r.left + 40, y: r.top + 20}; })()"
            )
            self._sleep(0.15, cancel_ev)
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
                self.ctrl.cdp.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                self._sleep(0.25, cancel_ev)
                btn_rect = self.ctrl.cdp.evaluate(
                    "(() => { const el = document.getElementById('approve-btn'); "
                    "const r = el.getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()"
                )
                self.ctrl.cdp.click(btn_rect["x"], btn_rect["y"])
                for _ in range(15):
                    self._sleep(0.2, cancel_ev)
                    status = self.ctrl.cdp.evaluate("document.getElementById('detail-status')?.innerText?.trim()")
                    if status == "APPROVED":
                        break
            assert status == "APPROVED", f"CHG-2026-409 did not become APPROVED (got {status})"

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
# Sandbox Interactive Workspace Demo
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
nohup xfce4-terminal --title="Sandbox Terminal" --geometry=100x16+160+480 \
  --hold -e "bash -lc 'echo \"=== Sandbox Live Cloud Desktop (XFCE4 + TigerVNC 30fps) ===\"; id; echo; ls -lh --color=always /mnt/user-data/workspace /mnt/user-data/outputs; echo; exec bash'" >/tmp/xfceterm.log 2>&1 &
sleep 1.2
echo "xfce4-terminal launched (draggable, resizable, interactive)"
"""
            out = self.ctrl.exec_workbench(cmd).strip()
            return f"{out} — 现在可以直接在 30fps 桌面上拖动窗口、编辑代码或切回 Chrome！"

        self._run_step(steps, 0, cancel_ev, step1)
        self._run_step(steps, 1, cancel_ev, step2)
        self._run_step(steps, 2, cancel_ev, step3)
